#!/usr/bin/env python3
"""EasyShell MCP 一键认证配置工具 — 支持 Cursor / Claude Code / Codex 等。

用法:
  python easyshell_config.py --reinstall
  python easyshell_config.py --url http://127.0.0.1:8080 --password <pwd> --target all
  python easyshell_config.py --target cursor,claude,codex,webshell
  python easyshell_config.py --from-config     # 复用已保存 Token（TeamServer 离线也能装）
  python easyshell_config.py --uninstall
  python easyshell_config.py --install-skills

支持的客户端：Cursor（含项目级 .cursor/mcp.json）、Claude Code（user/project/settings 三处）、
Codex（~/.codex/config.toml，含项目级）。WebShell 工具（webshell_*）与 easyshell_* 共用同一个
MCP server，不需要第二条条目。
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import asyncio
    import httpx
except ImportError:
    print("[-] 需要 httpx: pip install httpx cryptography mcp")
    sys.exit(1)

_script_dir = Path(__file__).resolve().parent
_package_dir = _script_dir.parent
_project_root = _package_dir.parent
if str(_script_dir) not in sys.path:
    sys.path.insert(0, str(_script_dir))

from easyshell_api import EasyShellAPI

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
elif hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

MCP_NAME = "easyshell"
ALL_TARGETS = (
    "cursor",
    "claude",
    "claude-settings",
    "claude-mcp",
    "codex",
    "project-cursor",
    "project-codex",
)

# ---------------------------------------------------------------- WebShell 合并
# MoreLian 已内嵌进 easyshell_server，WebShell 工具（webshell_*）与 easyshell_* 在**同一个
# MCP server** 里，因此这里不再写第二条 MCP 条目，只做两件事：
#   1) 写入/刷新时清掉遗留的 `morelian` 条目（旧的两套 MCP 收敛成一套）；
#   2) `--target webshell` 作为别名，等价于给各平台装上这唯一一个 server。
WEBSHELL_TARGET_ALIAS = "webshell"
WEBSHELL_TARGET_EXPANSION = ("cursor", "claude", "claude-settings", "claude-mcp", "codex")
WEBSHELL_RPC_PATH = "/prod-api/api/webshell/rpc"
WEBSHELL_META_PATH = "/prod-api/api/webshell/meta"
# 旧 morelian MCP 的 server 名（JSON 配置里的键），写入时顺手清掉，收敛成一套。
LEGACY_MCP_NAMES = ("morelian",)


def banner():
    print("""
╔══════════════════════════════════════╗
║     EasyShell MCP 一键认证配置工具    ║
║   Cursor / Claude / Codex 多平台     ║
╚══════════════════════════════════════╝
""")


def get_input(prompt, default=None):
    if default:
        val = input(f"  {prompt} [{default}]: ").strip()
        return val if val else default
    return input(f"  {prompt}: ").strip()


def normalize_path_key(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/")


def project_keys() -> list[str]:
    keys = [normalize_path_key(_project_root), normalize_path_key(Path.cwd())]
    seen = set()
    out = []
    for k in keys:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


async def login_and_verify(base_url: str, username: str, password: str, use_basic: bool = True):
    # 控制台开启 Basic（默认开启）时，/users/login 也要求 Authorization: Basic，
    # 且 Basic 用户必须与表单用户名一致；不带 Basic 会固定 401「需要通过 HTTP Basic 认证」。
    # 未开启 Basic 的服务端会忽略该头，所以默认始终带上（与 Web 前端行为一致）。
    basic = None
    if use_basic:
        basic = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
    api = EasyShellAPI(base_url, basic_auth=basic)
    print(f"\n  → 登录 {api.api_root}/users/login ...")
    try:
        token = await api.login(username, password)
    except httpx.ConnectError:
        print(f"  ✗ 无法连接: {base_url}")
        return None, None, None
    except Exception as e:
        print(f"  ✗ 登录失败: {e}")
        return None, None, None

    api.token = token
    try:
        info = await api.get("client/server-runtime")
        if info.get("status") == 200:
            rt = info.get("data") or {}
            print("  ✓ 验证通过")
            print(f"    GOOS/GOARCH: {rt.get('goos')}/{rt.get('goarch')}")
        else:
            print(f"  ⚠ 验证响应: {info}")
    except Exception as e:
        print(f"  ⚠ 验证请求失败: {e}")

    return token, basic, api


def mcp_env_block(base_url: str, token: str, basic: str | None) -> dict:
    env = {
        "EASYSHELL_URL": base_url.rstrip("/"),
        "EASYSHELL_TOKEN": token,
    }
    if basic:
        env["EASYSHELL_BASICAUTH"] = basic
    return env


def mcp_json_entry(base_url: str, token: str, basic: str | None) -> dict:
    return {
        "command": "python",
        "args": [str(_script_dir / "server.py")],
        "env": mcp_env_block(base_url, token, basic),
    }


def mcp_claude_entry(base_url: str, token: str, basic: str | None) -> dict:
    entry = {
        "type": "stdio",
        "command": "python",
        "args": [str(_script_dir / "server.py")],
        "env": mcp_env_block(base_url, token, basic),
    }
    return entry


def _merge_json_mcp(path: Path, entry: dict) -> bool:
    data: dict = {}
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    servers = data.setdefault("mcpServers", {})
    # 合并后只保留一个 MCP：旧的 morelian 条目（独立 RPC 地址/Basic/WebLogin）在这里被收编。
    dropped = [n for n in LEGACY_MCP_NAMES if n in servers]
    for name in dropped:
        del servers[name]
    servers[MCP_NAME] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if dropped:
        print(f"  ✓ 已合并旧 MCP 条目 {', '.join(dropped)} → {MCP_NAME}（同文件只留一个 server）")
    print(f"  ✓ 已写入 {path}")
    return True


def _remove_json_mcp(path: Path) -> bool:
    if not path.exists():
        return False
    data = json.loads(path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers", {})
    removed = [n for n in (MCP_NAME, *LEGACY_MCP_NAMES) if n in servers]
    if not removed:
        return False
    for name in removed:
        del servers[name]
    data["mcpServers"] = servers
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"  ✓ 已从 {path} 移除 {', '.join(removed)}")
    return True


def register_cursor(base_url: str, token: str, basic: str | None) -> bool:
    return _merge_json_mcp(Path.home() / ".cursor" / "mcp.json", mcp_json_entry(base_url, token, basic))


def register_project_cursor(base_url: str, token: str, basic: str | None) -> bool:
    return _merge_json_mcp(_project_root / ".cursor" / "mcp.json", mcp_json_entry(base_url, token, basic))


def register_claude_settings(base_url: str, token: str, basic: str | None) -> bool:
    return _merge_json_mcp(Path.home() / ".claude" / "settings.json", mcp_json_entry(base_url, token, basic))


def register_claude_mcp(base_url: str, token: str, basic: str | None) -> bool:
    return _merge_json_mcp(Path.home() / ".claude" / "mcp.json", mcp_json_entry(base_url, token, basic))


def register_claude_projects(base_url: str, token: str, basic: str | None) -> bool:
    claude_json = Path.home() / ".claude.json"
    if not claude_json.exists():
        print(f"  ⚠ 未找到 {claude_json}，跳过 Claude 项目级配置")
        return False
    data = json.loads(claude_json.read_text(encoding="utf-8"))
    projects = data.setdefault("projects", {})
    entry = mcp_claude_entry(base_url, token, basic)
    written = False
    for key in project_keys():
        proj = projects.setdefault(key, {})
        proj.setdefault("mcpServers", {})[MCP_NAME] = entry
        written = True
        print(f"  ✓ 已写入 projects['{key}'].mcpServers")
    data["projects"] = projects
    claude_json.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return written


def _strip_codex_easyshell(text: str) -> str:
    """删掉 easyshell（以及遗留 morelian）的 TOML 段：合并后只留一个 server。

    按段（`[header]` + 其后的 key/value 行）逐行处理，不用正则吞到下一个 `[` ——
    `args = ["a"]` 里本来就有 `[`，正则会把半截配置留在文件里。
    """
    drop = set()
    for name in (MCP_NAME, *LEGACY_MCP_NAMES):
        drop.add(f"mcp_servers.{name}")
        drop.add(f"mcp_servers.{name}.env")
    out: list[str] = []
    skipping = False
    for line in text.splitlines():
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if header:
            skipping = header.group(1).strip() in drop
            if not skipping:
                out.append(line)
            continue
        if not skipping:
            out.append(line)
    return "\n".join(out).rstrip() + "\n"


def register_codex(base_url: str, token: str, basic: str | None) -> bool:
    codex_dir = Path.home() / ".codex"
    codex_dir.mkdir(parents=True, exist_ok=True)
    config_path = codex_dir / "config.toml"
    existing = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    existing = _strip_codex_easyshell(existing)
    env = mcp_env_block(base_url, token, basic)
    server_path = str(_script_dir / "server.py").replace("\\", "/")
    block = f"\n[mcp_servers.{MCP_NAME}]\ncommand = \"python\"\nargs = [\"{server_path}\"]\n\n[mcp_servers.{MCP_NAME}.env]\n"
    for k, v in env.items():
        block += f'{k} = "{v}"\n'
    config_path.write_text(existing + block, encoding="utf-8")
    print(f"  ✓ 已写入 {config_path}")
    return True


def register_project_codex(base_url: str, token: str, basic: str | None) -> bool:
    codex_dir = _project_root / ".codex"
    codex_dir.mkdir(parents=True, exist_ok=True)
    config_path = codex_dir / "config.toml"
    existing = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
    existing = _strip_codex_easyshell(existing)
    env = mcp_env_block(base_url, token, basic)
    server_path = str(_script_dir / "server.py").replace("\\", "/")
    block = f"\n[mcp_servers.{MCP_NAME}]\ncommand = \"python\"\nargs = [\"{server_path}\"]\n\n[mcp_servers.{MCP_NAME}.env]\n"
    for k, v in env.items():
        block += f'{k} = "{v}"\n'
    config_path.write_text(existing + block, encoding="utf-8")
    print(f"  ✓ 已写入 {config_path}")
    return True


def unregister_claude_projects() -> bool:
    claude_json = Path.home() / ".claude.json"
    if not claude_json.exists():
        return False
    data = json.loads(claude_json.read_text(encoding="utf-8"))
    found = False
    for proj_val in data.get("projects", {}).values():
        if not isinstance(proj_val, dict):
            continue
        for key in ("mcpServers", "disabledMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers"):
            bucket = proj_val.get(key)
            if isinstance(bucket, dict) and MCP_NAME in bucket:
                del bucket[MCP_NAME]
                found = True
            elif isinstance(bucket, list) and MCP_NAME in bucket:
                bucket.remove(MCP_NAME)
                found = True
    if found:
        claude_json.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"  ✓ 已清理 {claude_json}")
    return found


def unregister_codex(path: Path) -> bool:
    if not path.exists():
        return False
    text = _strip_codex_easyshell(path.read_text(encoding="utf-8"))
    path.write_text(text, encoding="utf-8")
    print(f"  ✓ 已清理 {path}")
    return True


def unregister_all() -> None:
    unregister_targets(list(ALL_TARGETS))


def unregister_targets(targets: list[str]) -> None:
    """只清理指定目标，避免 `--reinstall --target cursor` 顺手删掉别的平台。"""
    mapping = {
        "cursor": lambda: _remove_json_mcp(Path.home() / ".cursor" / "mcp.json"),
        "claude": unregister_claude_projects,
        "claude-settings": lambda: _remove_json_mcp(Path.home() / ".claude" / "settings.json"),
        "claude-mcp": lambda: _remove_json_mcp(Path.home() / ".claude" / "mcp.json"),
        "codex": lambda: unregister_codex(Path.home() / ".codex" / "config.toml"),
        "project-cursor": lambda: _remove_json_mcp(_project_root / ".cursor" / "mcp.json"),
        "project-codex": lambda: unregister_codex(_project_root / ".codex" / "config.toml"),
    }
    for t in targets:
        fn = mapping.get(t)
        if fn:
            fn()


def register_targets(targets: list[str], base_url: str, token: str, basic: str | None) -> None:
    mapping = {
        "cursor": register_cursor,
        "claude": register_claude_projects,
        "claude-settings": register_claude_settings,
        "claude-mcp": register_claude_mcp,
        "codex": register_codex,
        "project-cursor": register_project_cursor,
        "project-codex": register_project_codex,
    }
    for t in targets:
        fn = mapping.get(t)
        if fn:
            print(f"\n  → 写入 {t} ...")
            fn(base_url, token, basic)


def load_local_config() -> dict | None:
    """读取上一次写入的 config（含可复用 Token）。"""
    config_path = _script_dir / "config"
    if not config_path.exists():
        return None
    try:
        return json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_local_config(base_url: str, token: str, basic: str | None, *, clients_online: int = 0, default_uid: str = "") -> Path:
    """写本机 config：新键（base_url/token/timeout）为准，旧 EASYSHELL_* 键保留给老读者。"""
    config_path = _script_dir / "config"
    env = mcp_env_block(base_url, token, basic)
    payload = {
        # ---- 新键（唯一入口：地址 + 令牌 / 或账号密码）
        "base_url": base_url.rstrip("/"),
        "token": token,
        "username": "",
        "password": "",
        "timeout": 60,
        # ---- 旧键：只做向后兼容（旧版 server.py / 旧脚本仍读它们）
        **env,
        "clients_online": clients_online,
        "default_uid": default_uid,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "setup_method": "easyshell_config.py",
        "supported_targets": [*ALL_TARGETS, WEBSHELL_TARGET_ALIAS],
        "webshell": {
            "rpc_path": WEBSHELL_RPC_PATH,
            "meta_path": WEBSHELL_META_PATH,
            "auth": "与 EasyShell 同一 JWT（Authorization2: Bearer ...），无 rpc_url/Basic/WebLogin",
            "allowlist": "easyshell_server/internal/morelian/backend/api/web_rpc_allowlist.go（178 个方法）",
            "legacy_keys_accepted": ["MORELIAN_URL", "MORELIAN_USERNAME", "MORELIAN_PASSWORD", "MORELIAN_BASICAUTH", "MORELIAN_TIMEOUT"],
            "legacy_keys_ignored": ["MORELIAN_RPC_PATH", "MORELIAN_META_PATH"],
        },
        "note": "含真实 Token，勿提交 git。重装: python easyshell_config.py --reinstall",
        "mcpServers": {MCP_NAME: mcp_json_entry(base_url, token, basic)},
    }
    config_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"  ✓ 已写入 {config_path}（base_url + token 两个入口；WebShell 复用同一个 server）")
    return config_path


def skill_sources() -> dict[str, Path]:
    """skill 名 → 包内权威源文件（Cursor / Claude 共用同一份）。

    统一收敛到 `easyshell-package/skill/<name>.md` 一份，不再在 `easyshell-mcp/<name>/skill.md`
    留一套陈旧副本（两边各改一次必然漂移）。`.cursor/skills/<name>/SKILL.md` 是安装后的产物。
    """
    return {
        "easyshell-mcp": _package_dir / "skill" / "easyshell-mcp.md",
        "easyshell-real": _package_dir / "skill" / "easyshell-real.md",
        "easyshell-lateral": _package_dir / "skill" / "easyshell-lateral.md",
        "easyshell-phishing": _package_dir / "skill" / "easyshell-phishing.md",
        "easyshell-payload": _package_dir / "skill" / "easyshell-payload.md",
        "easyshell-pentest": _package_dir / "skill" / "easyshell-pentest.md",
        "easyshell-c2": _package_dir / "skill" / "easyshell-c2.md",
    }


def install_skills() -> None:
    """同步 skills 到项目 .cursor/skills，并维护 AGENTS.md 里的技能索引。"""
    dst_root = _project_root / ".cursor" / "skills"
    dst_root.mkdir(parents=True, exist_ok=True)

    for name, src in skill_sources().items():
        if not src.exists():
            print(f"  ⚠ 跳过 {name}，源文件不存在: {src}")
            continue
        dst_dir = dst_root / name
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / "SKILL.md"
        if src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
            print(f"  ✓ skills/{name}/SKILL.md")

    agents_md = _project_root / "AGENTS.md"
    content = agents_md.read_text(encoding="utf-8") if agents_md.exists() else ""
    marker = "<!-- easyshell-mcp-skills -->"
    block = f"""{marker}
## EasyShell MCP Skills

安装 MCP 后，在对话中加载以下技能（包内权威源：`easyshell-package/skill/<名>.md`）：

| Skill | 用途 |
|-------|------|
| easyshell-c2 | 执棋默认通道：一律用本机 easyshell MCP |
| easyshell-mcp | MCP 工具与 API 映射 |
| easyshell-real | C2 实战 SOP |
| easyshell-lateral | 内网横向 |
| easyshell-phishing | 邮件钓鱼演练 |
| easyshell-payload | 载荷生成与 Web 投递 |
| easyshell-pentest | 架构与漏洞链 |

工具名：Cursor / Claude Code / Codex 统一为 `easyshell_*`（WebShell 为 `webshell_*`，同一个 server）。

文档入口：`easyshell-package/README.md`
"""
    if marker not in content:
        agents_md.write_text((content.rstrip() + "\n\n" + block + "\n"), encoding="utf-8")
        print(f"  ✓ 已更新 {agents_md}")
    else:
        # 更新已有段落（追加新 skill 行等）
        new_content = re.sub(
            r"<!-- easyshell-mcp-skills -->.*",
            block.rstrip() + "\n",
            content,
            count=1,
            flags=re.DOTALL,
        )
        if new_content != content:
            agents_md.write_text(new_content, encoding="utf-8")
            print(f"  ✓ 已刷新 {agents_md}")
        else:
            print(f"  ℹ {agents_md} 已包含 EasyShell skills 段落")


async def test_api(api: EasyShellAPI) -> None:
    print("  ──────────────────────────────────────────")
    print("  🔍 功能测试")
    print("  ──────────────────────────────────────────")
    tests = []

    async def _check(name: str, coro):
        try:
            r = await coro
            if r.get("status") == 200:
                tests.append((name, "✓"))
            else:
                tests.append((name, f"✗ {r.get('status')} {r.get('data', r.get('error', ''))}"))
        except Exception as e:
            tests.append((name, f"✗ {e}"))

    await _check("Server Runtime", api.get("client/server-runtime"))
    try:
        r = await api.get("client/clientslist", params={"page": 1, "page_size": 5})
        if r.get("status") == 200:
            total = (r.get("data") or {}).get("total", 0)
            tests.append(("客户端列表", f"✓ total={total}"))
        else:
            tests.append(("客户端列表", f"✗ {r}"))
    except Exception as e:
        tests.append(("客户端列表", f"✗ {e}"))
    await _check("SOCKS5 API", api.get("socks5/list", params={"page": 1, "page_size": 5}))
    await _check("监听器", api.get("listener/list"))

    for name, status in tests:
        print(f"    {name:20s}  {status}")
    print()


def parse_targets(raw: str | None) -> list[str]:
    """解析 --target：支持 webshell 别名（= 各平台都装这唯一一个 server）。"""
    if not raw or raw == "all":
        return list(ALL_TARGETS)
    out: list[str] = []
    for item in raw.split(","):
        name = item.strip()
        if not name:
            continue
        if name == WEBSHELL_TARGET_ALIAS:
            out.extend(t for t in WEBSHELL_TARGET_EXPANSION if t not in out)
            continue
        if name not in out:
            out.append(name)
    return out


def config_get(cfg: dict | None, *names: str) -> str:
    """从 config 里按新键 → 旧键的顺序取值（base_url / token / username / password / basic_auth）。"""
    if not cfg:
        return ""
    for name in names:
        value = str(cfg.get(name) or "").strip()
        if value:
            return value
    return ""


async def main_async(args):
    if args.install_skills:
        print("\n  → 安装 Skills ...")
        install_skills()
        return

    if args.uninstall:
        unregister_all()
        print("\n  [OK] 卸载完成，请重启各 IDE/CLI 后生效")
        return

    targets = parse_targets(args.target)
    reuse = load_local_config() if (args.from_config or getattr(args, "reuse_token", False)) else None

    if reuse and config_get(reuse, "token", "EASYSHELL_TOKEN"):
        base_url = args.url or config_get(reuse, "base_url", "EASYSHELL_URL", "MORELIAN_URL") or "http://127.0.0.1:8080"
        token = config_get(reuse, "token", "EASYSHELL_TOKEN")
        basic = config_get(reuse, "EASYSHELL_BASICAUTH", "basic_auth", "MORELIAN_BASICAUTH") or None
        api = None
        print(f"\n  ℹ 复用已保存凭据 {_script_dir / 'config'}（未登录，Token 过期请重跑不带 --from-config）")
    else:
        base_url = args.url or get_input("EasyShell 地址", "http://127.0.0.1:8080")
        username = args.username or get_input("用户名", "")
        password = args.password or get_input("密码", "")
        # use_basic 默认 True：Basic 开启时登录接口强制校验 Basic（与表单账号一致）。
        token, basic, api = await login_and_verify(base_url, username, password, use_basic=True)
        if not token:
            print("\n  ✗ 登录失败。TeamServer 暂时不可达时，可先用已有 Token 安装：")
            print("     python easyshell_config.py --target all --from-config")
            sys.exit(1)

    clients_online = 0
    default_uid = ""
    if api and not args.no_test:
        await test_api(api)
        try:
            r = await api.get("client/clientslist", params={"page": 1, "page_size": 9999})
            if r.get("status") == 200:
                lst = (r.get("data") or {}).get("list") or []
                clients_online = sum(1 for c in lst if str(c.get("Online", "")).strip() == "1")
                online = [c for c in lst if str(c.get("Online", "")).strip() == "1"]
                if online:
                    default_uid = online[0].get("UID") or online[0].get("uid") or ""
        except Exception:
            pass
    elif reuse:
        clients_online = reuse.get("clients_online", 0) or 0
        default_uid = reuse.get("default_uid", "") or ""

    save_local_config(base_url, token, basic, clients_online=clients_online, default_uid=default_uid)

    if args.reinstall or args.write_project or args.write_all or args.target is not None:
        if args.reinstall:
            todo = list(ALL_TARGETS) if args.target is None else targets
            print("  → 清理旧配置 ...")
            unregister_targets(todo)
        register_targets(targets, base_url, token, basic)
        install_skills()

    print("  ──────────────────────────────────────────")
    print("  环境变量（手动配置时可复制）:")
    for k, v in mcp_env_block(base_url, token, basic).items():
        print(f"    set {k}={v}")
    if default_uid:
        print(f"    set EASYSHELL_UID={default_uid}")
    print()
    print("  已支持平台: Cursor / Claude Code / Codex")
    print("  Cursor: 设置 → MCP → 重启")
    print("  Claude: 重启后 /mcp 检查 easyshell_* 与 webshell_* 工具")
    print("  Codex: 重启 CLI 或 /mcp 检查")
    print(f"  WebShell: 与 easyshell_* 同一个 server，端点 {WEBSHELL_RPC_PATH}（免 AES 信封，同一 JWT）")
    print("  Skills: python easyshell_config.py --install-skills")
    return


def main():
    banner()
    parser = argparse.ArgumentParser(
        description="EasyShell MCP 多平台配置",
        epilog="示例:\n"
               "  python easyshell_config.py --reinstall\n"
               "  python easyshell_config.py --target cursor,claude,codex --password xxx\n"
               "  python easyshell_config.py --from-config                  # 复用已保存 Token\n"
               "  python easyshell_config.py --install-skills",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-u", "--url", help="TeamServer 地址")
    parser.add_argument("--username", help="用户名")
    parser.add_argument("--password", help="密码")
    parser.add_argument("--basic", action="store_true", help="登录时附带 HTTP Basic")
    parser.add_argument("--target", default=None,
                        help=f"写入目标: all / webshell（=各平台装同一个 server）或逗号分隔 {','.join(ALL_TARGETS)}")
    parser.add_argument("--write-project", action="store_true", help="写入项目级与全部平台（同 --target all）")
    parser.add_argument("--write-all", action="store_true", help="写入全部平台")
    parser.add_argument("--reinstall", action="store_true", help="卸载后重装全部平台")
    parser.add_argument("--uninstall", action="store_true", help="从全部平台移除")
    parser.add_argument("--install-skills", action="store_true", help="仅安装/同步 skills 与 AGENTS.md")
    parser.add_argument("--from-config", "--reuse-token", dest="from_config", action="store_true",
                        help="复用 easyshell-mcp/config 里已保存的 Token，不重新登录")
    parser.add_argument("--no-test", action="store_true")
    args = parser.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
