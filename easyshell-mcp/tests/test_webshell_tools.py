"""WebShell 工具族的离线自检（不联网、不依赖控制台）。

跑法（在 easyshell-mcp 目录）:
    python tests/test_webshell_tools.py

覆盖四件事：
  1. MCP server 能实例化，`tools/list` 能列出 webshell_* 与 easyshell_*；
  2. `web_rpc_allowlist.go` 解析出的方法数 = 178，且内置兜底与之完全一致；
  3. `webshell_*` 里出现的每个 RPC 方法都在白名单内（AST 扫调用点，不靠正则猜）；
  4. 一套配置：新键直读 + 旧 MORELIAN_* 键映射到新键。
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Windows 控制台默认 GBK：中文与 ⇔/⊆ 之类符号会直接抛 UnicodeEncodeError。
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import webshell_api  # noqa: E402
import webshell_tools  # noqa: E402

FAILS: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" —— {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)


def collect_rpc_calls(path: Path) -> set[str]:
    """AST 扫出所有 `xxx.rpc("Method", ...)` / `xxx.call_session("Method", ...)`
    以及 `_PLUGIN_SPECS` 里 `"method": "Method"` 的分发目标。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("rpc", "call_session", "call") and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    found.add(first.value)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "method"
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                ):
                    found.add(value.value)
    return found


def main() -> int:
    print("=" * 78)
    print("1) MCP server 实例化 + tools/list")
    print("=" * 78)
    import server  # 导入即建 FastMCP 实例并注册全部工具

    tools = asyncio.run(server.mcp.list_tools())
    names = sorted(t.name for t in tools)
    ws = [n for n in names if n.startswith("webshell_")]
    es = [n for n in names if n.startswith("easyshell_")]
    print(f"  server: {server.mcp.name}")
    print(f"  工具总数: {len(names)}（easyshell_* {len(es)} + webshell_* {len(ws)} + 其它 {len(names) - len(es) - len(ws)}）")
    print("  webshell_* 清单:")
    for n in ws:
        desc = next((t.description or "" for t in tools if t.name == n), "").strip().splitlines()
        print(f"    - {n:26s} {desc[0][:52] if desc else ''}")
    check("webshell 工具数量 = 21", len(ws) == 21, f"实际 {len(ws)}")
    check("原 easyshell 工具未被破坏", len(es) >= 76, f"实际 {len(es)}")
    check("工具总数 = 112（含 project_overview 与 3 个 site_tunnel_*）", len(names) == 112, f"实际 {len(names)}")
    check("project_overview 已注册", "project_overview" in names)
    check("webshell_list_payloads（脚本类型/协议枚举）已注册", "webshell_list_payloads" in names)
    check("site_tunnel_list / start / stop 已注册",
          {"site_tunnel_list", "site_tunnel_start", "site_tunnel_stop"} <= set(names))

    by_name = {t.name: t for t in tools}
    tunnel_tools = (
        "easyshell_start_socks5",
        "easyshell_start_tcp_tunnel",
        "easyshell_start_stcp_tunnel",
        "easyshell_start_http_tunnel",
        "easyshell_start_backward_tunnel",
    )
    purpose_on = [
        n for n in tunnel_tools
        if "purpose" in ((by_name.get(n).inputSchema or {}).get("properties") or {})
    ]
    check("5 个建隧道的 easyshell_* 工具都有 purpose 参数", len(purpose_on) == 5, f"missing={sorted(set(tunnel_tools) - set(purpose_on))}")

    doc_ok = True
    for t in tools:
        if t.name.startswith("webshell_"):
            text = (t.description or "").strip()
            if len(text) < 40 or not any("\u4e00" <= ch <= "\u9fff" for ch in text):
                doc_ok = False
                print(f"    文档不合格: {t.name}")
    check("每个 webshell 工具都有中文 docstring", doc_ok)

    print()
    print("=" * 78)
    print("2) Go 白名单解析")
    print("=" * 78)
    go_path = webshell_api.DEFAULT_ALLOWLIST_PATH
    parsed = webshell_api.parse_allowlist_text(go_path.read_text(encoding="utf-8"))
    print(f"  白名单文件: {go_path}")
    print(f"  解析结果: {len(parsed)} 个方法")
    print(f"  内置兜底: {len(webshell_api.FALLBACK_ALLOWLIST)} 个方法")
    check("Go 白名单 = 178", len(parsed) == 178, f"实际 {len(parsed)}")
    check("内置兜底与 Go 白名单一致", parsed == webshell_api.FALLBACK_ALLOWLIST,
          f"差异: {sorted(parsed ^ webshell_api.FALLBACK_ALLOWLIST)[:5]}")
    check("load_allowlist() 走源码", webshell_api.load_allowlist() == parsed)

    print()
    print("=" * 78)
    print("3) 工具用到的 method 是否都在白名单内")
    print("=" * 78)
    declared = set(webshell_tools.RPC_METHODS_USED)
    called = collect_rpc_calls(ROOT / "webshell_tools.py") | collect_rpc_calls(ROOT / "webshell_api.py")
    print(f"  RPC_METHODS_USED: {len(declared)} 个")
    print(f"  AST 扫出的调用点: {len(called)} 个")
    missing_in_decl = sorted(called - declared)
    declared_only = sorted(declared - called)
    unknown = sorted((called | declared) - parsed)
    print(f"  扫出但未登记: {missing_in_decl or '无'}")
    print(f"  登记但未直接调用: {declared_only or '无'}")
    print(f"  不在白名单: {unknown or '无'}")
    check("调用点全部已登记", not missing_in_decl)
    check("所有方法都在白名单内", not unknown)
    check("白名单方法名大小写敏感可用", "SimExec" in parsed and "simExec" not in parsed)

    print()
    print("=" * 78)
    print("4) 一套配置：新键 + 旧键迁移")
    print("=" * 78)
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "config"
        cfg.write_text(
            '{"base_url":"http://127.0.0.1:9000","token":"TKN","timeout":30}',
            encoding="utf-8",
        )
        got = webshell_api.load_settings(cfg)
        print(f"  新键读取: base_url={got['base_url']} token={got['token']} timeout={got['timeout']}")
        check("新键 base_url/token/timeout 可读",
              got["base_url"] == "http://127.0.0.1:9000" and got["token"] == "TKN" and got["timeout"] == 30.0)

        cfg.write_text(
            '{"EASYSHELL_URL":"http://127.0.0.1:58090","EASYSHELL_TOKEN":"OLD-ES"}', encoding="utf-8"
        )
        got = webshell_api.load_settings(cfg)
        check("旧 EASYSHELL_* 键仍可读", got["base_url"].endswith(":58090") and got["token"] == "OLD-ES")

    for key, value in (
        ("MORELIAN_URL", "http://127.0.0.1:42115"),
        ("MORELIAN_USERNAME", "u"),
        ("MORELIAN_PASSWORD", "p"),
        ("MORELIAN_BASICAUTH", "Basic dTpw"),
        ("MORELIAN_TIMEOUT", "45"),
        ("MORELIAN_RPC_PATH", "/s/abc/x"),
    ):
        os.environ[key] = value
    try:
        got = webshell_api.load_settings(Path(tempfile.gettempdir()) / "no-such-config.json")
        print(f"  旧 MORELIAN_* 映射: base_url={got['base_url']} user={got['username']} "
              f"basic={'有' if got['basic_auth'] else '无'} timeout={got['timeout']} obsolete={got['obsolete']}")
        check("MORELIAN_URL → base_url", got["base_url"] == "http://127.0.0.1:42115")
        check("MORELIAN_USERNAME/PASSWORD → username/password", got["username"] == "u" and got["password"] == "p")
        check("MORELIAN_BASICAUTH → basic_auth", got["basic_auth"].startswith("Basic "))
        check("MORELIAN_TIMEOUT → timeout", got["timeout"] == 45.0)
        check("MORELIAN_RPC_PATH 已作废但仍被识别", "MORELIAN_RPC_PATH" in got["obsolete"])
    finally:
        for key in ("MORELIAN_URL", "MORELIAN_USERNAME", "MORELIAN_PASSWORD",
                    "MORELIAN_BASICAUTH", "MORELIAN_TIMEOUT", "MORELIAN_RPC_PATH"):
            os.environ.pop(key, None)

    print()
    print("=" * 78)
    print("5) easyshell_config.py：一套 MCP + 新键写入 + 旧条目收编")
    print("=" * 78)
    import easyshell_config as ec

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        saved_dir = ec._script_dir
        ec._script_dir = tmp_dir
        try:
            cfg_path = ec.save_local_config("http://127.0.0.1:8080", "TOK", "Basic eA==")
        finally:
            ec._script_dir = saved_dir
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        print(f"  config 新键: base_url={data['base_url']} token={data['token']} timeout={data['timeout']}")
        check("写入了新键 base_url/token/timeout",
              data["base_url"] == "http://127.0.0.1:8080" and data["token"] == "TOK" and data["timeout"] == 60)
        check("旧 EASYSHELL_* 键保留（向后兼容）", data["EASYSHELL_URL"] == "http://127.0.0.1:8080")
        check("config 里只有一个 mcpServers 条目", list(data["mcpServers"]) == ["easyshell"])
        check("config 声明 webshell 端点", data["webshell"]["rpc_path"] == "/prod-api/api/webshell/rpc")

        json_path = tmp_dir / "mcp.json"
        json_path.write_text(json.dumps({"mcpServers": {"morelian": {"url": "http://x"}, "other": {"k": 1}}}),
                             encoding="utf-8")
        ec._merge_json_mcp(json_path, ec.mcp_json_entry("http://127.0.0.1:8080", "TOK", None))
        servers = list(json.loads(json_path.read_text(encoding="utf-8"))["mcpServers"])
        print(f"  合并后 servers: {servers}")
        check("旧 morelian 条目被合并掉", "morelian" not in servers and "easyshell" in servers)

        toml = ('[mcp_servers.morelian]\ncommand = "python"\nargs = ["a"]\n\n'
                '[mcp_servers.easyshell]\ncommand = "python"\n\n[other]\nx = 1\n')
        cleaned = ec._strip_codex_easyshell(toml)
        print(f"  codex 清理后: {cleaned!r}")
        check("codex 配置里旧 mcp 段被清空", "mcp_servers" not in cleaned and "[other]" in cleaned)

    targets = ec.parse_targets("webshell")
    print(f"  --target webshell 展开: {targets}")
    check("--target webshell 覆盖三家客户端", {"cursor", "claude", "codex"} <= set(targets))
    check("已无 DSH 平台（执棋不接 DSH）", "dsh" not in targets and "dsh" not in ec.ALL_TARGETS)

    print()
    print("=" * 78)
    print("6) 一次调用一次 HTTP + 错误可定位（本地 mock 引擎，不联网）")
    print("=" * 78)
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    calls: list[tuple[str, dict, str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        mode = "ok"

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            calls.append((self.path, body, self.headers.get("Authorization2") or "", Handler.mode))
            if Handler.mode == "biz_error":
                payload = {"ok": False, "error": "会话不存在，请先连接"}
                code = 200
            else:
                payload = {"ok": True, "result": {"ok": True, "stdout": "uid=0(root)", "exitCode": 0}}
                code = 200
            raw = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args) -> None:  # 静音
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    api = webshell_api.WebShellAPI(f"http://127.0.0.1:{port}", token="TKN")
    try:
        result = asyncio.run(api.rpc("SimExec", "session-1", "id"))
        print(f"  返回: {result}")
        print(f"  实际发出请求: {len(calls)} 次 -> {calls[0][0]}")
        check("单次调用只发一次 HTTP", len(calls) == 1)
        check("RPC 路径正确", calls[0][0] == "/prod-api/api/webshell/rpc")
        check("鉴权头 Authorization2: Bearer", calls[0][2] == "Bearer TKN")
        check("请求体 {\"method\",\"args\"}", calls[0][1] == {"method": "SimExec", "args": ["session-1", "id"]})
        check("解析出 result", result.get("stdout") == "uid=0(root)")

        before = len(calls)
        try:
            asyncio.run(api.rpc("NotARealMethod", 1))
            check("非白名单方法被本地拦截", False, "居然没抛异常")
        except webshell_api.WebShellMethodError as exc:
            print(f"  白名单拦截: {exc}")
            check("非白名单方法被本地拦截", "不在引擎白名单" in str(exc))
        check("被拦截时不发 HTTP", len(calls) == before)

        Handler.mode = "biz_error"
        try:
            asyncio.run(api.rpc("SimExec", "session-x", "id"))
            check("业务失败会抛错", False)
        except webshell_api.WebShellError as exc:
            text = str(exc)
            print(f"  业务错误文案: {text}")
            check("错误含 method + HTTP 状态 + 后端原文",
                  "SimExec" in text and "HTTP 200" in text and "会话不存在，请先连接" in text)
    finally:
        srv.shutdown()
        api.close()

    print()
    print("=" * 78)
    print("7) project_overview：GET /mcp/project 一次拿全景（mock 后端，不联网）")
    print("=" * 78)

    class FakeEasyShellAPI:
        """只实现 get()：记录被请求的路径，返回预设的聚合响应。"""

        base_url = "http://mock-easyshell.local"

        def __init__(self, payload: dict) -> None:
            self.payload = payload
            self.paths: list[str] = []

        async def get(self, path: str, params: dict | None = None, **kw) -> dict:
            self.paths.append(path)
            return self.payload

    aggregate = {
        "code": 200,
        "status": 200,
        "data": {
            "counts": {
                "clientsTotal": 7,
                "clientsOnline": 3,
                "shells": 2,
                "tunnels": 4,
                "tunnelsRunning": 1,
                "credentials": 12,
                "sensitive": 5,
                "screenshots": 9,
                "listeners": 2,
                "webshells": 2,
                "webshellGroups": 1,
            },
            "engine": {"ready": True, "error": ""},
            "hints": [
                "植入体：easyshell_list_clients / easyshell_get_client",
                "WebShell：webshell_list_targets → webshell_connect → webshell_exec",
            ],
        },
    }
    fake = FakeEasyShellAPI(aggregate)
    saved_api = server._api
    server._api = fake
    try:
        out = asyncio.run(server.project_overview())
        print("  ---- 工具输出 ----")
        for line in out.splitlines():
            print(f"  {line}")
        def _line(text: str) -> str:
            return next((ln.strip() for ln in out.splitlines() if text in ln), "")

        print(f"  实际请求路径: {fake.paths}")
        check("project_overview 只发一次 GET mcp/project",
              fake.paths == ["mcp/project"], f"实际 {fake.paths}")
        check("输出含植入体计数", _line("植入体在线").endswith("3") and _line("植入体总数").endswith("7"))
        check("输出含凭据/敏感/监听器计数",
              _line("凭据").endswith("12")
              and _line("敏感信息").endswith("5")
              and _line("监听器").endswith("2"))
        check("输出含 WebShell 计数", _line("WebShell 目标").endswith("2") and _line("WebShell 分组").endswith("1"))
        check("输出含引擎状态", "WebShell 引擎" in out and "就绪" in out)
        check("输出含下一步 hints",
              "easyshell_list_clients" in out and "webshell_list_targets" in out)

        before = len(fake.paths)
        slim = asyncio.run(server.project_overview(include_webshell=False))
        print(f"  include_webshell=False 时请求数增量: {len(fake.paths) - before}（仍是一次）")
        check("include_webshell=False 隐藏 WebShell 计数与提示",
              "WebShell 目标" not in slim and "webshell_list_targets" not in slim)
        check("include_webshell=False 仍是一次 GET", len(fake.paths) == 2)
    finally:
        server._api = saved_api

    print()
    print("=" * 78)
    print("8) 隧道用途（purpose）+ 网站隧道（mock REST，不联网）")
    print("=" * 78)

    class FakeRestAPI:
        """记录所有 REST 调用：method / path / body，按路径返回预设响应。"""

        base_url = "http://mock-easyshell.local"

        def __init__(self) -> None:
            self.calls: list[tuple[str, str, object]] = []

        async def get(self, path: str, params: dict | None = None, **kw) -> dict:
            self.calls.append(("GET", path, params))
            if path == "client/clientslist":
                return {"status": 200, "data": {"list": [], "total": 0}}
            if path == "socks5/list":
                return {"status": 200, "data": {"list": []}}
            if path == "socks5/route":
                return {"status": 200, "data": {"routeChain": "", "hopCount": 1}}
            if path == "tunnel/site":
                return {"status": 200, "data": {"list": [
                    {"id": "st-1", "mode": "socks5", "shellId": "ws-1", "bindHost": "127.0.0.1",
                     "bindPort": 1080, "status": "running", "remark": "打内网 OA"},
                    {"id": "st-2", "mode": "http", "shellId": "ws-2", "bindPort": 8081,
                     "status": "stopped"},
                ]}}
            return {"status": 200, "data": {}}

        async def post(self, path: str, json_body: dict | None = None, **kw) -> dict:
            self.calls.append(("POST", path, json_body))
            if path == "tunnel/site/start":
                return {"status": 200, "data": {"id": "st-new", "listenAddr": "127.0.0.1:1080"}}
            return {"status": 200, "data": {}}

    rest = FakeRestAPI()
    saved_api = server._api
    server._api = rest
    try:
        # --- 8.1 网站隧道：purpose 为空必须本地拦截（0 次 HTTP）
        try:
            asyncio.run(server.site_tunnel_start(shell_id="ws-1", purpose=""))
            check("purpose 为空时本地拦截", False, "居然没有抛参数错误")
        except ValueError as exc:
            print(f"  空 purpose 拒绝: {exc}")
            check("purpose 为空时本地拦截（ValueError）", "purpose" in str(exc))
        check("被拦截时不发 HTTP", len(rest.calls) == 0, f"实际 {rest.calls}")

        # --- 8.2 purpose 非空：只发 1 次，body 带 remark
        out = asyncio.run(server.site_tunnel_start(
            shell_id="ws-1", mode="socks5", bind_port=1080, purpose="打内网 OA",
        ))
        print(f"  ---- site_tunnel_start 输出 ----\n  {out.replace(chr(10), chr(10) + '  ')}")
        print(f"  实际调用: {rest.calls}")
        check("site_tunnel_start 只发一次 HTTP", len(rest.calls) == 1)
        method, path, body = rest.calls[0]
        check("走 POST tunnel/site/start", (method, path) == ("POST", "tunnel/site/start"))
        check("body 带 remark", isinstance(body, dict) and body.get("remark") == "打内网 OA")
        check("body 带 shellId/mode/bindHost/bindPort",
              body.get("shellId") == "ws-1" and body.get("mode") == "socks5"
              and body.get("bindHost") == "127.0.0.1" and body.get("bindPort") == 1080)
        check("输出回显用途与 id", "用途: 打内网 OA" in out and "st-new" in out)

        # --- 8.3 主机隧道：purpose → Remark/Purpose（同时兼容两个键）
        rest.calls.clear()
        socks_out = asyncio.run(server.easyshell_start_socks5(uid="deadbeef", port=1089, purpose="横向打点"))
        print(f"  ---- start_socks5 输出 ----\n  {socks_out.replace(chr(10), chr(10) + '  ')}")
        starts = [c for c in rest.calls if c[1] == "socks5/start"]
        print(f"  socks5/start body: {starts[0][2] if starts else '（未调用）'}")
        check("easyshell_start_socks5 发了一次 socks5/start", len(starts) == 1)
        sock_body = starts[0][2] if starts else {}
        check("socks5/start body 带 Remark 与 Purpose",
              sock_body.get("Remark") == "横向打点" and sock_body.get("Purpose") == "横向打点")
        check("start_socks5 输出回显用途", "横向打点" in socks_out)

        # --- 8.4 列表：含用途列，空用途显示「未填写」
        rest.calls.clear()
        listing = asyncio.run(server.site_tunnel_list())
        print(f"  ---- site_tunnel_list 输出 ----\n  {listing.replace(chr(10), chr(10) + '  ')}")
        check("site_tunnel_list 走 GET tunnel/site", rest.calls and rest.calls[0][:2] == ("GET", "tunnel/site"))
        check("列表含用途/未填写", "打内网 OA" in listing and "未填写" in listing)

        # --- 8.5 停止：POST tunnel/site/stop，body {id}
        rest.calls.clear()
        stop_out = asyncio.run(server.site_tunnel_stop("st-1"))
        print(f"  停止输出: {stop_out}")
        print(f"  实际调用: {rest.calls}")
        check("site_tunnel_stop 只发一次 POST", len(rest.calls) == 1)
        method, path, body = rest.calls[0]
        check("走 POST tunnel/site/stop 且 body={id}",
              (method, path) == ("POST", "tunnel/site/stop") and body == {"id": "st-1"})
    finally:
        server._api = saved_api

    print()
    print("=" * 78)
    print("9) Node 载荷（NodeDynamicPayload）：payload 名透传 + 默认加密器")
    print("=" * 78)

    import tempfile as _tempfile

    import base64 as _b64

    class FakeShellAPI:
        """只实现 rpc()：记录 (method, args, kwargs)，按方法返回预设值。"""

        def __init__(self) -> None:
            self.calls: list[tuple[str, tuple, dict]] = []

        async def rpc(self, method: str, *args, **kwargs):
            self.calls.append((method, args, kwargs))
            if method == "PayloadLoaderDownloadFromForm":
                return {
                    "fileName": "abc_nodedynamicpayload_node_aes_base64.js",
                    "contentBase64": _b64.b64encode(b"#!/usr/bin/env node\n").decode(),
                }
            if method == "SaveShell":
                return "node-shell-id"
            if method == "GeneratePayloadLoaderByForm":
                return "loaders/abc_nodedynamicpayload_node_aes_base64.js"
            if method == "GetPayloadNames":
                return ["PhpDynamicPayload", "JavaDynamicPayload", "NodeDynamicPayload"]
            if method == "GetCryptionNames":
                name = args[0] if args else ""
                return {
                    "PhpDynamicPayload": ["PHP_XOR_BASE64", "PHP_AES_XOR_BASE64"],
                    "JavaDynamicPayload": ["JAVA_AES_BASE64"],
                    "NodeDynamicPayload": ["NODE_AES_BASE64", "NODE_XOR_BASE64"],
                }.get(name, [])
            return None

    fake = FakeShellAPI()
    saved_tools_api = webshell_tools._api
    webshell_tools._api = fake
    tool_fn = server.mcp._tool_manager._tools["webshell_generate_loader"].fn
    add_fn = server.mcp._tool_manager._tools["webshell_add_target"].fn
    try:
        with _tempfile.TemporaryDirectory() as tmp:
            out = asyncio.run(tool_fn(
                payload="NodeDynamicPayload", cryption="", password="p",
                url="http://127.0.0.1:41888/", secret_key="k",
                output_path=str(Path(tmp) / "shell.js"),
            ))
            print(f"  ---- webshell_generate_loader 输出 ----\n  {out.replace(chr(10), chr(10) + '  ')}")
            method, args, _ = fake.calls[0]
            form = args[0] if args else {}
            check("走 PayloadLoaderDownloadFromForm", method == "PayloadLoaderDownloadFromForm")
            check("payload 名原样透传", form.get("payload") == "NodeDynamicPayload",
                  repr(form.get("payload")))
            check("Node 未填 cryption 时补 NODE_AES_BASE64", form.get("cryption") == "NODE_AES_BASE64",
                  repr(form.get("cryption")))
            check("产物按 output_path 落盘", (Path(tmp) / "shell.js").exists())

        fake.calls.clear()
        out2 = asyncio.run(add_fn({"url": "http://127.0.0.1:41888/", "password": "p", "secretKey": "k",
                                   "payload": "NodeDynamicPayload", "cryption": "",
                                   "encoding": "UTF-8"}))
        print(f"  ---- webshell_add_target 输出 ----\n  {out2.replace(chr(10), chr(10) + '  ')}")
        method2, args2, _ = fake.calls[0]
        saved_form = args2[0] if args2 else {}
        check("走 SaveShell", method2 == "SaveShell")
        check("SaveShell 里 payload 名原样透传", saved_form.get("payload") == "NodeDynamicPayload",
              repr(saved_form.get("payload")))
        check("SaveShell 里 cryption 补默认值", saved_form.get("cryption") == "NODE_AES_BASE64",
              repr(saved_form.get("cryption")))
        check("返回新建目标 id", "node-shell-id" in out2)
    finally:
        webshell_tools._api = saved_tools_api

    print()
    print("=" * 78)
    print("10) webshell_list_payloads（脚本类型 / 加密器清单）")
    print("=" * 78)

    fake2 = FakeShellAPI()
    saved_tools_api = webshell_tools._api
    webshell_tools._api = fake2
    list_fn = server.mcp._tool_manager._tools["webshell_list_payloads"].fn
    try:
        table = asyncio.run(list_fn())
        print(f"  ---- 总表 ----\n  {table.replace(chr(10), chr(10) + '  ')}")
        check("总表列出 3 种脚本类型",
              all(n in table for n in ("PhpDynamicPayload", "JavaDynamicPayload", "NodeDynamicPayload")))
        check("总表带各类型加密器", "PHP_AES_XOR_BASE64" in table and "NODE_XOR_BASE64" in table)
        check("总表写明密钥/编码规则", "密钥" in table and "UTF-8/GBK" in table)

        fake2.calls.clear()
        detail = asyncio.run(list_fn("JavaDynamicPayload"))
        print(f"  ---- Java 详情 ----\n  {detail.replace(chr(10), chr(10) + '  ')}")
        check("详情带落地扩展名与命名空间", ".jsp / .jspx" in detail and "jakarta" in detail)
        check("详情给出生成调用模板", "webshell_generate_loader(" in detail and "JAVA_AES_BASE64" in detail)
        check("详情查询走引擎 GetCryptionNames",
              any(m == "GetCryptionNames" and a[:1] == ("JavaDynamicPayload",) for m, a, _ in fake2.calls),
              str(fake2.calls))

        bad = asyncio.run(list_fn("NotAPayload"))
        check("未知类型返回可用清单", "未知脚本类型" in bad and "PhpDynamicPayload" in bad)
    finally:
        webshell_tools._api = saved_tools_api

    print()
    print("=" * 78)
    if FAILS:
        print(f"FAILED: {len(FAILS)} 项 -> {FAILS}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
