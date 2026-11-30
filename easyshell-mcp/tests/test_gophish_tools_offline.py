"""离线回归：gophish MCP 工具（路径拼接 / 明文 JSON / 结果渲染）。

不依赖真实 TeamServer：起一个本地假 HTTP 服务，验证 MCP 工具发出的
`/prod-api/api/gophish/api/*` 请求形状，以及返回文本的渲染。
真实服务联调需 TeamServer 在跑（`easyshell_server -p 58090`）。

运行：python tests/test_gophish_tools_offline.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MCP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, MCP_DIR)

import server as S  # noqa: E402
from easyshell_api import EasyShellAPI  # noqa: E402

HITS: list[tuple[str, str, str]] = []

CANNED = {
    "/prod-api/api/gophish/api/campaigns/1/results": {
        "id": 1,
        "name": "2026Q4 演练",
        "status": "In progress",
        "results": [
            {"id": "r1", "email": "a@example.com", "status": "Email Sent"},
            {"id": "r2", "email": "b@example.com", "status": "Clicked Link"},
        ],
        "timeline": [
            {
                "email": "a@example.com",
                "message": "Submitted Data",
                "details": json.dumps({"username": "a", "password": "P@ss", "__original_url": "http://x"}),
            },
            {"email": "b@example.com", "message": "Clicked Link", "details": ""},
        ],
    },
    "/prod-api/api/gophish/api/campaigns/1/summary": {
        "id": 1,
        "stats": {"sent": 2, "opened": 1, "clicked": 1, "submitted_data": 1,
                  "email_reported": 0, "error": 0},
    },
    "/prod-api/api/gophish/api/campaigns/summary": {
        "stats": {"sent": 2, "opened": 1, "clicked": 1, "submitted_data": 1,
                  "email_reported": 0, "error": 0},
    },
    "/prod-api/api/gophish/api/smtp/1": {
        "id": 1, "name": "Corp", "host": "smtp.example.com:465",
        "from_address": "it@example.com", "username": "u", "password": "p",
    },
    "/prod-api/api/gophish/api/templates/1": {
        "id": 1, "name": "T1", "subject": "S", "html": "<p>x</p>",
    },
    "/prod-api/api/gophish/api/util/send_test_email": {"success": True, "message": "Email sent!"},
    "/prod-api/api/gophish/api/campaigns/1/complete": {"success": True},
    "/prod-api/api/gophish/api/groups/": {"id": 7, "name": "财务部"},
    "/prod-api/api/gophish/api/import/group": [{"email": "a@example.com", "first_name": "三", "last_name": "张"}],
}

LIST_ENDPOINTS = {
    "/prod-api/api/gophish/api/smtp/": [{"id": 1, "name": "Corp", "host": "smtp.example.com:465",
                                         "from_address": "it@example.com", "username": "u"}],
    "/prod-api/api/gophish/api/campaigns/": [],
    "/prod-api/api/gophish/api/groups/": [],
    "/prod-api/api/gophish/api/templates/": [],
    "/prod-api/api/gophish/api/pages/": [],
}


class FakeTeamServer(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 静音
        pass

    def _send(self, payload, code=200):
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        HITS.append((self.command, self.path, body[:300].decode("utf-8", "replace")))
        path = self.path.split("?")[0]
        if self.command in ("GET", "POST") and path in CANNED:
            return self._send(CANNED[path])
        if self.command == "GET" and path in LIST_ENDPOINTS:
            return self._send(LIST_ENDPOINTS[path])
        return self._send({"success": False, "message": "unexpected " + path}, 404)

    do_GET = do_POST = do_PUT = do_DELETE = _handle


def run_with_fake_server(coro_fn):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeTeamServer)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    api = EasyShellAPI(f"http://127.0.0.1:{port}", token="dummy")

    async def _noop():
        return None

    api.ensure_public_key = _noop  # 假服务不提供 RSA 公钥
    S._api = api
    try:
        return asyncio.run(coro_fn())
    finally:
        srv.shutdown()


async def _collect():
    out = {
        "list_smtp": await S.easyshell_gophish_list("smtp"),
        "get_smtp": await S.easyshell_gophish_list("smtp", 1),
        "create_group": await S.easyshell_gophish_create(
            "groups", '{"name":"财务部","targets":[{"email":"a@example.com"}]}'
        ),
        "results": await S.easyshell_gophish_campaign_results(1),
        "send_test": await S.easyshell_gophish_send_test_email(
            1, "me@example.com", template_id=1, url="https://phish.example.com"
        ),
        "control": await S.easyshell_gophish_campaign_control("complete", 1),
        "dashboard": await S.easyshell_gophish_dashboard(),
        "import_group": await S.easyshell_gophish_import_group(
            "First Name,Email\n三,a@example.com", "财务部"
        ),
        "bad_resource": await S.easyshell_gophish_list("nope"),
        "bad_json": await S.easyshell_gophish_create("groups", "{oops"),
    }
    return out


def main():
    out = run_with_fake_server(_collect)

    assert "smtp: 1 条" in out["list_smtp"], out["list_smtp"]
    assert '"host": "smtp.example.com:465"' in out["get_smtp"], out["get_smtp"]
    assert "已创建 groups #7" in out["create_group"], out["create_group"]
    assert "捕获提交 1 条" in out["results"], out["results"]
    assert "__original_url" not in out["results"], out["results"]
    assert "Email sent!" in out["send_test"], out["send_test"]
    assert "已执行 complete" in out["control"], out["control"]
    assert "campaigns: 0 条" in out["dashboard"], out["dashboard"]
    assert "已建组 #7" in out["import_group"], out["import_group"]
    assert "resource 必须是" in out["bad_resource"], out["bad_resource"]
    assert "payload 不是合法 JSON" in out["bad_json"], out["bad_json"]

    paths = [(m, p) for m, p, _ in HITS]
    # 集合路径必须带尾斜杠，单对象不带
    assert ("GET", "/prod-api/api/gophish/api/smtp/") in paths, paths
    assert ("GET", "/prod-api/api/gophish/api/smtp/1") in paths, paths
    assert ("POST", "/prod-api/api/gophish/api/groups/") in paths, paths
    assert ("POST", "/prod-api/api/gophish/api/util/send_test_email") in paths, paths
    # 明文 JSON：body 就是原始对象，不是 {encrypted:...} 信封
    create_body = next(b for m, p, b in HITS if p.endswith("/api/groups/") and b)
    assert create_body.startswith('{"name"'), create_body
    assert "encrypted" not in create_body, create_body

    print("离线回归通过：%d 次请求 / %d 个工具调用" % (len(HITS), len(out)))
    for m, p, b in HITS:
        print(f"  {m} {p}")


if __name__ == "__main__":
    main()
