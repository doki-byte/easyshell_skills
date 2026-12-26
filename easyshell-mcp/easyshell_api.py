"""EasyShell TeamServer 控制台 API 客户端（AES-GCM + RSA-OAEP，与 Web 前端一致）。"""

from __future__ import annotations

import base64
import json
import os
import secrets
from typing import Any, Optional

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API_PREFIX = os.environ.get("EASYSHELL_API_PREFIX", "/prod-api/api").rstrip("/")

# 平台同源反代走 HTTPS（自签），MCP 侧允许关掉证书校验：EASYSHELL_INSECURE_TLS=1
_INSECURE = os.environ.get("EASYSHELL_INSECURE_TLS", "").strip().lower() in ("1", "true", "yes", "on")

# 共享 httpx.AsyncClient：MCP 一次会话会连发十几个 API，每次新建 client 等于每次都重新
# 建连（走 https 还要重新握手）。这里复用同一个连接池（keep-alive），并且不把 client 关掉。
_shared_client = None


def _client() -> "httpx.AsyncClient":
    global _shared_client
    if _shared_client is None:
        _shared_client = httpx.AsyncClient(
            timeout=60.0,
            verify=not _INSECURE,
            limits=httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=90.0),
            follow_redirects=True,
        )
    return _shared_client
AES_KEY_LEN = 32
GCM_IV_LEN = 12


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.strip())


class EasyShellAPI:
    """封装 EasyShell 控制台 REST API（含载荷加解密）。"""

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        basic_auth: Optional[str] = None,
        timeout: float = 60.0,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.basic_auth = basic_auth
        self.timeout = timeout
        self.username = username
        self.password = password
        self._public_key = None
        self._login_lock = None

    @property
    def api_root(self) -> str:
        return f"{self.base_url}{API_PREFIX}"

    def _auth_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization2"] = f"Bearer {self.token}"
        if self.basic_auth:
            headers["Authorization"] = self.basic_auth
        return headers

    async def fetch_public_key(self) -> None:
        # 控制台开了 HTTP Basic 时，公钥端点也要带凭据，否则 401（2026-11 实测）。
        client = _client()
        if True:
            r = await client.get(f"{self.api_root}/crypto/public-key", headers=self._auth_headers())
            r.raise_for_status()
            data = r.json()
        pem = (data.get("data") or {}).get("public_key", "").strip()
        if not pem:
            raise RuntimeError("无法获取 API RSA 公钥")
        self._public_key = serialization.load_pem_public_key(pem.encode("utf-8"))

    async def ensure_public_key(self) -> None:
        if self._public_key is None:
            await self.fetch_public_key()

    def _rsa_encrypt(self, data: bytes) -> str:
        if self._public_key is None:
            raise RuntimeError("RSA 公钥未加载")
        enc = self._public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return _b64(enc)

    def _aes_encrypt(self, key: bytes, iv: bytes, plain: bytes) -> str:
        return _b64(AESGCM(key).encrypt(iv, plain, None))

    def _aes_decrypt(self, key: bytes, iv_b64: str, payload_b64: str) -> bytes:
        iv = _b64d(iv_b64)
        payload = _b64d(payload_b64)
        return AESGCM(key).decrypt(iv, payload, None)

    def _encrypt_body(self, body: Any) -> tuple[dict[str, Any], bytes]:
        key = secrets.token_bytes(AES_KEY_LEN)
        iv = secrets.token_bytes(GCM_IV_LEN)
        plain = json.dumps(body if body is not None else {}, ensure_ascii=False).encode("utf-8")
        return {
            "encrypted": True,
            "key": self._rsa_encrypt(key),
            "iv": self._rsa_encrypt(iv),
            "payload": self._aes_encrypt(key, iv, plain),
        }, key

    def _build_get_headers(self) -> tuple[dict[str, str], bytes]:
        key = secrets.token_bytes(AES_KEY_LEN)
        iv = secrets.token_bytes(GCM_IV_LEN)
        headers = {
            "X-Encrypted": "1",
            "X-Enc-Key": self._rsa_encrypt(key),
            "X-Enc-IV": self._rsa_encrypt(iv),
        }
        return headers, key

    def _encrypt_query_params(self, aes_key: bytes, params: dict[str, Any]) -> str:
        iv = secrets.token_bytes(GCM_IV_LEN)
        plain = json.dumps(params or {}, ensure_ascii=False).encode("utf-8")
        envelope = {
            "encrypted": True,
            "iv": _b64(iv),
            "payload": self._aes_encrypt(aes_key, iv, plain),
        }
        return _b64(json.dumps(envelope, separators=(",", ":")).encode("utf-8"))

    def _decrypt_response(self, resp_json: Any, aes_key: bytes) -> Any:
        if isinstance(resp_json, dict) and resp_json.get("encrypted") and resp_json.get("payload"):
            plain = self._aes_decrypt(aes_key, resp_json["iv"], resp_json["payload"])
            return json.loads(plain.decode("utf-8"))
        return resp_json


    async def ensure_auth(self) -> None:
        """没有 token 就用配置的账号密码登录一次（自动刷新，不再需要人工贴 JWT）。"""
        if self.token:
            return
        if not (self.username and self.password):
            return
        import asyncio as _asyncio

        if self._login_lock is None:
            self._login_lock = _asyncio.Lock()
        async with self._login_lock:
            if self.token:
                return
            self.token = await self.login(self.username, self.password)

    async def refresh_auth(self) -> None:
        """强制重登（服务端返回 401 时调用）。"""
        self.token = None
        await self.ensure_auth()

    async def login(self, username: str, password: str) -> str:
        await self.ensure_public_key()
        body = {"username": username, "password": password}
        envelope, aes_key = self._encrypt_body(body)
        headers = {"Content-Type": "application/json"}
        if self.basic_auth:
            headers["Authorization"] = self.basic_auth
        client = _client()
        if True:
            r = await client.post(
                f"{self.api_root}/users/login",
                headers=headers,
                json=envelope,
            )
            r.raise_for_status()
            data = self._decrypt_response(r.json(), aes_key)
        token = (data.get("data") or {}).get("token")
        if not token:
            raise RuntimeError(f"登录失败: {data}")
        self.token = token
        return token

    async def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: Optional[dict[str, Any]] = None,
        skip_encrypt: bool = False,
        plain_query: bool = False,
        timeout: Optional[float] = None,
    ) -> Any:
        """发起控制台 API 请求。

        - POST/PUT/PATCH + json_body：AES-GCM 加密请求体（服务端强制要求）。
        - GET/DELETE：RSA 传 AES key/iv 头；params 经 X-Enc-Params 加密进 header。
        - DELETE + json_body：body 走明文 JSON + 加密头（与 easyshell_web 一致），响应仍加密。
        - plain_query=True：服务端跳过加密的二进制 GET（如 client/screen/history/file），
          query 直接明文、不带 X-Enc-* 头、响应不加密。
        """
        await self.ensure_public_key()
        # token 失效就用配置的账号密码自动重登（2026-11 用户要求：MCP 失效要能自愈）
        await self.ensure_auth()
        method = method.upper()
        url = f"{self.api_root}/{path.lstrip('/')}"
        headers = self._auth_headers()
        aes_key: Optional[bytes] = None
        content: Any = None

        if plain_query:
            # 对应服务端 shouldSkipAPICrypto 的 isBinaryDownloadPath：仅需 JWT，明文 query
            if json_body is not None:
                headers["Content-Type"] = "application/json"
                content = json_body
        elif skip_encrypt:
            if json_body is not None:
                headers["Content-Type"] = "application/json"
                content = json_body
        elif method in ("POST", "PUT", "PATCH") and json_body is not None:
            envelope, aes_key = self._encrypt_body(json_body)
            headers["Content-Type"] = "application/json"
            headers["X-Encrypted"] = "1"
            content = envelope
        elif method == "DELETE" and json_body is not None:
            # EasyShell DELETE：body 不加密（decryptIncoming 只处理 POST/PUT/PATCH），明文 JSON
            enc_headers, aes_key = self._build_get_headers()
            headers.update(enc_headers)
            headers["Content-Type"] = "application/json"
            content = json_body
        elif method in ("GET", "DELETE", "POST"):
            enc_headers, aes_key = self._build_get_headers()
            headers.update(enc_headers)
            if params:
                headers["X-Enc-Params"] = self._encrypt_query_params(aes_key, params)
                params = None

        client = _client()
        if True:
            r = await client.request(method, url, headers=headers, json=content, params=params)
            if r.status_code == 401 and (self.username and self.password):
                # token 过期：用账号密码重登一次再重放（MCP 自愈，不需要人工换 token）
                await self.refresh_auth()
                retry_headers = dict(headers)
                retry_headers.update(self._auth_headers())
                r = await client.request(method, url, headers=retry_headers, json=content, params=params)
            if r.status_code >= 400 and aes_key is not None:
                # 服务端错误响应体同样走 crw 加密（envelope），先尝试解密出明文错误再返回，
                # 便于调用方展示 error 文案（如截屏 502/503/504）。
                try:
                    err_json = r.json()
                    if isinstance(err_json, dict) and err_json.get("encrypted") and err_json.get("payload"):
                        return self._decrypt_response(err_json, aes_key)
                except Exception:
                    pass
            r.raise_for_status()
            if not r.content:
                return {}
            try:
                resp_json = r.json()
            except json.JSONDecodeError:
                return r.content
        if aes_key is not None:
            return self._decrypt_response(resp_json, aes_key)
        return resp_json

    async def get(self, path: str, params: Optional[dict[str, Any]] = None, **kw: Any) -> Any:
        return await self.request("GET", path, params=params, **kw)

    async def post(self, path: str, json_body: Any = None, **kw: Any) -> Any:
        return await self.request("POST", path, json_body=json_body, **kw)

    async def upload_multipart(
        self,
        path: str,
        *,
        fields: dict[str, str],
        file_field: str,
        file_content: bytes,
        filename: str,
        params: Optional[dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """multipart 上传（与 Web 前端一致，跳过 AES 加密）。"""
        await self.ensure_public_key()
        url = f"{self.api_root}/{path.lstrip('/')}"
        headers = self._auth_headers()
        files = {file_field: (filename, file_content)}
        async with httpx.AsyncClient(timeout=timeout or self.timeout) as client:
            r = await client.post(url, headers=headers, params=params, data=fields, files=files)
            r.raise_for_status()
            if not r.content:
                return {}
            try:
                return r.json()
            except json.JSONDecodeError:
                return r.content

    async def download_binary(
        self,
        path: str,
        *,
        json_body: Any = None,
        params: Optional[dict[str, Any]] = None,
        plain_query: bool = False,
        timeout: Optional[float] = None,
    ) -> bytes:
        """下载二进制响应（GenServer/shellcode/截屏归档图等）。

        - json_body 提供时走 POST + AES 加密（GenServer、downloaded_file、stageless 等）。
        - 但对服务端 `middleware.isBinaryDownloadPath` 白名单里的 POST 路径，整条中间件被跳过，
          body 必须发明文 JSON（发加密信封会让 handler 只看到空结构体，例如 shellcode 生成报
          "arch only supports windows_amd64..."）——见 _is_binary_download_post。
        - plain_query=True 时走明文 GET（client/screen/history/file 等服务端跳过加密的路径），
          只带 JWT，params 直接作为 URL query。
        """
        await self.ensure_public_key()
        url = f"{self.api_root}/{path.lstrip('/')}"
        headers = self._auth_headers()
        aes_key: Optional[bytes] = None
        content: Any = None
        method = "POST" if (json_body is not None and not plain_query) else "GET"

        if plain_query:
            pass  # 明文 query：不生成任何 X-Enc-* 头
        elif method == "POST" and json_body is not None and _is_binary_download_post(path):
            headers["Content-Type"] = "application/json"
            content = json_body
        elif method == "POST" and json_body is not None:
            envelope, aes_key = self._encrypt_body(json_body)
            headers["Content-Type"] = "application/json"
            headers["X-Encrypted"] = "1"
            content = envelope
        elif method == "GET":
            enc_headers, aes_key = self._build_get_headers()
            headers.update(enc_headers)
            if params:
                headers["X-Enc-Params"] = self._encrypt_query_params(aes_key, params)
                params = None

        async with httpx.AsyncClient(timeout=timeout or self.timeout) as client:
            r = await client.request(method, url, headers=headers, json=content, params=params)
            r.raise_for_status()
            ct = (r.headers.get("content-type") or "").lower()
            if "application/json" in ct or (r.content and r.content[:1] == b"{"):
                try:
                    resp_json = r.json()
                    if aes_key is not None:
                        resp_json = self._decrypt_response(resp_json, aes_key)
                    if isinstance(resp_json, dict):
                        err = resp_json.get("error") or resp_json.get("message")
                        data = resp_json.get("data")
                        if resp_json.get("status") not in (200, None) or err:
                            raise RuntimeError(str(err or data or resp_json))
                except json.JSONDecodeError:
                    pass
            return r.content


# 服务端 internal/middleware/api_crypto.go 的 isBinaryDownloadPath：这些 POST 路径整条跳过
# 请求/响应加密，body 必须是明文 JSON（否则 handler 收到加密信封，等于空结构体）。
_BINARY_DOWNLOAD_POST_PATHS = (
    "client/GenServer",
    "client/downloads/downloaded_file",
    "client/screen/history/export",
    "shellcode/stageless",
    "shellcode/stage",
    "shellcode/listener-implant",
)


def _is_binary_download_post(path: str) -> bool:
    rel = str(path).strip().lstrip("/").split("?")[0]
    return rel in _BINARY_DOWNLOAD_POST_PATHS


def client_from_env() -> EasyShellAPI:
    base = os.environ.get("EASYSHELL_URL", "http://127.0.0.1:8080")
    token = os.environ.get("EASYSHELL_TOKEN") or None
    basic = os.environ.get("EASYSHELL_BASICAUTH")
    user = os.environ.get("EASYSHELL_USERNAME")
    pwd = os.environ.get("EASYSHELL_PASSWORD")
    if basic and not (user and pwd):
        # 从 Basic 头反解出账号密码，保证「token 失效可自动重登」
        import base64 as _b64
        try:
            raw = _b64.b64decode(basic.split(None, 1)[1]).decode("utf-8")
            user, _, pwd = raw.partition(":")
        except Exception:
            pass
    return EasyShellAPI(base, token=token, basic_auth=basic, username=user, password=pwd)
