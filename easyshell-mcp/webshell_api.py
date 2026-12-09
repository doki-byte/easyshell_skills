"""EasyShell 内嵌 WebShell（原 MoreLian）RPC 客户端 —— 合并后的唯一 WebShell 通道。

## 为什么只有这一条通道

MoreLian 已作为库内嵌进 `easyshell_server`，宿主把它原来的 Wails App 方法收敛成**一个**
HTTP RPC 端点：

    POST /prod-api/api/webshell/rpc
    Authorization2: Bearer <EasyShell JWT>
    {"method": "SimExec", "args": ["<sessionId>", "whoami"]}
    → {"ok": true, "result": ...} / {"ok": false, "error": "..."}

这条路径**免 AES 信封**（明文 JSON，直接 POST），所以客户端不需要 RSA/AES、不需要
morelian 的 `rpc_url`/HTTP Basic/WebLogin Cookie/派生端口，也不需要解析 `__WSURF__`。
鉴权与 EasyShell 控制台完全同一套 JWT（`Authorization2: Bearer ...`，也支持 `?token=`）。

## 与旧 morelian_api.py 的差别

| 旧 morelian_api.py | 现在 |
|--------------------|------|
| httpx + 三跳认证（Basic → WebLogin Cookie → 派生 rpcPath） | requests.Session + 一个固定路径 + 一个 JWT |
| 每次发现 surface 都要 GET index.html | 无发现流程，RPC 路径固定 |
| 无 HTTP 状态语义（一律 200 看 body） | 仍然主要看 body 的 ok，但错误信息会带上 HTTP 状态与后端的 error 原文 |
| 默认端口按机器码派生、必须手填 base_url | 复用 EasyShell 的 `base_url` |

## 两个概念别混

- **目标 id（shellID）**：目标列表里那一行，`TestShellConnection` / `GetShell` / `DeleteShell` 只认它。
- **会话 id（sessionID）**：`ConnectSim(shellID)` 现场生成的 UUID，所有 `Sim*` 方法只认它。

本模块把两者的映射缓存在进程内：工具层统一收 `session_id` 参数，传目标 id 也能自动建会话。
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Optional

import requests
from requests.adapters import HTTPAdapter

# ---------------------------------------------------------------------------
# 路径与白名单
# ---------------------------------------------------------------------------

# 宿主路由：easyshell_server/internal/httproute/routers.go → protected.Group("/webshell")
DEFAULT_RPC_PATH = "/prod-api/api/webshell/rpc"
DEFAULT_META_PATH = "/prod-api/api/webshell/meta"

# 引擎白名单的权威源（只读，不改 Go 仓库）。可用 EASYSHELL_ALLOWLIST_PATH 覆盖。
DEFAULT_ALLOWLIST_PATH = (
    Path(__file__).resolve().parents[2]
    / "easyshell_server"
    / "internal"
    / "morelian"
    / "backend"
    / "api"
    / "web_rpc_allowlist.go"
)

# 白名单条目形如： "GetShell": {},
_ENTRY_RE = re.compile(r'"([A-Za-z0-9_]+)"\s*:\s*\{\}')

# Go 文件读不到时的兜底（与 web_rpc_allowlist.go 同源，178 个；测试会校验两者一致）。
FALLBACK_ALLOWLIST: frozenset[str] = frozenset({
    "ActivateLicense", "AddGroup", "AppVersion", "AppendCommandHistory",
    "AuditClear", "AuditPrune", "AuditQuery", "AuditStats",
    "ClearBatchTestResults", "ClearCommandHistory", "ClearHttpsProxyCerts", "CloseSim",
    "ConnectSim", "DBDialectInfo", "DatabaseBrowse", "DatabaseQueryDirect",
    "DefaultDBPort", "DeleteBatchTestResult", "DeleteC2Profile", "DeleteCommandHistoryEntry",
    "DeleteDBConfig", "DeleteGroup", "DeleteShell", "EasyShellLaunch",
    "EasyShellListClients", "EasyShellListeners", "EasyShellPrepareOnline", "EasyShellSaveConfig",
    "EasyShellStatus", "EmbeddedGodzillaJavaClasssBase64", "EmbeddedGodzillaJavaClasssBase64Flavor", "ExecuteExternalPlugin",
    "ExportC2Profile", "ExportShellShareLink", "FeatureGateStatusJSON", "GenerateConnectScript",
    "GenerateHttpsProxyRootCert", "GeneratePayloadLoader", "GeneratePayloadLoaderByForm", "GetAppBaseDir",
    "GetC2ProfileText", "GetC2Profiles", "GetCryptionNames", "GetExternalPluginDirectory",
    "GetExternalPluginEntryCount", "GetExternalPluginOverridePolicy", "GetExternalPluginReloadReport", "GetGodzillaRuntimeLibraryPath",
    "GetGodzillaRuntimeRemotePathHint", "GetGodzillaVendorSearchRoots", "GetHttpRelayStatus", "GetIpDbStatus",
    "GetIpLocations", "GetMachineCode", "GetManageTabs", "GetPayloadNames",
    "GetPluginMetas", "GetRemoteOSType", "GetSetting", "GetShell",
    "GetSocksRelayStatus", "GetSpecialDropper", "GetTargetCache", "GetTerminalStatus",
    "HasEmbeddedGodzillaJnaJar", "ImportC2Profiles", "ImportCommandHistory", "ImportGodzillaRuntimeJarFromBase64",
    "ImportShellShareLink", "IpDbOpenDataDir", "IpDbSetPath", "JavaMemoryShellDeploy",
    "JavaMemoryShellUnload", "JavaPluginIncludeRun", "JavaPluginInvoke", "ListAllSettings",
    "ListBatchTestResults", "ListBuiltinUserAgents", "ListC2ProfileDetails", "ListDBConfigs",
    "ListGodzillaRuntimeJars", "ListGroups", "ListLoaderDisguisePresets", "ListLoaderDisguiseVariantModes",
    "ListPluginResults", "ListShells", "ListShellsPage", "ListSpecialDroppers",
    "ListSupportedDBTypes", "LoadCommandHistory", "LoadExternalPluginsFromFile", "LoadExternalPluginsFromJSON",
    "MarkDBConfigUsed", "MergeExternalPluginsFromFile", "MergeExternalPluginsFromJSON", "MySQLQueryDirect",
    "PayloadLoaderDownloadFromForm", "PreviewShellShareLink", "ProgramDefaultReqWrap", "ProtocolHandshakeStatus",
    "PruneBatchTestResults", "PushFileViaDropper", "PushGodzillaRuntimeJarToRemote", "RefreshLicenseNow",
    "ReloadExternalPlugins", "ReloadIpDb", "RenameGroup", "ResyncGodzillaRuntimeFromVendor",
    "RunConnectScript", "SaveBatchTestResults", "SaveC2ProfileText", "SaveConnectScriptBySession",
    "SaveDBConfig", "SavePayloadLoaderByShell", "SaveShell", "SaveTargetCacheExec",
    "SaveTargetCacheRuntime", "SetExternalPluginOverridePolicy", "SetSetting", "SimBigFileDownloadRange",
    "SimBigFileSize", "SimBigFileSupports", "SimBigFileUploadBase64", "SimBypassDisableFunctions",
    "SimBypassOpenBasedir", "SimChmodFile", "SimCopyFile", "SimCreateZip",
    "SimDeleteFile", "SimExec", "SimFileRemoteDownload", "SimGetExecPanelContext",
    "SimGetTargetRuntimeInfo", "SimHttpProxyRequest", "SimJavaScreenPNGBase64", "SimListDir",
    "SimListDirPage", "SimListServices", "SimListWindowsDrives", "SimMoveFile",
    "SimNewDir", "SimNewFile", "SimPing", "SimPortScan",
    "SimProcessList", "SimReadFile", "SimReadFileBase64", "SimRemoteDownloadProgress",
    "SimSaveRemoteFileLocallyChunked", "SimSaveRemoteFileOpenLocally", "SimSetFileAttr", "SimTouchRemoteFile",
    "SimUnzip", "SimUploadBinaryBase64", "SimUploadFile", "SimUploadLocalFileChunked",
    "SimWebShellScan", "StartHttpRelayProxy", "StartSocksRelayProxy", "StartTerminalSession",
    "StopHttpRelayProxy", "StopSocksRelayProxy", "StopTerminalSession", "TerminalExec",
    "TestShellConnection", "TestShellForm", "UpdateCommandHistoryOutput", "UploadSpecialDropper",
    "ValidateShellForm", "WebHostStatusJSON", "WebSSOCreateLoginURL", "WebSSORotateToken",
    "WebSSOSaveSettings", "WebSSOSettingsJSON", "WebUserDelete", "WebUserSave",
    "WebUserSetDisabled", "WriteEmbeddedGodzillaJnaJarToRuntime",
})

_allowlist_cache: Optional[frozenset[str]] = None


def parse_allowlist_text(text: str) -> frozenset[str]:
    """从 Go 白名单源码文本里抽出方法名集合。"""
    return frozenset(_ENTRY_RE.findall(text or ""))


def load_allowlist(path: Optional[str | Path] = None, *, refresh: bool = False) -> frozenset[str]:
    """加载引擎白名单：优先读 Go 源码，读不到用内置兜底。

    只读不写：Go 仓库是权威源，MCP 侧只是校验/拦截，不参与修改。
    """
    global _allowlist_cache
    if _allowlist_cache is not None and not refresh and path is None:
        return _allowlist_cache
    target = Path(path) if path else Path(
        os.environ.get("EASYSHELL_ALLOWLIST_PATH", "").strip() or DEFAULT_ALLOWLIST_PATH
    )
    found: frozenset[str] = frozenset()
    try:
        if target.is_file():
            found = parse_allowlist_text(target.read_text(encoding="utf-8"))
    except OSError:
        found = frozenset()
    if not found:
        found = FALLBACK_ALLOWLIST
    if path is None:
        _allowlist_cache = found
    return found


def allowed_methods() -> list[str]:
    """白名单方法名（排序后返回，供 tools 文档/自检展示）。"""
    return sorted(load_allowlist())


# ---------------------------------------------------------------------------
# 错误类型：文案直接给模型看，必须能定位（method + HTTP 状态 + 后端 error）
# ---------------------------------------------------------------------------


class WebShellError(RuntimeError):
    """WebShell RPC 业务失败（HTTP 通了，但 `ok:false`）或本地前置条件不满足。"""


class WebShellAuthError(WebShellError):
    """401/403：JWT 无效或过期，且没有可用的账号密码二次登录。"""


class WebShellTransportError(WebShellError):
    """连不上 / 超时 / 响应不是 JSON（路径不对、引擎未就绪、被反代成 HTML）。"""


class WebShellMethodError(WebShellError):
    """方法不在引擎白名单（或方法名为空）。"""


# 会话句柄失效的文案（引擎在目标被删/引擎重启/会话被回收时返回）。
_SESSION_DEAD_HINTS = ("会话不存在", "请先连接", "协议会话不存在")


# ---------------------------------------------------------------------------
# 配置：一套 base_url + token（或账号密码）
# ---------------------------------------------------------------------------

# 新键 → 旧键（按优先级）。旧 morelian 键只做「读得到」，绝不回写。
_ENV_KEYS: dict[str, tuple[str, ...]] = {
    "base_url": ("EASYSHELL_BASE_URL", "EASYSHELL_URL", "MORELIAN_URL"),
    "token": ("EASYSHELL_TOKEN", "EASYSHELL_WEBSHELL_TOKEN"),
    "username": ("EASYSHELL_USERNAME", "MORELIAN_USERNAME"),
    "password": ("EASYSHELL_PASSWORD", "MORELIAN_PASSWORD"),
    "basic_auth": ("EASYSHELL_BASICAUTH", "MORELIAN_BASICAUTH"),
    "timeout": ("EASYSHELL_WEBSHELL_TIMEOUT", "EASYSHELL_TIMEOUT", "MORELIAN_TIMEOUT"),
}

# 旧配置键里已经失效、仅用于给出迁移提示的键。
_OBSOLETE_KEYS = ("MORELIAN_RPC_PATH", "MORELIAN_META_PATH", "MORELIAN_URL_WEB")

_CONFIG_FILENAME = "config"


def _config_candidates(config_path: Optional[str | Path]) -> list[Path]:
    if config_path:
        return [Path(config_path)]
    here = Path(__file__).resolve().parent
    return [here / _CONFIG_FILENAME]


def load_settings(config_path: Optional[str | Path] = None) -> dict[str, Any]:
    """解析一套配置：环境变量优先，其次同目录 `config`（JSON）。

    支持的键（新 → 旧）：
      base_url   ← EASYSHELL_BASE_URL / EASYSHELL_URL / MORELIAN_URL
      token      ← EASYSHELL_TOKEN
      username   ← EASYSHELL_USERNAME / MORELIAN_USERNAME
      password   ← EASYSHELL_PASSWORD / MORELIAN_PASSWORD
      basic_auth ← EASYSHELL_BASICAUTH / MORELIAN_BASICAUTH
      timeout    ← EASYSHELL_WEBSHELL_TIMEOUT / EASYSHELL_TIMEOUT / MORELIAN_TIMEOUT

    `MORELIAN_RPC_PATH` / `MORELIAN_META_PATH` 已作废（WebShell 只有一个固定端点），
    读到也不报错，只在 `settings["obsolete"]` 里列出来便于排障。
    """
    cfg: dict[str, Any] = {}
    for cand in _config_candidates(config_path):
        try:
            if cand.is_file():
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    cfg = data
                    break
        except (OSError, json.JSONDecodeError):
            continue

    out: dict[str, Any] = {}
    for name, envs in _ENV_KEYS.items():
        value: Any = None
        # 1) 配置文件里的新键（base_url / token / username / password / timeout）
        if name in cfg and str(cfg.get(name) or "").strip():
            value = cfg[name]
        # 2) 配置文件里的旧键（含 EASYSHELL_* 与 MORELIAN_*）
        if value is None:
            for key in envs:
                if str(cfg.get(key) or "").strip():
                    value = cfg[key]
                    break
        # 3) 环境变量覆盖
        for key in envs:
            if str(os.environ.get(key, "") or "").strip():
                value = os.environ[key]
                break
        out[name] = ("" if value is None else str(value)).strip()

    out["base_url"] = out["base_url"].rstrip("/")
    try:
        out["timeout"] = float(out["timeout"] or 60.0)
    except ValueError:
        out["timeout"] = 60.0
    out["obsolete"] = [k for k in _OBSOLETE_KEYS if str(os.environ.get(k, "") or "").strip()]
    return out


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------


class WebShellAPI:
    """WebShell 引擎 RPC 客户端（一个 Session、一个端点、一次调用一次 HTTP）。"""

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        basic_auth: Optional[str] = None,
        timeout: float = 60.0,
        auth: Any = None,
        rpc_path: str = "",
        meta_path: str = "",
        allowlist_path: Optional[str] = None,
    ) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.token = (token or "").strip()
        self.username = (username or "").strip()
        self.password = password or ""
        self.basic_auth = (basic_auth or "").strip()
        self.timeout = float(timeout or 60.0)
        # auth：宿主那套 EasyShellAPI。给了它就共用同一个 JWT（一次登录两处可用）。
        self.auth = auth
        self.allowlist_path = allowlist_path
        self.rpc_path = (rpc_path or os.environ.get("EASYSHELL_WEBSHELL_RPC_PATH", "") or DEFAULT_RPC_PATH).strip()
        self.meta_path = (meta_path or DEFAULT_META_PATH).strip()
        self._session: Optional[requests.Session] = None
        self._sessions_by_shell: dict[str, str] = {}
        self._shell_by_session: dict[str, str] = {}

    # ------------------------------------------------------------ HTTP 层

    def session(self) -> requests.Session:
        """进程级复用的 Session（连接池 + keep-alive），不因单次调用新建。"""
        if self._session is None:
            s = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32, max_retries=0)
            s.mount("http://", adapter)
            s.mount("https://", adapter)
            s.headers.update({
                "User-Agent": "easyshell-mcp/webshell-1.0",
                "Accept": "application/json",
            })
            self._session = s
        return self._session

    def close(self) -> None:
        if self._session is not None:
            try:
                self._session.close()
            finally:
                self._session = None

    @property
    def rpc_url(self) -> str:
        if not self.base_url:
            raise WebShellTransportError(
                "未配置 base_url：请设置 EASYSHELL_URL（或 EASYSHELL_BASE_URL），"
                "例如 http://127.0.0.1:8080 —— WebShell RPC 与 EasyShell 控制台同一 host"
            )
        return f"{self.base_url}{self.rpc_path if self.rpc_path.startswith('/') else '/' + self.rpc_path}"

    @property
    def meta_url(self) -> str:
        return f"{self.base_url}{self.meta_path}"

    def _auth_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization2"] = f"Bearer {self.token}"
        if self.basic_auth:
            headers["Authorization"] = self.basic_auth
        return headers

    async def _ensure_token(self, *, force: bool = False) -> str:
        """拿一个可用 JWT：共享 auth 优先（顺带自愈），否则用配置里的账号密码登录一次。"""
        if self.auth is not None:
            try:
                if force and hasattr(self.auth, "refresh_auth"):
                    await self.auth.refresh_auth()
                else:
                    await self.auth.ensure_auth()
            except Exception:  # noqa: BLE001 - 登录失败交给下面的 token 判定给出准确文案
                pass
            tok = str(getattr(self.auth, "token", "") or "").strip()
            if tok:
                self.token = tok
        elif not self.token and self.username and self.password:
            from easyshell_api import EasyShellAPI  # 懒导入：单独测 webshell_api 时不依赖 cryptography

            core = EasyShellAPI(
                self.base_url,
                basic_auth=self.basic_auth or None,
                username=self.username,
                password=self.password,
            )
            await core.ensure_auth()
            self.auth = core
            self.token = str(core.token or "")
        if not self.token:
            raise WebShellAuthError(
                "没有可用凭据：请配置 EASYSHELL_TOKEN，或 EASYSHELL_USERNAME + EASYSHELL_PASSWORD"
                "（登录接口开启 HTTP Basic 时再加 EASYSHELL_BASICAUTH）"
            )
        return self.token

    def _post(self, method: str, args: list[Any], token: str, timeout: float) -> tuple[int, str, float]:
        """同步发一次 RPC（在线程池里跑）。返回 (状态码, 响应文本, 耗时秒)。"""
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization2"] = f"Bearer {token}"
        if self.basic_auth:
            headers["Authorization"] = self.basic_auth
        started = time.perf_counter()
        try:
            resp = self.session().request(
                "POST",
                self.rpc_url,
                json={"method": method, "args": list(args)},
                headers=headers,
                timeout=timeout,
            )
        except requests.Timeout as exc:
            raise WebShellTransportError(
                f"{method} 超时（{timeout:.0f}s）：{self.rpc_url}。目标很慢时可加大 timeout"
            ) from exc
        except requests.RequestException as exc:
            raise WebShellTransportError(
                f"{method} 连接失败：{exc}。确认 EasyShell 控制台在 {self.base_url} 上运行，"
                "且 base_url 与浏览器访问地址一致"
            ) from exc
        return resp.status_code, resp.text, time.perf_counter() - started

    def _parse(self, method: str, status: int, text: str, elapsed: float) -> Any:
        if status in (401, 403):
            raise WebShellAuthError(
                f"{method} 鉴权失败（HTTP {status}）：JWT 无效/过期。"
                "配置 EASYSHELL_USERNAME + EASYSHELL_PASSWORD 可自动重登"
            )
        if status == 404:
            raise WebShellTransportError(
                f"{method} 端点不存在（HTTP 404）：{self.rpc_path}。"
                "确认服务端版本包含内嵌 WebShell 引擎（internal/webshell）"
            )
        try:
            body = json.loads(text) if text else {}
        except json.JSONDecodeError as exc:
            head = (text or "")[:200].replace("\n", " ")
            raise WebShellTransportError(
                f"{method} 响应不是 JSON（HTTP {status}）：{head}"
            ) from exc
        if not isinstance(body, dict) or "ok" not in body:
            raise WebShellTransportError(f"{method} 响应结构异常（HTTP {status}）：{str(body)[:200]}")
        if not body.get("ok"):
            err = str(body.get("error") or "未知错误")
            raise WebShellError(f"{method} 失败（HTTP {status}, {elapsed * 1000:.0f}ms）：{err}")
        return body.get("result")

    # ------------------------------------------------------------ RPC 调用

    @staticmethod
    def check_method(method: str, *, allowlist_path: Optional[str] = None) -> str:
        name = (method or "").strip()
        if not name:
            raise WebShellMethodError("method 不能为空")
        allowed = load_allowlist(allowlist_path)
        if name not in allowed:
            raise WebShellMethodError(
                f"方法 {name} 不在引擎白名单（共 {len(allowed)} 个）。"
                "先查命名（如 SimExec / ListShellsPage），不要传任意字符串"
            )
        return name

    async def rpc(self, method: str, *args: Any, timeout: Optional[float] = None) -> Any:
        """调用一个白名单方法。**正常路径只发一次 HTTP**。

        仅两种情况会再发一次：HTTP 401/403 且配置了账号密码（刷新 JWT 后重放一次）；
        会话句柄失效由 `call_session` 处理（重连 + 重放一次）。
        """
        name = self.check_method(method, allowlist_path=self.allowlist_path)
        effective_timeout = float(timeout or self.timeout)
        token = await self._ensure_token()
        status, text, elapsed = await asyncio.to_thread(self._post, name, list(args), token, effective_timeout)
        if status in (401, 403) and (self.auth is not None or (self.username and self.password)):
            token = await self._ensure_token(force=True)
            status, text, elapsed = await asyncio.to_thread(self._post, name, list(args), token, effective_timeout)
        return self._parse(name, status, text, elapsed)

    async def meta(self) -> dict[str, Any]:
        """引擎能力探测（GET /webshell/meta）：ready / dataDir / engineVersion。"""
        token = await self._ensure_token()
        headers = {"Authorization2": f"Bearer {token}"}
        if self.basic_auth:
            headers["Authorization"] = self.basic_auth

        def _get() -> tuple[int, str]:
            r = self.session().get(self.meta_url, headers=headers, timeout=self.timeout)
            return r.status_code, r.text

        status, text = await asyncio.to_thread(_get)
        if status >= 400:
            raise WebShellTransportError(f"meta 查询失败（HTTP {status}）")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise WebShellTransportError(f"meta 响应不是 JSON（HTTP {status}）") from exc
        data = payload.get("data") if isinstance(payload, dict) else None
        return data if isinstance(data, dict) else {}

    # ------------------------------------------------------- 会话翻译层

    def cache_session(self, shell_id: str, session_id: str) -> None:
        if shell_id and session_id:
            self._sessions_by_shell[shell_id] = session_id
            self._shell_by_session[session_id] = shell_id

    def forget_session(self, session_id: str) -> None:
        shell_id = self._shell_by_session.pop((session_id or "").strip(), "")
        if shell_id:
            self._sessions_by_shell.pop(shell_id, None)

    def forget_shell(self, shell_id: str) -> None:
        session_id = self._sessions_by_shell.pop((shell_id or "").strip(), "")
        if session_id:
            self._shell_by_session.pop(session_id, None)

    def session_for_shell(self, shell_id: str) -> str:
        return self._sessions_by_shell.get((shell_id or "").strip(), "")

    def cached_sessions(self) -> list[str]:
        return list(self._shell_by_session.keys())

    def session_count(self) -> int:
        return len(self._shell_by_session)

    async def session_alive(self, session_id: str) -> bool:
        """会话句柄是否还有效（`SimBigFileSupports` 只查引擎状态，不碰目标）。"""
        key = (session_id or "").strip()
        if not key:
            return False
        try:
            await self.rpc("SimBigFileSupports", key)
            return True
        except WebShellError as exc:
            if any(h in str(exc) for h in _SESSION_DEAD_HINTS):
                self.forget_session(key)
            return False

    async def connect(self, shell_id: str, *, reuse: bool = True, force: bool = False) -> str:
        """`ConnectSim(shellID)` → sessionID；默认复用仍有效的缓存会话（不碰目标）。"""
        key = (shell_id or "").strip()
        if not key:
            raise WebShellError("shell_id 不能为空（先 webshell_list_targets 取目标 id）")
        if reuse and not force:
            cached = self._sessions_by_shell.get(key, "")
            if cached and await self.session_alive(cached):
                return cached
            if cached:
                self.forget_session(cached)
        result = await self.rpc("ConnectSim", key)
        session_id = str((result or {}).get("sessionId") or "") if isinstance(result, dict) else ""
        if not session_id:
            raise WebShellError(f"ConnectSim 未返回 sessionId：{result}")
        self.cache_session(key, session_id)
        return session_id

    async def resolve_session(self, session_id_or_shell_id: str) -> str:
        """把「会话 id」或「目标 id」统一翻译成可用 sessionID。"""
        key = (session_id_or_shell_id or "").strip()
        if not key:
            raise WebShellError(
                "session_id 不能为空：先 webshell_list_targets 取目标 id，"
                "再 webshell_connect（或直接把目标 id 传给本工具，自动建会话）"
            )
        if key in self._shell_by_session:
            return key
        if key in self._sessions_by_shell:
            return self._sessions_by_shell[key]
        await self.rpc("GetShell", key)  # 先验存在性，报错更准
        return await self.connect(key)

    async def shell_id_of(self, session_id_or_shell_id: str) -> str:
        key = (session_id_or_shell_id or "").strip()
        if not key:
            raise WebShellError("session_id 不能为空")
        if key in self._shell_by_session:
            return self._shell_by_session[key]
        return key

    async def call_session(
        self,
        method: str,
        session_id_or_shell_id: str,
        *args: Any,
        timeout: Optional[float] = None,
    ) -> Any:
        """调用只认 sessionID 的 `Sim*` 方法；会话失效时重连一次再重放一次。"""
        session_id = await self.resolve_session(session_id_or_shell_id)
        try:
            return await self.rpc(method, session_id, *args, timeout=timeout)
        except WebShellError as exc:
            if not any(h in str(exc) for h in _SESSION_DEAD_HINTS):
                raise
            self.forget_session(session_id)
            shell_id = await self.shell_id_of(session_id_or_shell_id)
            fresh = await self.connect(shell_id, reuse=False)
            return await self.rpc(method, fresh, *args, timeout=timeout)

    async def close_session(self, session_id_or_shell_id: str) -> None:
        """`CloseSim`：同时回收该会话的 SOCKS5/HTTP 中继与伪终端。"""
        key = (session_id_or_shell_id or "").strip()
        session_id = self._sessions_by_shell.get(key, key)
        await self.rpc("CloseSim", session_id)
        self.forget_session(session_id)


def client_from_env(
    *,
    auth: Any = None,
    config_path: Optional[str | Path] = None,
    timeout: Optional[float] = None,
) -> WebShellAPI:
    """按「一套配置」建客户端；`auth` 传入宿主 EasyShellAPI 时共用同一个 JWT。"""
    settings = load_settings(config_path)
    return WebShellAPI(
        base_url=settings["base_url"],
        token=settings["token"],
        username=settings["username"],
        password=settings["password"],
        basic_auth=settings["basic_auth"],
        timeout=timeout or settings["timeout"],
        auth=auth,
    )
