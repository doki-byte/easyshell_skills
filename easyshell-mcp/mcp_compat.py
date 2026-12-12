"""mcp SDK 兼容层：同一份 server.py 同时兼容 mcp 1.x 与 2.x。

背景
----
MCP Python SDK 在 2.x 把 `FastMCP` 改名成 `MCPServer`：

    mcp 1.x : from mcp.server.fastmcp import FastMCP
    mcp 2.x : from mcp.server.mcpserver import MCPServer

而且 2.x 的 `mcp/server/fastmcp.py` 仍然存在，但一 import 就抛
`ModuleNotFoundError: No module named 'mcp.server.fastmcp'. This is mcp 2.x ...`，
所以「装最新版」和「别动版本」两种做法都会踩坑。

本模块按 v1 → v2 的顺序探测，把拿到的类统一导出为 `FastMCP`：
两个 SDK 版本里 `FastMCP(...)` 的构造参数、`@mcp.tool()`、`mcp.run()`
（默认 stdio 传输）都一致，因此调用方不需要分支。

用法
----
    from mcp_compat import FastMCP

    mcp = FastMCP("my-server", log_level="INFO")

    @mcp.tool()
    async def ping() -> str:
        return "pong"

    if __name__ == "__main__":
        mcp.run()

调试
----
默认完全静默（stdio 传输下 stdout 属于协议流，任何输出都不能进 stdout）。
需要看实际选中的 SDK 时设环境变量 `MCP_COMPAT_VERBOSE=1`，信息只会写到 stderr。
"""

from __future__ import annotations

import importlib
import logging
import os
import sys

__all__ = ["FastMCP", "SDK_MAJOR", "SDK_VERSION", "SDK_ENTRY", "describe"]

logger = logging.getLogger("mcp-compat")

# 依次尝试的 (模块, 属性, SDK 大版本)。2.x 优先用包级再导出，deep path 作兜底：
# 不同 2.x 小版本对 mcp.server 的 __all__ 略有差异，两条路都留着更稳。
_CANDIDATES = (
    ("mcp.server.fastmcp", "FastMCP", 1),
    ("mcp.server", "MCPServer", 2),
    ("mcp.server.mcpserver", "MCPServer", 2),
)


def _sdk_version() -> str:
    try:
        from importlib.metadata import version

        return version("mcp")
    except Exception:
        return "unknown"


def _load():
    """返回 (类, 大版本, 入口描述)；都失败时抛 RuntimeError。"""
    errors: list[str] = []
    for module_name, attr, major in _CANDIDATES:
        try:
            module = importlib.import_module(module_name)
            cls = getattr(module, attr)
        except Exception as exc:  # ImportError / AttributeError / 2.x 的引导性报错
            errors.append(f"  - {module_name}.{attr}（mcp {major}.x）：{type(exc).__name__}: {exc}")
            continue
        return cls, major, f"{module_name}.{attr}"

    detail = "\n".join(errors)
    raise RuntimeError(
        "找不到可用的 mcp SDK 服务端入口，请先安装/修复依赖：\n"
        '    pip install -U "mcp>=1,<3"\n'
        "（mcp 1.x 与 2.x 都已适配，不需要降级到 1.x。）\n"
        f"已尝试：\n{detail}"
    )


FastMCP, SDK_MAJOR, SDK_ENTRY = _load()
SDK_VERSION = _sdk_version()


def describe() -> str:
    """给日志/排障用的一行摘要，例如 `mcp 2.3.0 (2.x, mcp.server.MCPServer)`。"""
    return f"mcp {SDK_VERSION} ({SDK_MAJOR}.x, {SDK_ENTRY})"


logger.debug("MCP SDK: %s", describe())

# stdio 传输下 stdout 是协议流，调试信息只能走 stderr，且要显式开启。
if os.getenv("MCP_COMPAT_VERBOSE", "").strip() in ("1", "true", "yes", "on"):
    print(f"[mcp_compat] {describe()}", file=sys.stderr)
