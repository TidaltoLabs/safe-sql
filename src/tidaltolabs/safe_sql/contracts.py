"""数据库错误摘要脱敏与跨语言黄金契约加载器。"""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any, cast

# 遮盖内网 URL、IPv4/IPv6(:端口)、user@host、主机:端口与连接提示引号主机名（避免误伤时间与表名）
_ADDR_RE = re.compile(
    r"\b\w+://\S+"
    r"|\[[0-9a-fA-F:]+(?:%[^\]]+)?\](?::\d{2,5})?"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"
    r"|(?<![A-Za-z0-9_:])::(?:(?i:ffff:)?(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4})?(?:%[\w.\-]+)?(?![A-Za-z0-9_:])"
    r"|(?<![A-Za-z0-9_:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:)*(?:[0-9a-fA-F]{1,4}|(?i:ffff:)?(?:\d{1,3}\.){3}\d{1,3})?(?:%[\w.\-]+)?(?![A-Za-z0-9_:])"
    r"|(?<![A-Za-z0-9_:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?:%[\w.\-]+)?(?![A-Za-z0-9_:])"
    r"|'[^'\s]+'@'(?:[^']+)'"
    r"|[\w.\-]+@[\w.\-]+"
    r"|(?<![\w:.\-])(?=[A-Za-z0-9\-._]*[A-Za-z.\-])[A-Za-z0-9][\w\-.]*:\d{2,5}\b(?!:\d)"
    r"|(?i:\b(?:server|connect(?:ing|ed)?|host)\s+on\s+)'[^']*'"
    r"|(?i:\bsocket\s+)'[^']*'"
)
CONNECTION_ERROR_CODES: frozenset[int] = frozenset({2002, 2003, 2006, 2013, 2055})
ACCESS_ERROR_CODES: frozenset[int] = frozenset({1044, 1045, 1142, 1143, 1227})


def summarize_db_error(
    exc: BaseException,
    *,
    connection_msg: str = "数据源连接失败，请联系管理员检查数据源状态",
    access_msg: str = "数据源账号没有权限执行该查询，请联系管理员",
    redacted_placeholder: str = "<内部地址>",
) -> str:
    """对数据库异常生成脱敏摘要：屏蔽连接/权限详情与内网主机地址，保留 SQL 语法首行报错。"""
    orig = getattr(exc, "orig", None) or exc
    args = getattr(orig, "args", None)
    code = args[0] if args and isinstance(args[0], int) and not isinstance(args[0], bool) else None
    if code in CONNECTION_ERROR_CODES:
        return connection_msg
    if code in ACCESS_ERROR_CODES:
        return access_msg
    sqlstate_raw = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if isinstance(sqlstate_raw, str):
        if sqlstate_raw.startswith("08"):
            return connection_msg
        if sqlstate_raw.startswith("28") or sqlstate_raw == "42501":
            return access_msg
    raw = str(orig).strip()
    line = raw.splitlines()[0] if raw else type(exc).__name__
    return _ADDR_RE.sub(redacted_placeholder, line)[:300]


def load_golden_cases() -> list[dict[str, Any]]:
    """读取内置跨语言黄金契约测试用例（用于 Python 与 Kotlin/TS 对齐校验）。"""
    payload = resources.files("tidaltolabs.safe_sql").joinpath("golden_cases.json").read_text(encoding="utf-8")
    return cast(list[dict[str, Any]], json.loads(payload))
