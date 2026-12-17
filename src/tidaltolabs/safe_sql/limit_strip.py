"""SQL 顶层 LIMIT / ORDER BY 词法扫描与导出限流安全剥离工具（零可选 AST 依赖）。"""

from __future__ import annotations

import re
from dataclasses import dataclass

_TAIL_LIMIT_RE = re.compile(
    r"^(?:(?P<off>\d+)\s*,\s*(?P<cnt1>\d+)|(?P<cnt2>\d+|ALL)(?:\s+OFFSET\s+(?P<off2>\d+))?)\s*(?P<semi>;)?\s*$",
    re.IGNORECASE,
)
_PRE_OFFSET_RE = re.compile(r"^\s*(?P<off>\d+)\s*$", re.IGNORECASE)
_DEFAULT_TOP_N_INTENT_RE = re.compile(
    r"(前\s*\d+|top\s*\d+|排名|排行|榜首|最多|最高|最大|最少|最低|最小|前几|最前|最后)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class TopLevelLimitScan:
    """外层 SQL（括号 depth == 0）的 ORDER BY 与尾部 LIMIT 扫描结果。"""

    has_order_by: bool
    limit_start: int | None
    limit_end: int | None
    limit_count: int | None
    offset: int
    trailing_semicolon: str


@dataclass(frozen=True, slots=True)
class ExportLimitResult:
    """导出 SQL 顶层 LIMIT 裁决与改写结果。"""

    sql: str
    limit_mode: str
    top_n_limit: int | None = None
    stripped_preview_limit: int | None = None


def _match_dollar_tag(text: str, pos: int) -> str | None:
    """识别 PostgreSQL 美元引号定界符（如 `$$` 或 `$tag$`），排除 `$1` 等数字位置参数。"""
    if pos >= len(text) or text[pos] != "$":
        return None
    end = pos + 1
    if end < len(text) and text[end] == "$":
        return "$$"
    if end < len(text) and (text[end].isalpha() or text[end] == "_" or ord(text[end]) >= 0x80):
        end += 1
        while end < len(text) and (text[end].isalnum() or text[end] == "_" or ord(text[end]) >= 0x80):
            end += 1
        if end < len(text) and text[end] == "$":
            return text[pos : end + 1]
    return None


def _advance_in_quote(text: str, pos: int, quote: str) -> tuple[str | None, int]:
    """在当前引号上下文中推进一步（`'...'` 兼容 MySQL `\\'` 及 SQL `''`；`"` / `` ` `` 仅按双写转义）。"""
    ch = text[pos]
    nxt = text[pos + 1] if pos + 1 < len(text) else ""
    if quote == "'" and ch == "\\" and pos + 1 < len(text):
        return quote, pos + 2
    if ch == quote:
        if nxt == quote:
            return quote, pos + 2
        return None, pos + 1
    return quote, pos + 1


def _skip_ws_and_comments(text: str, pos: int) -> int:
    """从指定位置跳过空白与 `--` / `#` 单行注释及 `/* ... */` 块注释。"""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch.isspace():
            i += 1
            continue
        if (ch == "-" and nxt == "-") or ch == "#":
            nl = text.find("\n", i + (2 if ch == "-" else 1))
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        break
    return i


def _collapse_comments(text: str) -> str:
    """引号感知地将注释（`--`、`#`、`/* */`）折叠为单个空格，便于解析含中间注释的 SQL 子句。"""
    n = len(text)
    i = 0
    quote: str | None = None
    dollar_tag: str | None = None
    out: list[str] = []

    while i < n:
        if dollar_tag is not None:
            if text.startswith(dollar_tag, i):
                out.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
            else:
                out.append(text[i])
                i += 1
            continue
        if quote is not None:
            next_quote, next_i = _advance_in_quote(text, i, quote)
            out.append(text[i:next_i])
            quote = next_quote
            i = next_i
            continue

        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "$":
            tag = _match_dollar_tag(text, i)
            if tag is not None:
                dollar_tag = tag
                out.append(tag)
                i += len(tag)
                continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if (ch == "-" and nxt == "-") or ch == "#":
            nl = text.find("\n", i + (2 if ch == "-" else 1))
            out.append(" ")
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            out.append(" ")
            i = n if end < 0 else end + 2
            continue
        out.append(ch)
        i += 1

    return "".join(out)


def strip_trailing_sql_comments(text: str) -> str:
    """引号感知地剥离 SQL 片段末尾的 `-- ...`、`# ...` 与 `/* ... */` 注释及空白。"""
    n = len(text)
    i = 0
    quote: str | None = None
    dollar_tag: str | None = None
    last_code_end = 0

    while i < n:
        if dollar_tag is not None:
            if text.startswith(dollar_tag, i):
                i += len(dollar_tag)
                dollar_tag = None
            else:
                i += 1
            last_code_end = i
            continue
        if quote is not None:
            quote, i = _advance_in_quote(text, i, quote)
            last_code_end = i
            continue

        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "$":
            tag = _match_dollar_tag(text, i)
            if tag is not None:
                dollar_tag = tag
                i += len(tag)
                last_code_end = i
                continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            last_code_end = i
            continue
        if (ch == "-" and nxt == "-") or ch == "#":
            nl = text.find("\n", i + (2 if ch == "-" else 1))
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if not ch.isspace():
            last_code_end = i + 1
        i += 1

    return text[:last_code_end]


def scan_top_level_order_and_limit(sql: str) -> TopLevelLimitScan:
    """单趟扫描括号深度 `depth == 0` 的顶层 SQL，识别外层 `ORDER BY` 与末尾 `LIMIT`（含前置/后置 `OFFSET`）。

    严格忽略字符串、双引号/反引号标识符、PG 美元引号、单行/块注释及 CTE / 子查询内部的 `LIMIT`；
    当遇顶层 `UNION` / `INTERSECT` / `EXCEPT` 时重置前段语句的外层 `ORDER BY`/`LIMIT` 状态。
    """
    n = len(sql)
    i = 0
    depth = 0
    quote: str | None = None
    dollar_tag: str | None = None
    last_order_by = False
    last_limit_kw: int | None = None
    last_limit_body_start: int | None = None
    last_offset_kw: int | None = None
    last_offset_body_start: int | None = None

    while i < n:
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                i += len(dollar_tag)
                dollar_tag = None
            else:
                i += 1
            continue
        if quote is not None:
            quote, i = _advance_in_quote(sql, i, quote)
            continue

        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "$":
            tag = _match_dollar_tag(sql, i)
            if tag is not None:
                dollar_tag = tag
                i += len(tag)
                continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if (ch == "-" and nxt == "-") or ch == "#":
            nl = sql.find("\n", i + (2 if ch == "-" else 1))
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue

        if depth == 0 and (ch.isalpha() or ch == "_"):
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            word = sql[i:j].upper()
            if word in ("UNION", "INTERSECT", "EXCEPT"):
                last_order_by = False
                last_limit_kw = None
                last_limit_body_start = None
                last_offset_kw = None
                last_offset_body_start = None
            elif word == "ORDER":
                by_start = _skip_ws_and_comments(sql, j)
                if sql[by_start : by_start + 2].upper() == "BY" and (
                    by_start + 2 >= n or not (sql[by_start + 2].isalnum() or sql[by_start + 2] == "_")
                ):
                    last_order_by = True
            elif word == "OFFSET":
                if last_limit_kw is None:
                    last_offset_kw = i
                    last_offset_body_start = j
            elif word == "LIMIT":
                last_limit_kw = i
                last_limit_body_start = j
            i = j
            continue
        i += 1

    if last_limit_kw is None or last_limit_body_start is None:
        return TopLevelLimitScan(
            has_order_by=last_order_by,
            limit_start=None,
            limit_end=None,
            limit_count=None,
            offset=0,
            trailing_semicolon="",
        )

    tail = _collapse_comments(sql[last_limit_body_start:]).strip()
    match = _TAIL_LIMIT_RE.match(tail)
    if not match:
        return TopLevelLimitScan(
            has_order_by=last_order_by,
            limit_start=None,
            limit_end=None,
            limit_count=None,
            offset=0,
            trailing_semicolon="",
        )

    cnt_str = match.group("cnt1") or match.group("cnt2")
    off_str = match.group("off") or match.group("off2")
    limit_count = int(cnt_str) if cnt_str and cnt_str.isdigit() else None
    offset_val = int(off_str) if off_str and off_str.isdigit() else 0
    semi = match.group("semi") or ""
    limit_start = last_limit_kw

    # 支持 PostgreSQL `OFFSET M LIMIT N`（前置 OFFSET）
    if (
        off_str is None
        and last_offset_kw is not None
        and last_offset_body_start is not None
        and last_offset_kw < last_limit_kw
    ):
        between_raw = _collapse_comments(sql[last_offset_body_start:last_limit_kw]).strip()
        pre_match = _PRE_OFFSET_RE.match(between_raw)
        if pre_match:
            offset_val = int(pre_match.group("off"))
            limit_start = last_offset_kw

    limit_end = len(strip_trailing_sql_comments(sql))
    return TopLevelLimitScan(
        has_order_by=last_order_by,
        limit_start=limit_start,
        limit_end=limit_end,
        limit_count=limit_count,
        offset=offset_val,
        trailing_semicolon=semi,
    )


def strip_or_preserve_export_limit(
    sql: str,
    *,
    user_goal: str = "",
    query_code: str | None = None,
    top_n_intent_pattern: re.Pattern[str] | None = None,
    default_top_cap: int = 100,
    explicit_top_cap: int = 500,
) -> ExportLimitResult:
    """结合用户意图与顶层 `ORDER BY` 语义，智能决定保留 Top-N 还是剥离抽样预览 `LIMIT`。"""
    raw_sql = (sql or "").strip()
    if not raw_sql:
        return ExportLimitResult(sql=raw_sql, limit_mode="full_export_capped")

    scan = scan_top_level_order_and_limit(raw_sql)
    if scan.limit_start is None:
        return ExportLimitResult(sql=raw_sql, limit_mode="full_export_capped")

    intent_text = f"{user_goal or ''} {query_code or ''}"
    intent_re = top_n_intent_pattern or _DEFAULT_TOP_N_INTENT_RE
    intent_matches = list(intent_re.finditer(intent_text))
    explicit_nums = [int(num) for m in intent_matches for num in re.findall(r"\d+", m.group(0))]
    max_top_cap = (
        explicit_top_cap
        if (explicit_nums and scan.limit_count is not None and scan.limit_count in explicit_nums)
        else default_top_cap
    )
    is_top_n = bool(
        scan.has_order_by
        and scan.offset == 0
        and scan.limit_count is not None
        and 1 <= scan.limit_count <= max_top_cap
        and bool(intent_matches)
    )
    if is_top_n:
        return ExportLimitResult(
            sql=raw_sql,
            limit_mode="preserved_top_n",
            top_n_limit=scan.limit_count,
        )

    prefix_raw = raw_sql[: scan.limit_start].rstrip()
    stripped = strip_trailing_sql_comments(prefix_raw).rstrip() if scan.trailing_semicolon else prefix_raw
    if scan.trailing_semicolon:
        stripped = f"{stripped};"
    return ExportLimitResult(
        sql=stripped,
        limit_mode="full_export_capped",
        stripped_preview_limit=scan.limit_count,
    )
