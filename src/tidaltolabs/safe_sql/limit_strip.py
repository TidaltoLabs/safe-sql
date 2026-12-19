"""SQL 顶层 LIMIT / FETCH / ORDER BY 方言感知词法扫描与安全剥离工具（零可选 AST 依赖）。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_TAIL_LIMIT_RE = re.compile(
    r"^(?:(?P<off>\d+)\s*,\s*(?P<cnt1>\d+)"
    r"|(?P<cnt2>\d+|ALL)(?:\s+OFFSET\s+(?P<off2>\d+)(?:\s+ROWS?)?)?)\s*(?P<semi>;)?\s*$",
    re.IGNORECASE,
)
_PRE_OFFSET_RE = re.compile(r"^\s*(?P<off>\d+)(?:\s+ROWS?)?\s*$", re.IGNORECASE)
_TAIL_FETCH_RE = re.compile(
    r"^(?:FIRST|NEXT)(?:\s+(?:\(\s*(?P<cnt_p>\d+)\s*\)|(?P<cnt>\d+)))?"
    r"\s+ROWS?\s+(?:ONLY|WITH\s+TIES)\s*(?P<semi>;)?\s*$",
    re.IGNORECASE,
)

# 仅在 MySQL / StarRocks / Doris 家族默认开启单引号反斜杠转义与 `#` 行注释
_BACKSLASH_ESCAPE_DIALECTS: frozenset[str] = frozenset({"mysql", "starrocks", "doris"})
_HASH_COMMENT_DIALECTS: frozenset[str] = frozenset({"mysql", "starrocks", "doris"})
# 支持 PG 风格独立 `E'...'` / `e'...'` 转义字符串字面量的方言
_PG_ESCAPE_STRING_DIALECTS: frozenset[str] = frozenset({"postgres", "postgresql", "ansi", "duckdb"})
# 使用反引号作为标识符引号的方言（PG / ANSI 不将反引号视为引号）
_BACKTICK_QUOTE_DIALECTS: frozenset[str] = frozenset(
    {"mysql", "starrocks", "doris", "bigquery", "spark", "hive", "databricks", "sqlite", "duckdb"}
)
# 支持美元引号定界符 `$$...$$` / `$tag$...$tag$` 的方言（MySQL 等不启用）
_DOLLAR_QUOTE_DIALECTS: frozenset[str] = frozenset(
    {"postgres", "postgresql", "duckdb", "snowflake", "ansi"}
)
# 支持嵌套 `/* /* ... */ ... */` 块注释的方言
_NESTED_BLOCK_COMMENT_DIALECTS: frozenset[str] = frozenset({"postgres", "postgresql", "duckdb"})


@dataclass(frozen=True, slots=True)
class TopLevelLimitScan:
    """外层 SQL（括号 depth == 0）的 ORDER BY 与尾部 LIMIT / FETCH 扫描结果。"""

    has_order_by: bool
    limit_start: int | None
    limit_end: int | None
    limit_count: int | None
    offset: int
    trailing_semicolon: str
    clause_kind: Literal["limit", "fetch"] | None = None


@dataclass(frozen=True, slots=True)
class _DialectLexFlags:
    """单个 SQL 方言的词法特性开关集合。"""

    backslash_escape: bool
    hash_comment: bool
    pg_escape_string: bool
    backtick_quote: bool
    dollar_quote: bool
    nested_block_comment: bool


def _dialect_flags(dialect: str) -> _DialectLexFlags:
    """根据 SQL 方言返回词法特性开关集合。"""
    eff = (dialect or "ansi").strip().lower()
    return _DialectLexFlags(
        backslash_escape=eff in _BACKSLASH_ESCAPE_DIALECTS,
        hash_comment=eff in _HASH_COMMENT_DIALECTS,
        pg_escape_string=eff in _PG_ESCAPE_STRING_DIALECTS,
        backtick_quote=eff in _BACKTICK_QUOTE_DIALECTS,
        dollar_quote=eff in _DOLLAR_QUOTE_DIALECTS,
        nested_block_comment=eff in _NESTED_BLOCK_COMMENT_DIALECTS,
    )


def _find_line_comment_end(text: str, start: int) -> int:
    """定位单行注释结尾位置（同时识别独立 `\\r`、`\\n` 与 `\\r\\n`）。"""
    n = len(text)
    pos = start
    while pos < n:
        ch = text[pos]
        if ch == "\n":
            return pos + 1
        if ch == "\r":
            return pos + 2 if pos + 1 < n and text[pos + 1] == "\n" else pos + 1
        pos += 1
    return n


def _skip_block_comment(text: str, start: int, *, nested: bool) -> int:
    """跳过 `/* ... */` 块注释；`nested=True` 时支持 PG/DuckDB 嵌套块注释深度计数。"""
    n = len(text)
    if not nested:
        end = text.find("*/", start + 2)
        return n if end < 0 else end + 2
    depth = 1
    pos = start + 2
    while pos < n and depth > 0:
        ch = text[pos]
        nxt = text[pos + 1] if pos + 1 < n else ""
        if ch == "/" and nxt == "*":
            depth += 1
            pos += 2
            continue
        if ch == "*" and nxt == "/":
            depth -= 1
            pos += 2
            continue
        pos += 1
    return pos


def _is_pg_escape_string_prefix(text: str, quote_pos: int) -> bool:
    """判断位于 `quote_pos` 的单引号是否紧跟独立 `E` / `e` 前缀（避免误伤 `LIKE'...'`）。"""
    if quote_pos <= 0 or text[quote_pos - 1] not in ("E", "e"):
        return False
    if quote_pos == 1:
        return True
    prev = text[quote_pos - 2]
    return not (prev.isalnum() or prev == "_")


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


def _advance_in_quote(
    text: str,
    pos: int,
    quote: str,
    *,
    backslash_escape: bool,
) -> tuple[str | None, int]:
    """在当前引号上下文中推进一步（仅当 `backslash_escape=True` 时对单引号跳过 `\\x`）。"""
    ch = text[pos]
    nxt = text[pos + 1] if pos + 1 < len(text) else ""
    if quote == "'" and backslash_escape and ch == "\\" and pos + 1 < len(text):
        return quote, pos + 2
    if ch == quote:
        if nxt == quote:
            return quote, pos + 2
        return None, pos + 1
    return quote, pos + 1


def _skip_ws_and_comments(text: str, pos: int, *, flags: _DialectLexFlags) -> int:
    """从指定位置跳过空白与 `--`（及方言允许时的 `#`）单行注释和 `/* ... */` 块注释。"""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch.isspace():
            i += 1
            continue
        if (ch == "-" and nxt == "-") or (flags.hash_comment and ch == "#"):
            i = _find_line_comment_end(text, i + (2 if ch == "-" else 1))
            continue
        if ch == "/" and nxt == "*":
            i = _skip_block_comment(text, i, nested=flags.nested_block_comment)
            continue
        break
    return i


def _collapse_comments(text: str, *, dialect: str = "ansi") -> str:
    """方言与引号感知地将注释折叠为单个空格，便于解析含中间注释的 SQL 子句。"""
    flags = _dialect_flags(dialect)
    n = len(text)
    i = 0
    quote: str | None = None
    quote_bs = False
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
            next_quote, next_i = _advance_in_quote(text, i, quote, backslash_escape=quote_bs)
            out.append(text[i:next_i])
            quote = next_quote
            if quote is None:
                quote_bs = False
            i = next_i
            continue

        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if flags.dollar_quote and ch == "$":
            tag = _match_dollar_tag(text, i)
            if tag is not None:
                dollar_tag = tag
                out.append(tag)
                i += len(tag)
                continue
        if ch in ("'", '"') or (flags.backtick_quote and ch == "`"):
            quote = ch
            quote_bs = ch == "'" and (
                flags.backslash_escape or (flags.pg_escape_string and _is_pg_escape_string_prefix(text, i))
            )
            out.append(ch)
            i += 1
            continue
        if (ch == "-" and nxt == "-") or (flags.hash_comment and ch == "#"):
            out.append(" ")
            i = _find_line_comment_end(text, i + (2 if ch == "-" else 1))
            continue
        if ch == "/" and nxt == "*":
            out.append(" ")
            i = _skip_block_comment(text, i, nested=flags.nested_block_comment)
            continue
        out.append(ch)
        i += 1

    return "".join(out)


def strip_trailing_sql_comments(text: str, *, dialect: str = "ansi") -> str:
    """方言与引号感知地剥离 SQL 片段末尾的 `-- ...`、`/* ... */`（及方言允许时的 `# ...`）注释与空白。"""
    flags = _dialect_flags(dialect)
    n = len(text)
    i = 0
    quote: str | None = None
    quote_bs = False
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
            quote, i = _advance_in_quote(text, i, quote, backslash_escape=quote_bs)
            if quote is None:
                quote_bs = False
            last_code_end = i
            continue

        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if flags.dollar_quote and ch == "$":
            tag = _match_dollar_tag(text, i)
            if tag is not None:
                dollar_tag = tag
                i += len(tag)
                last_code_end = i
                continue
        if ch in ("'", '"') or (flags.backtick_quote and ch == "`"):
            quote = ch
            quote_bs = ch == "'" and (
                flags.backslash_escape or (flags.pg_escape_string and _is_pg_escape_string_prefix(text, i))
            )
            i += 1
            last_code_end = i
            continue
        if (ch == "-" and nxt == "-") or (flags.hash_comment and ch == "#"):
            i = _find_line_comment_end(text, i + (2 if ch == "-" else 1))
            continue
        if ch == "/" and nxt == "*":
            i = _skip_block_comment(text, i, nested=flags.nested_block_comment)
            continue
        if not ch.isspace():
            last_code_end = i + 1
        i += 1

    return text[:last_code_end]


def scan_top_level_order_and_limit(sql: str, *, dialect: str = "ansi") -> TopLevelLimitScan:
    """单趟扫描括号深度 `depth == 0` 的顶层 SQL，识别外层 `ORDER BY` 与尾部 `LIMIT` / `FETCH`。

    方言感知引号/注释规则：
    - 默认 `dialect="ansi"` 关闭单引号 `\\` 转义、`#` 行注释与反引号引号，仅对独立 `E'...'`/`e'...'`
      启用反斜杠转义；启用美元引号；
    - `mysql` / `starrocks` / `doris` 开启单引号 `\\` 默认转义、`#` 行注释与反引号引号，不启用美元引号；
    - `postgres` / `postgresql` / `duckdb` 支持嵌套 `/* /* ... */ */` 块注释与美元引号；
    - 遇顶层 `UNION` / `INTERSECT` / `EXCEPT` 时重置前段语句的外层 `ORDER BY`/`OFFSET`/`LIMIT`/`FETCH` 状态。
    """
    flags = _dialect_flags(dialect)
    n = len(sql)
    i = 0
    depth = 0
    quote: str | None = None
    quote_bs = False
    dollar_tag: str | None = None
    last_order_by = False
    cur_offset_kw: int | None = None
    cur_offset_body_start: int | None = None
    # 快照元组：(clause_kind, kw_start, body_start, paired_offset_kw, paired_offset_body_start)
    last_clause: tuple[Literal["limit", "fetch"], int, int, int | None, int | None] | None = None

    while i < n:
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                i += len(dollar_tag)
                dollar_tag = None
            else:
                i += 1
            continue
        if quote is not None:
            quote, i = _advance_in_quote(sql, i, quote, backslash_escape=quote_bs)
            if quote is None:
                quote_bs = False
            continue

        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if flags.dollar_quote and ch == "$":
            tag = _match_dollar_tag(sql, i)
            if tag is not None:
                dollar_tag = tag
                i += len(tag)
                continue
        if ch in ("'", '"') or (flags.backtick_quote and ch == "`"):
            quote = ch
            quote_bs = ch == "'" and (
                flags.backslash_escape or (flags.pg_escape_string and _is_pg_escape_string_prefix(sql, i))
            )
            i += 1
            continue
        if (ch == "-" and nxt == "-") or (flags.hash_comment and ch == "#"):
            i = _find_line_comment_end(sql, i + (2 if ch == "-" else 1))
            continue
        if ch == "/" and nxt == "*":
            i = _skip_block_comment(sql, i, nested=flags.nested_block_comment)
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
                cur_offset_kw = None
                cur_offset_body_start = None
                last_clause = None
            elif word == "ORDER":
                by_start = _skip_ws_and_comments(sql, j, flags=flags)
                if sql[by_start : by_start + 2].upper() == "BY" and (
                    by_start + 2 >= n or not (sql[by_start + 2].isalnum() or sql[by_start + 2] == "_")
                ):
                    last_order_by = True
            elif word == "OFFSET":
                # 无条件刷新当前 OFFSET 位置，避免前序列名 `limit` 遮挡后续 `OFFSET ... FETCH ...`
                cur_offset_kw = i
                cur_offset_body_start = j
            elif word == "LIMIT":
                last_clause = ("limit", i, j, cur_offset_kw, cur_offset_body_start)
                cur_offset_kw = None
                cur_offset_body_start = None
            elif word == "FETCH":
                last_clause = ("fetch", i, j, cur_offset_kw, cur_offset_body_start)
                cur_offset_kw = None
                cur_offset_body_start = None
            i = j
            continue
        i += 1

    if last_clause is None:
        return TopLevelLimitScan(
            has_order_by=last_order_by,
            limit_start=None,
            limit_end=None,
            limit_count=None,
            offset=0,
            trailing_semicolon="",
            clause_kind=None,
        )

    clause_kind, kw_start, body_start, paired_off_kw, paired_off_body_start = last_clause
    tail = _collapse_comments(sql[body_start:], dialect=dialect).strip()
    if clause_kind == "limit":
        match = _TAIL_LIMIT_RE.match(tail)
        if not match:
            return TopLevelLimitScan(
                has_order_by=last_order_by,
                limit_start=None,
                limit_end=None,
                limit_count=None,
                offset=0,
                trailing_semicolon="",
                clause_kind=None,
            )
        cnt_str = match.group("cnt1") or match.group("cnt2")
        off_str: str | None = match.group("off") or match.group("off2")
        limit_count: int | None = int(cnt_str) if cnt_str and cnt_str.isdigit() else None
        offset_val = int(off_str) if off_str and off_str.isdigit() else 0
        semi = match.group("semi") or ""
    else:
        match = _TAIL_FETCH_RE.match(tail)
        if not match:
            return TopLevelLimitScan(
                has_order_by=last_order_by,
                limit_start=None,
                limit_end=None,
                limit_count=None,
                offset=0,
                trailing_semicolon="",
                clause_kind=None,
            )
        cnt_fetch = match.group("cnt") or match.group("cnt_p")
        limit_count = int(cnt_fetch) if cnt_fetch else 1
        off_str = None
        offset_val = 0
        semi = match.group("semi") or ""

    limit_start = kw_start
    # 兼容前置 OFFSET（`OFFSET N [ROW|ROWS] LIMIT M` 与 `OFFSET N [ROW|ROWS] FETCH ...`）
    if (
        off_str is None
        and paired_off_kw is not None
        and paired_off_body_start is not None
        and paired_off_kw < kw_start
    ):
        between_raw = _collapse_comments(sql[paired_off_body_start:kw_start], dialect=dialect).strip()
        pre_match = _PRE_OFFSET_RE.match(between_raw)
        if pre_match:
            offset_val = int(pre_match.group("off"))
            limit_start = paired_off_kw

    limit_end = len(strip_trailing_sql_comments(sql, dialect=dialect))
    return TopLevelLimitScan(
        has_order_by=last_order_by,
        limit_start=limit_start,
        limit_end=limit_end,
        limit_count=limit_count,
        offset=offset_val,
        trailing_semicolon=semi,
        clause_kind=clause_kind,
    )


def strip_top_level_limit(
    sql: str,
    *,
    dialect: str = "ansi",
    preserve_semicolon: bool = True,
    scan: TopLevelLimitScan | None = None,
) -> str:
    """剥离 SQL 顶层尾部 `LIMIT` / `FETCH`（含前置或后置 `OFFSET`），并清理残留尾部注释。

    直接使用未 `.strip()` 的原串按 `eff_scan.limit_start` 切片，避免前导空白导致的偏移错位。
    """
    if not sql or not sql.strip():
        return sql
    eff_scan = scan if scan is not None else scan_top_level_order_and_limit(sql, dialect=dialect)
    if eff_scan.limit_start is None:
        return sql
    prefix_raw = sql[: eff_scan.limit_start].rstrip()
    stripped = strip_trailing_sql_comments(prefix_raw, dialect=dialect).rstrip()
    if preserve_semicolon and eff_scan.trailing_semicolon:
        return f"{stripped};"
    return stripped
