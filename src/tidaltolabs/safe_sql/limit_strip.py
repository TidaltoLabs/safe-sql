"""SQL 顶层 LIMIT / FETCH / ORDER BY 方言感知词法扫描与安全剥离工具（零可选 AST 依赖）。

底层统一复用 `lexer.iter_sql_tokens`，消除重复的引号/注释扫描循环。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from .lexer import iter_sql_tokens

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

_IGNORED_KINDS: frozenset[str] = frozenset({"whitespace", "line_comment", "block_comment"})
_COMMENT_KINDS: frozenset[str] = frozenset({"line_comment", "block_comment"})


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


def _collapse_comments(text: str, *, dialect: str = "ansi") -> str:
    """方言与引号感知地将注释折叠为单个空格，便于解析含中间注释的 SQL 子句。"""
    return "".join(
        " " if tok.kind in _COMMENT_KINDS else tok.text
        for tok in iter_sql_tokens(text, dialect=dialect)
    )


def strip_trailing_sql_comments(text: str, *, dialect: str = "ansi") -> str:
    """方言与引号感知地剥离 SQL 片段末尾的 `-- ...`、`/* ... */`（及方言允许时的 `# ...`）注释与空白。"""
    last_code_end = 0
    for tok in iter_sql_tokens(text, dialect=dialect):
        if tok.kind not in _IGNORED_KINDS:
            last_code_end = tok.end
    return text[:last_code_end]


def scan_top_level_order_and_limit(sql: str, *, dialect: str = "ansi") -> TopLevelLimitScan:
    """单趟扫描括号深度 `depth == 0` 的顶层 SQL，识别外层 `ORDER BY` 与尾部 `LIMIT` / `FETCH`。

    方言感知引号/注释规则：
    - 默认 `dialect="ansi"` 关闭单引号 `\\` 转义、`#` 行注释、反引号与美元引号，仅对独立 `E'...'`/`e'...'`
      启用反斜杠转义；
    - `mysql` / `starrocks` / `doris` 开启单引号 `\\` 默认转义、`#` 行注释与反引号引号，不启用美元引号；
    - `postgres` / `postgresql` / `duckdb` 支持嵌套 `/* /* ... */ */` 块注释与美元引号；
    - 遇顶层 `UNION` / `INTERSECT` / `EXCEPT` 时重置前段语句的外层 `ORDER BY`/`OFFSET`/`LIMIT`/`FETCH` 状态。
    """
    depth = 0
    last_order_by = False
    expect_order_by_kw = False
    cur_offset_kw: int | None = None
    cur_offset_body_start: int | None = None
    # 快照元组：(clause_kind, kw_start, body_start, paired_offset_kw, paired_offset_body_start)
    last_clause: tuple[Literal["limit", "fetch"], int, int, int | None, int | None] | None = None

    for tok in iter_sql_tokens(sql, dialect=dialect):
        if tok.kind in _IGNORED_KINDS:
            continue
        if tok.kind == "lparen":
            expect_order_by_kw = False
            depth += 1
            continue
        if tok.kind == "rparen":
            expect_order_by_kw = False
            depth = max(0, depth - 1)
            continue
        if depth != 0:
            continue

        if tok.kind != "word":
            expect_order_by_kw = False
            continue

        word = tok.text.upper()
        if expect_order_by_kw:
            expect_order_by_kw = False
            if word == "BY":
                last_order_by = True
                continue

        if word in ("UNION", "INTERSECT", "EXCEPT"):
            last_order_by = False
            cur_offset_kw = None
            cur_offset_body_start = None
            last_clause = None
        elif word == "ORDER":
            expect_order_by_kw = True
        elif word == "OFFSET":
            # 无条件刷新当前 OFFSET 位置，避免前序列名 `limit` 遮挡后续 `OFFSET ... FETCH ...`
            cur_offset_kw = tok.start
            cur_offset_body_start = tok.end
        elif word == "LIMIT":
            last_clause = ("limit", tok.start, tok.end, cur_offset_kw, cur_offset_body_start)
            cur_offset_kw = None
            cur_offset_body_start = None
        elif word == "FETCH":
            last_clause = ("fetch", tok.start, tok.end, cur_offset_kw, cur_offset_body_start)
            cur_offset_kw = None
            cur_offset_body_start = None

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
