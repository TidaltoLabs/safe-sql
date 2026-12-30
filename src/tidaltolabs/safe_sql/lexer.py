"""方言感知的零依赖 SQL 词法扫描器（供本仓及下游插件统一复用）。

核心保证：
- 纯 Python 标准库实现，零第三方运行时依赖；
- 无损词法切分：任意输入 `sql` 满足 `"".join(t.text for t in iter_sql_tokens(sql, ...)) == sql`；
- 精确处理单引号、双引号、反引号、方括号标识符、PostgreSQL 美元引号（`$$` / `$tag$`）、
  行注释（`--` / 方言允许时的 `#`）、嵌套块注释（`/* /* ... */ */`）、反斜杠与双写引号转义、
  括号/逗号/分号/空白及未闭合片段。
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from .dialects import (
    DEFAULT_DIALECT_REGISTRY,
    DialectLexFlags,
    DialectRegistry,
    normalize_dialect_alias,
)

SqlTokenKind = Literal[
    "word",
    "number",
    "string",
    "ident",
    "dollar_string",
    "line_comment",
    "block_comment",
    "whitespace",
    "lparen",
    "rparen",
    "comma",
    "semicolon",
    "other",
]

__all__ = [
    "DialectLexFlags",
    "SqlToken",
    "SqlTokenKind",
    "dialect_lex_flags",
    "iter_sql_tokens",
    "normalize_dialect_alias",
]


@dataclass(frozen=True, slots=True)
class SqlToken:
    """单个 SQL 词法单元（保留原始文本切片、字符偏移 `[start, end)` 与闭合状态）。"""

    kind: SqlTokenKind
    text: str
    start: int
    end: int
    closed: bool = True


def dialect_lex_flags(
    dialect: str = "ansi",
    *,
    backslash_escape: bool | None = None,
    backtick_quote: bool | None = None,
    bracket_ident: bool | None = None,
    dollar_quote: bool | None = None,
    hash_comment: bool | None = None,
    nested_block_comment: bool | None = None,
    dialect_registry: DialectRegistry | None = None,
) -> DialectLexFlags:
    """根据 SQL 方言及可选显式覆写开关返回词法特性配置（统一来自 `DialectRegistry`）。"""
    registry = DEFAULT_DIALECT_REGISTRY if dialect_registry is None else dialect_registry
    base = registry.resolve(dialect or "ansi", strict=False).lex_flags
    if (
        backslash_escape is None
        and hash_comment is None
        and backtick_quote is None
        and bracket_ident is None
        and dollar_quote is None
        and nested_block_comment is None
    ):
        return base
    return DialectLexFlags(
        backslash_escape=base.backslash_escape if backslash_escape is None else backslash_escape,
        hash_comment=base.hash_comment if hash_comment is None else hash_comment,
        pg_escape_string=base.pg_escape_string,
        backtick_quote=base.backtick_quote if backtick_quote is None else backtick_quote,
        bracket_ident=base.bracket_ident if bracket_ident is None else bracket_ident,
        dollar_quote=base.dollar_quote if dollar_quote is None else dollar_quote,
        nested_block_comment=(
            base.nested_block_comment if nested_block_comment is None else nested_block_comment
        ),
    )


def _find_line_comment_end(text: str, start: int) -> int:
    """定位单行注释结尾位置（同时识别独立 `\\r`、`\\n` 与 `\\r\\n`，不包含换行符本身）。"""
    n = len(text)
    pos = start
    while pos < n:
        ch = text[pos]
        if ch == "\n" or ch == "\r":
            return pos
        pos += 1
    return n


def _skip_block_comment(text: str, start: int, *, nested: bool) -> tuple[int, bool]:
    """跳过 `/* ... */` 块注释并返回 `(结束偏移, 是否闭合)`；`nested=True` 时支持 PG/DuckDB 嵌套深度计数。"""
    n = len(text)
    if not nested:
        end = text.find("*/", start + 2)
        if end < 0:
            return n, False
        return end + 2, True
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
    return pos, depth == 0


def _is_pg_escape_string_prefix(text: str, quote_pos: int) -> bool:
    """判断位于 `quote_pos` 的单引号是否紧跟独立 `E` / `e` 前缀（避免误伤 `LIKE'...'`）。"""
    if quote_pos <= 0 or text[quote_pos - 1] not in ("E", "e"):
        return False
    if quote_pos == 1:
        return True
    prev = text[quote_pos - 2]
    return not (prev.isalnum() or prev == "_")


def _match_dollar_tag(text: str, pos: int) -> str | None:
    """识别 PostgreSQL 美元引号定界符（如 `$$`、`$tag$`、`$中$`），排除 `$1` 等数字位置参数。"""
    n = len(text)
    if pos >= n or text[pos] != "$":
        return None
    end = pos + 1
    if end < n and text[end] == "$":
        return "$$"
    if end < n and (text[end].isalpha() or text[end] == "_" or ord(text[end]) >= 0x80):
        end += 1
        while end < n and (text[end].isalnum() or text[end] == "_" or ord(text[end]) >= 0x80):
            end += 1
        if end < n and text[end] == "$":
            return text[pos : end + 1]
    return None


def _scan_quoted(
    text: str,
    start: int,
    quote: str,
    *,
    close_quote: str | None = None,
    allow_backslash: bool,
) -> tuple[int, bool]:
    """从开引号位置扫描至对应闭合引号后一位并返回 `(结束偏移, 是否闭合)`（支持双写与可选反斜杠转义）。"""
    n = len(text)
    end_ch = quote if close_quote is None else close_quote
    pos = start + 1
    while pos < n:
        ch = text[pos]
        if allow_backslash and ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch == end_ch:
            if pos + 1 < n and text[pos + 1] == end_ch:
                pos += 2
                continue
            return pos + 1, True
        pos += 1
    return n, False


def iter_sql_tokens(
    sql: str,
    *,
    dialect: str = "ansi",
    backslash_escape: bool | None = None,
    double_quote_backslash: bool = False,
    backtick_quote: bool | None = None,
    bracket_ident: bool | None = None,
    dollar_quote: bool | None = None,
    hash_comment: bool | None = None,
    nested_block_comment: bool | None = None,
    dialect_registry: DialectRegistry | None = None,
) -> Iterator[SqlToken]:
    """按指定 SQL 方言单趟无损切分 SQL 文本并产出 `SqlToken` 流。

    参数说明：
    - `sql`：原始 SQL 字符串；
    - `dialect`：目标 SQL 方言，默认 `"ansi"`（关闭单引号默认 `\\` 转义、`#` 行注释、反引号、方括号与美元引号）；
      `mysql` / `starrocks` / `doris` 开启默认 `\\` 转义、`#` 行注释与反引号引号，关闭美元引号；
      `postgres` / `postgresql` / `duckdb` 支持嵌套 `/* /* ... */ */` 块注释、`E'...'` 与美元引号；
      `snowflake` 开启美元引号；
      `sqlite` / `tsql` / `mssql` / `sqlserver` 开启方括号标识符 `[...]`；
    - 其余关键字参数可在特殊词法校验场景（如参数化模板占位符扫描）下显式覆写方言默认开关；
    - `double_quote_backslash`：默认 `False`；设为 `True` 时在双引号 `\"...\"` 内同样跳过 `\\x` 转义序列；
    - `dialect_registry`：可选自定义方言注册表，缺省使用全局不可变 `DEFAULT_DIALECT_REGISTRY`。
    """
    if not sql:
        return
    flags = dialect_lex_flags(
        dialect,
        backslash_escape=backslash_escape,
        backtick_quote=backtick_quote,
        bracket_ident=bracket_ident,
        dollar_quote=dollar_quote,
        hash_comment=hash_comment,
        nested_block_comment=nested_block_comment,
        dialect_registry=dialect_registry,
    )
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        # 1. 空白序列
        if ch.isspace():
            j = i + 1
            while j < n and sql[j].isspace():
                j += 1
            yield SqlToken("whitespace", sql[i:j], i, j)
            i = j
            continue

        # 2. 单行注释（`--` 或方言允许时的 `#`）；换行符留给下一 token 以保持精确边界
        if (ch == "-" and nxt == "-") or (flags.hash_comment and ch == "#"):
            j = _find_line_comment_end(sql, i + (2 if ch == "-" else 1))
            yield SqlToken("line_comment", sql[i:j], i, j)
            i = j
            continue

        # 3. 块注释（PG / DuckDB 支持嵌套深度计数）
        if ch == "/" and nxt == "*":
            j, closed = _skip_block_comment(sql, i, nested=flags.nested_block_comment)
            yield SqlToken("block_comment", sql[i:j], i, j, closed=closed)
            i = j
            continue

        # 4. PostgreSQL / DuckDB / Snowflake 美元引号 `$$...$$` 或 `$tag$...$tag$`
        if flags.dollar_quote and ch == "$":
            tag = _match_dollar_tag(sql, i)
            if tag is not None:
                close_pos = sql.find(tag, i + len(tag))
                if close_pos < 0:
                    j, closed = n, False
                else:
                    j, closed = close_pos + len(tag), True
                yield SqlToken("dollar_string", sql[i:j], i, j, closed=closed)
                i = j
                continue

        # 5. 单引号字符串字面量（按方言及独立 `E'...'` 前缀控制反斜杠转义）
        if ch == "'":
            allow_bs = flags.backslash_escape or (
                flags.pg_escape_string and _is_pg_escape_string_prefix(sql, i)
            )
            j, closed = _scan_quoted(sql, i, "'", allow_backslash=allow_bs)
            yield SqlToken("string", sql[i:j], i, j, closed=closed)
            i = j
            continue

        # 6. 双引号标识符
        if ch == '"':
            j, closed = _scan_quoted(sql, i, '"', allow_backslash=double_quote_backslash)
            yield SqlToken("ident", sql[i:j], i, j, closed=closed)
            i = j
            continue

        # 7. 反引号标识符（方言允许时）
        if flags.backtick_quote and ch == "`":
            j, closed = _scan_quoted(sql, i, "`", allow_backslash=False)
            yield SqlToken("ident", sql[i:j], i, j, closed=closed)
            i = j
            continue

        # 8. 方括号标识符 `[...]`（仅在 SQLite / T-SQL 等方言开启；支持 `]]` 转义）
        if flags.bracket_ident and ch == "[":
            j, closed = _scan_quoted(sql, i, "[", close_quote="]", allow_backslash=False)
            yield SqlToken("ident", sql[i:j], i, j, closed=closed)
            i = j
            continue

        # 9. 结构标点
        if ch == "(":
            yield SqlToken("lparen", ch, i, i + 1)
            i += 1
            continue
        if ch == ")":
            yield SqlToken("rparen", ch, i, i + 1)
            i += 1
            continue
        if ch == ",":
            yield SqlToken("comma", ch, i, i + 1)
            i += 1
            continue
        if ch == ";":
            yield SqlToken("semicolon", ch, i, i + 1)
            i += 1
            continue

        # 10. 单词（关键字 / 未引号标识符）
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            yield SqlToken("word", sql[i:j], i, j)
            i = j
            continue

        # 11. 整数或简单小数
        if ch.isdigit():
            j = i + 1
            while j < n and sql[j].isdigit():
                j += 1
            if j < n and sql[j] == "." and j + 1 < n and sql[j + 1].isdigit():
                j += 2
                while j < n and sql[j].isdigit():
                    j += 1
            yield SqlToken("number", sql[i:j], i, j)
            i = j
            continue

        # 12. 其余单字符（运算符、占位符字符、位置参数符号等）
        yield SqlToken("other", ch, i, i + 1)
        i += 1
