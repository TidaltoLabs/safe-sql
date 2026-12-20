"""safe-sql Hypothesis 属性模糊测试（验证字面量往返安全与 LIMIT 词法扫描不变量）。"""

from __future__ import annotations

import math
import unicodedata

import sqlglot
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlglot import exp

from tidaltolabs.safe_sql import (
    FLOAT_ABS_MAX,
    FLOAT_ABS_MIN,
    FORBIDDEN_VALUE_TOKENS,
    INT64_MAX,
    INT64_MIN,
    iter_sql_tokens,
    render_literal,
    scan_top_level_order_and_limit,
    strip_top_level_limit,
    validate_template,
)


def _is_safe_string(s: str) -> bool:
    if "\\" in s:
        return False
    if any(tok in s for tok in FORBIDDEN_VALUE_TOKENS):
        return False
    return all(unicodedata.category(ch)[0] != "C" and unicodedata.category(ch) not in ("Zl", "Zp") for ch in s)


_SAFE_STRING_STRATEGY: st.SearchStrategy[str] = st.text(
    alphabet=st.characters(blacklist_categories=("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"), blacklist_characters="\\;"),
    max_size=60,
).filter(_is_safe_string)


@settings(max_examples=80, deadline=None)
@given(value=_SAFE_STRING_STRATEGY, dialect=st.sampled_from(["ansi", "postgres", "duckdb", "sqlite", "mysql"]))
def test_render_literal_string_roundtrip_sqlglot(value: str, dialect: str) -> None:
    """任意合法字符串渲染为字面量后，经 sqlglot 回环解析必须严格还原为单个等值字符串。"""
    literal_sql = render_literal(value, "string", dialect=dialect)
    read_dialect = None if dialect == "ansi" else dialect
    tree = sqlglot.parse_one(f"SELECT {literal_sql}", read=read_dialect)
    assert isinstance(tree, exp.Select)
    assert len(tree.expressions) == 1
    node = tree.expressions[0]
    assert isinstance(node, exp.Literal) and node.is_string
    assert node.this == value


@settings(max_examples=60, deadline=None)
@given(
    prefix=st.text(max_size=10),
    token=st.sampled_from(["\\", "\n", "\r", "\t", "\x00", "/*", "*/", "--", ";"]),
    suffix=st.text(max_size=10),
)
def test_render_literal_string_rejects_forbidden_tokens(prefix: str, token: str, suffix: str) -> None:
    """包含任何高危字符或控制符的字符串必须无条件被 render_literal 拒收。"""
    try:
        render_literal(prefix + token + suffix, "string")
    except ValueError:
        return
    raise AssertionError(f"未能拦截高危字符串片段: {token!r}")


@settings(max_examples=80, deadline=None)
@given(n=st.integers(min_value=INT64_MIN, max_value=INT64_MAX))
def test_render_literal_integer_roundtrip(n: int) -> None:
    """int64 范围内任意整数渲染后应可无歧义解析（负数外包括号）。"""
    out = render_literal(n, "integer")
    if n < 0:
        assert out.startswith("(") and out.endswith(")")
    else:
        assert out == str(n)
    tree = sqlglot.parse_one(f"SELECT {out}")
    assert isinstance(tree, exp.Select) and len(tree.expressions) == 1


@settings(max_examples=80, deadline=None)
@given(
    x=st.floats(allow_nan=False, allow_infinity=False).filter(
        lambda v: v == 0.0 or (FLOAT_ABS_MIN <= abs(v) <= FLOAT_ABS_MAX)
    )
)
def test_render_literal_number_no_scientific_notation(x: float) -> None:
    """合法浮点数渲染后不含科学计数法记号 `e`/`E`，且 `-0.0` 归一为正零。"""
    out = render_literal(x, "number")
    assert "e" not in out and "E" not in out
    if x == 0.0:
        assert not out.startswith("(") and not out.startswith("-")
    elif math.copysign(1.0, x) < 0:
        assert out.startswith("(") and out.endswith(")")


@settings(max_examples=80, deadline=None)
@given(
    leading_ws=st.text(alphabet=" \t\n", max_size=6),
    limit_n=st.integers(min_value=1, max_value=10000),
    semi=st.booleans(),
    quote_body=st.text(alphabet="abcLIMIT 123 ", max_size=24),
)
def test_strip_top_level_limit_offset_and_quote_invariants(
    leading_ws: str,
    limit_n: int,
    semi: bool,
    quote_body: str,
) -> None:
    """验证前导空白下剥离偏移零错位，且引号内部伪造 LIMIT 绝不被误剥。"""
    base_sql = f"{leading_ws}SELECT id, '{quote_body}' AS note FROM t ORDER BY id"
    no_limit_scan = scan_top_level_order_and_limit(base_sql)
    assert no_limit_scan.limit_start is None
    assert strip_top_level_limit(base_sql) == base_sql

    suffix = f" LIMIT {limit_n}" + (";" if semi else "")
    full_sql = base_sql + suffix
    stripped = strip_top_level_limit(full_sql, preserve_semicolon=True)
    expected = base_sql + (";" if semi else "")
    assert stripped == expected


@settings(max_examples=40, deadline=None)
@given(param_name=st.from_regex(r"[A-Za-z_][A-Za-z0-9_]{0,12}", fullmatch=True))
def test_validate_template_rejects_quoted_and_dollar_wrapped_placeholders(param_name: str) -> None:
    """任何单引号或美元引号包裹的合法参数占位符都必须被 validate_template 拒收。"""
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": [param_name],
        "properties": {param_name: {"type": "string", "description": "测试参数", "example": "ok"}},
    }
    assert any("引号" in e for e in validate_template(f"SELECT id FROM t WHERE c = '#{{{param_name}}}'", schema))
    assert any("美元引号" in e for e in validate_template(f"SELECT id FROM t WHERE c = $$#{{{param_name}}}$$", schema))


@settings(max_examples=100, deadline=None)
@given(
    sql=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'\"`[]$/*-#;\r\n\t ()=,.:\\中",
        max_size=100,
    ),
    dialect=st.sampled_from(["ansi", "postgres", "mysql", "starrocks", "sqlite", "duckdb"]),
)
def test_iter_sql_tokens_lossless_concat_multidialect(sql: str, dialect: str) -> None:
    """属性测试：任意输入在 6 大主流方言下经 iter_sql_tokens 切分后无损拼接必须严格还原原串。"""
    assert "".join(tok.text for tok in iter_sql_tokens(sql, dialect=dialect)) == sql
