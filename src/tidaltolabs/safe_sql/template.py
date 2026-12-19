"""参数化 SQL 模板安全校验与确定性字面量渲染。

渲染行为在 Python 与 JVM/Kotlin 网关侧需保持 100% 字节级一致（由黄金契约测试保障）。
"""

from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from .schema import (
    FLOAT_ABS_MAX,
    FLOAT_ABS_MIN,
    INT64_MAX,
    INT64_MIN,
    NAME_RE,
    PARAM_TYPES,
    check_string_chars,
    coerce_params,
    validate_params_schema,
)

# 布尔字面量渲染为 TRUE/FALSE 关键字的 SQL 方言（其余方言及未指定时保持 1/0）
_BOOLEAN_KEYWORD_DIALECTS: frozenset[str] = frozenset(
    {"postgres", "postgresql", "ansi", "duckdb", "trino", "presto", "snowflake", "bigquery"}
)

PLACEHOLDER_RE = re.compile(r"#\{([^{}]*)\}")
# PostgreSQL 允许任意非空白/非控制符 Unicode 美元引号标签（如 $$、$tag$、$中$）
_DOLLAR_QUOTE_RE = re.compile(r"\$[^$\s'\"`(),;]*\$")
MAX_TEMPLATE_LENGTH = 8000

# 剥离合法占位符后，模板原文严禁出现的高危字符或注释前缀
FORBIDDEN_TEMPLATE_TOKENS: tuple[tuple[str, str], ...] = (
    ("#", "# 字符（占位符 #{name} 以外不允许出现 #）"),
    (";", "分号 ;（只允许单条语句）"),
    ("--", "行注释 --"),
    ("/*", "块注释 /*"),
    ("\\", "反斜杠"),
    ("\x00", "NUL 字符"),
)


def find_quoted_placeholders(template: str) -> list[str]:
    """扫描位于单引号、双引号或反引号字面量内部的占位符参数名（正确跳过反斜杠及双写引号转义）。"""
    found: list[str] = []
    quote: str | None = None
    i = 0
    n = len(template)
    while i < n:
        ch = template[i]
        if quote is not None:
            if ch == "\\" and quote in ("'", '"') and i + 1 < n:
                i += 2
                continue
            if ch == quote and i + 1 < n and template[i + 1] == quote:
                i += 2
                continue
        if template.startswith("#{", i):
            m = PLACEHOLDER_RE.match(template, i)
            if quote is not None:
                found.append(m.group(1) if m else "")
            if m:
                i = m.end()
                continue
        elif quote is None:
            if ch in "'\"`":
                quote = ch
        elif ch == quote:
            quote = None
        i += 1
    return found


# 内部私有别名（不放入 __all__，严守 A04 零下划线导出规范）
_quoted_placeholders = find_quoted_placeholders


def _has_unquoted_dollar_quote(text: str) -> bool:
    """仅在非单引号/双引号/反引号字面量外部检测 PG 美元引号（避免误杀 REGEXP_EXTRACT 中的 `$`）。"""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is None:
            if ch in "'\"`":
                quote = ch
                out.append(" ")
            else:
                out.append(ch)
        else:
            # 兼容 MySQL/StarRocks 反斜杠转义（如 \' / \" / \\）
            if ch == "\\" and quote in ("'", '"') and i + 1 < n:
                i += 2
                continue
            # 处理标准 SQL 双写引号转义 ''
            if ch == quote:
                if i + 1 < n and text[i + 1] == quote:
                    i += 2
                    continue
                quote = None
                out.append(" ")
        i += 1
    return bool(_DOLLAR_QUOTE_RE.search("".join(out)))


def validate_template(sql_template: Any, params_schema: Any) -> list[str]:
    """校验 SQL 模板语法、占位符与 Schema 双向覆盖关系及禁用词法片段。"""
    if not isinstance(sql_template, str) or not sql_template.strip():
        return ["SQL 模板不能为空"]
    problems: list[str] = []
    if len(sql_template) > MAX_TEMPLATE_LENGTH:
        problems.append(f"SQL 模板不能超过 {MAX_TEMPLATE_LENGTH} 个字符")

    names: list[str] = []
    for m in PLACEHOLDER_RE.finditer(sql_template):
        raw = m.group(1)
        if raw.endswith("?"):
            problems.append(
                f"不支持可选占位符 #{{{raw}}}：模板不支持 #{{name?}} 语法，"
                "请在 paramsSchema 中通过非 required + default 定义可选参数"
            )
        elif not NAME_RE.fullmatch(raw):
            problems.append(f"占位符 #{{{raw}}} 的参数名不合法")
        else:
            names.append(raw)
    for raw in find_quoted_placeholders(sql_template):
        problems.append(f"占位符 #{{{raw}}} 不能放在引号里：字符串参数会自动加引号，请直接写 #{{{raw}}}")

    rest = PLACEHOLDER_RE.sub(" ", sql_template)
    for token, label in FORBIDDEN_TEMPLATE_TOKENS:
        if token in rest:
            problems.append(f"SQL 模板不允许出现{label}")
    if _has_unquoted_dollar_quote(rest):
        problems.append("SQL 模板不允许出现美元引号标记（$$ / $tag$）")

    properties = params_schema.get("properties") if isinstance(params_schema, dict) else None
    if isinstance(properties, dict):
        unknown = sorted(set(names) - set(properties))
        if unknown:
            problems.append("模板里的占位符 " + "、".join(f"#{{{n}}}" for n in unknown) + " 没有对应的参数定义")
        unused = sorted(set(properties) - set(names))
        if unused:
            problems.append("参数 " + "、".join(unused) + " 没有在模板中使用")
    return problems


def render_literal(value: Any, ptype: str, *, dialect: str | None = None) -> str:
    """将类型化后的标量参数渲染为标准 SQL 字面量（负数外包括号、禁止科学计数法与非有限浮点）。"""
    if ptype not in PARAM_TYPES:
        raise ValueError(f"不支持的参数类型 {ptype!r}")
    if ptype == "boolean":
        if not isinstance(value, bool):
            raise ValueError(f"布尔参数必须是布尔值，收到 {value!r}")
        eff_dialect = (dialect or "").strip().lower()
        if eff_dialect in _BOOLEAN_KEYWORD_DIALECTS:
            return "TRUE" if value else "FALSE"
        return "1" if value else "0"
    if ptype == "string":
        if not isinstance(value, str):
            raise ValueError(f"字符串参数必须是字符串，收到 {value!r}")
        check_string_chars("value", value)
        return "'" + value.replace("'", "''") + "'"
    if isinstance(value, bool):
        raise ValueError(f"数值参数不支持布尔值 {value!r}")
    if ptype == "integer":
        if not isinstance(value, int):
            raise ValueError(f"整数参数必须是整数，收到 {value!r}")
        if not INT64_MIN <= value <= INT64_MAX:
            raise ValueError(f"整数参数超出范围，收到 {value!r}")
        literal = str(value)
    else:
        if not isinstance(value, (int, float)):
            raise ValueError(f"数值参数必须是数字，收到 {value!r}")
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"数值参数必须为有限实数，收到 {value!r}")
            if value != 0.0 and (abs(value) > FLOAT_ABS_MAX or abs(value) < FLOAT_ABS_MIN):
                raise ValueError(f"数值参数超出允许的浮点数数量级范围，收到 {value!r}")
        elif not INT64_MIN <= value <= INT64_MAX:
            raise ValueError(f"数值参数超出范围，收到 {value!r}")
        try:
            dec = Decimal(str(value))
        except InvalidOperation as exc:
            raise ValueError(f"无法将 {value!r} 渲染为十进制数值") from exc
        if not dec.is_finite():
            raise ValueError(f"数值参数必须为有限实数，收到 {value!r}")
        literal = format(dec, "f")
        if dec == 0 and literal.startswith("-"):
            literal = literal[1:]
    return f"({literal})" if literal.startswith("-") else literal


def render_template(
    sql_template: str,
    params_schema: dict[str, Any],
    values: dict[str, Any],
    *,
    dialect: str | None = None,
) -> str:
    """单遍安全渲染参数化 SQL 模板（完成 Schema/模板/参数校验后替换为 SQL 字面量）。"""
    problems = validate_params_schema(params_schema, require_example=False)
    if problems:
        raise ValueError("参数 Schema 无效：" + "；".join(problems))
    problems = validate_template(sql_template, params_schema)
    if problems:
        raise ValueError("SQL 模板无效：" + "；".join(problems))
    typed = coerce_params(params_schema, values)
    properties: dict[str, Any] = params_schema.get("properties") or {}
    return PLACEHOLDER_RE.sub(
        lambda m: render_literal(typed[m.group(1)], properties[m.group(1)]["type"], dialect=dialect),
        sql_template,
    )
