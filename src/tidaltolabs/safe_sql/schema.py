"""参数化 SQL 固定查询的受限 JSON Schema 校验与强类型参数解析。

遵循零外部强依赖设计：仅使用 Python 标准库校验受限白名单 JSON Schema、
强制 `additionalProperties=false`、可选参数 `default` 约束与严格标量类型检查。
"""

from __future__ import annotations

import math
import re
import unicodedata
from datetime import date
from decimal import Decimal
from typing import Any

PARAM_TYPES: tuple[str, ...] = ("string", "integer", "number", "boolean")
TOP_KEYS: frozenset[str] = frozenset({"type", "properties", "required", "additionalProperties"})
PROP_KEYS: frozenset[str] = frozenset(
    {"type", "description", "enum", "minimum", "maximum", "format", "maxLength", "example", "default"}
)
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

MAX_PARAMS = 20
MAX_ENUM_VALUES = 50
DEFAULT_MAX_LENGTH = 200
MAX_LENGTH_LIMIT = 1000
MAX_DESCRIPTION_LENGTH = 300
INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
FLOAT_ABS_MAX = 1e18
FLOAT_ABS_MIN = 1e-18

# 字符串参数值中严禁出现的高危 SQL 片段
FORBIDDEN_VALUE_TOKENS: tuple[str, ...] = ("/*", "*/", "--", ";")

_NO_EXAMPLE = object()


def _is_number(value: Any, ptype: str) -> bool:
    """判定 min / max 的取值是否为 ptype 允许的有限数值（布尔值不算数字）。"""
    if isinstance(value, bool):
        return False
    if ptype == "integer":
        return isinstance(value, int) and INT64_MIN <= value <= INT64_MAX
    if isinstance(value, int):
        return INT64_MIN <= value <= INT64_MAX
    if isinstance(value, float) and math.isfinite(value):
        return value == 0.0 or (FLOAT_ABS_MIN <= abs(value) <= FLOAT_ABS_MAX)
    return False


def pick_example_value(prop: dict[str, Any]) -> Any:
    """提取参数试运行示例值：优先 example → default → enum 首项 → minimum；均无时返回 None。"""
    raw = _pick_example_sentinel(prop)
    return None if raw is _NO_EXAMPLE else raw


def _pick_example_sentinel(prop: dict[str, Any]) -> Any:
    if prop.get("example") is not None:
        return prop["example"]
    if prop.get("default") is not None:
        return prop["default"]
    enum = prop.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    if prop.get("type") in ("integer", "number") and prop.get("minimum") is not None:
        return prop["minimum"]
    return _NO_EXAMPLE


def check_string_chars(name: str, value: str) -> None:
    """执行字符串参数值的字符级安全校验：拒绝反斜杠、控制字符及高危 SQL 片段。"""
    if "\\" in value:
        raise ValueError(f"参数 {name} 不允许包含反斜杠")
    for ch in value:
        category = unicodedata.category(ch)
        if category[0] == "C" or category in ("Zl", "Zp"):
            raise ValueError(f"参数 {name} 不允许包含控制字符（含换行、制表符）")
    for token in FORBIDDEN_VALUE_TOKENS:
        if token in value:
            raise ValueError(f"参数 {name} 不允许包含 {token}")


def _check_date(name: str, value: str) -> None:
    """校验 YYYY-MM-DD 格式及公历日期合法性。"""
    if not _DATE_RE.fullmatch(value):
        raise ValueError(f"参数 {name} 必须是 YYYY-MM-DD 格式的日期")
    try:
        date(int(value[0:4]), int(value[5:7]), int(value[8:10]))
    except ValueError as e:
        raise ValueError(f"参数 {name} 不是有效日期：{value}") from e


def check_scalar_param(name: str, prop: dict[str, Any], value: Any, *, check_enum: bool = True) -> Any:
    """按单个参数 Schema 规则严格校验并原样返回参数值，不满足则抛出 ValueError。"""
    ptype = prop["type"]
    if ptype == "string":
        if not isinstance(value, str):
            raise ValueError(f"参数 {name} 必须是字符串")
        max_len = prop.get("maxLength", DEFAULT_MAX_LENGTH)
        if len(value) > max_len:
            raise ValueError(f"参数 {name} 长度不能超过 {max_len}")
        check_string_chars(name, value)
        if prop.get("format") == "date":
            _check_date(name, value)
    elif ptype == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"参数 {name} 必须是整数")
        if not INT64_MIN <= value <= INT64_MAX:
            raise ValueError(f"参数 {name} 超出整数范围")
    elif ptype == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"参数 {name} 必须是数字")
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"参数 {name} 不能是 NaN 或无穷大")
            if value != 0.0 and (abs(value) > FLOAT_ABS_MAX or abs(value) < FLOAT_ABS_MIN):
                raise ValueError(f"参数 {name} 超出允许的浮点数数量级范围")
        if isinstance(value, int) and not INT64_MIN <= value <= INT64_MAX:
            raise ValueError(f"参数 {name} 超出数字范围")
    else:  # boolean
        if not isinstance(value, bool):
            raise ValueError(f"参数 {name} 必须是布尔值")

    if ptype in ("integer", "number"):
        low, high = prop.get("minimum"), prop.get("maximum")
        if low is not None and value < low:
            raise ValueError(f"参数 {name} 不能小于 {low}")
        if high is not None and value > high:
            raise ValueError(f"参数 {name} 不能大于 {high}")
    if check_enum and "enum" in prop and value not in prop["enum"]:
        raise ValueError(f"参数 {name} 必须是 {'、'.join(str(v) for v in prop['enum'])} 之一")
    return value


def _check_property(name: str, prop: Any, require_example: bool) -> list[str]:
    """校验单个参数属性定义并返回问题列表。"""
    if not NAME_RE.fullmatch(name):
        return [f"参数名 {name!r} 不合法（字母或下划线开头，只含字母、数字、下划线，最长 64 位）"]
    where = f"参数 {name}"
    if not isinstance(prop, dict):
        return [f"{where} 的定义必须是对象"]
    problems: list[str] = []
    unknown = sorted(str(k) for k in prop if k not in PROP_KEYS)
    if unknown:
        problems.append(
            f"{where} 含不支持的关键字：{'、'.join(unknown)}（只允许 {'、'.join(sorted(PROP_KEYS))}）"
        )
    ptype = prop.get("type")
    if not isinstance(ptype, str) or ptype not in PARAM_TYPES:
        problems.append(f"{where} 的 type 必须是 {'、'.join(PARAM_TYPES)} 之一")
        return problems

    description = prop.get("description")
    if not isinstance(description, str) or not description.strip():
        problems.append(f"{where} 必须有 description（说明含义与取值，供大模型阅读）")
    elif len(description) > MAX_DESCRIPTION_LENGTH:
        problems.append(f"{where} 的 description 不能超过 {MAX_DESCRIPTION_LENGTH} 个字符")

    for key in ("minimum", "maximum"):
        if key in prop:
            if ptype not in ("integer", "number"):
                problems.append(f"{where} 是 {ptype} 类型，不能使用 {key}")
            elif not _is_number(prop[key], ptype):
                problems.append(f"{where} 的 {key} 必须是{'整数' if ptype == 'integer' else '数字'}")
    if not problems and "minimum" in prop and "maximum" in prop and prop["minimum"] > prop["maximum"]:
        problems.append(f"{where} 的 minimum 不能大于 maximum")

    if "format" in prop:
        if ptype != "string":
            problems.append(f"{where} 是 {ptype} 类型，不能使用 format")
        elif prop["format"] != "date":
            problems.append(f"{where} 的 format 只支持 date")
    if "maxLength" in prop:
        max_length = prop["maxLength"]
        if ptype != "string":
            problems.append(f"{where} 是 {ptype} 类型，不能使用 maxLength")
        elif isinstance(max_length, bool) or not isinstance(max_length, int) or not 1 <= max_length <= MAX_LENGTH_LIMIT:
            problems.append(f"{where} 的 maxLength 必须是 1~{MAX_LENGTH_LIMIT} 的整数")

    enum = prop.get("enum")
    if "enum" in prop and (not isinstance(enum, list) or not enum or len(enum) > MAX_ENUM_VALUES):
        problems.append(f"{where} 的 enum 必须是 1~{MAX_ENUM_VALUES} 个取值的数组")

    if "default" in prop and prop["default"] is None:
        problems.append(f"{where} 的 default 不能为 null")

    if problems:
        return problems

    if enum is not None:
        seen_enum_keys: set[tuple[str, Any]] = set()
        has_dup = False
        for value in enum:
            try:
                check_scalar_param(name, prop, value, check_enum=False)
            except ValueError as e:
                problems.append(f"{where} 的 enum 取值无效：{e}")
            if isinstance(value, bool):
                ekey: tuple[str, Any] = ("bool", value)
            elif isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
                ekey = ("num", Decimal(str(value)).normalize())
            else:
                ekey = (type(value).__name__, repr(value))
            if ekey in seen_enum_keys:
                has_dup = True
            else:
                seen_enum_keys.add(ekey)
        if has_dup:
            problems.append(f"{where} 的 enum 有重复取值")

    if "default" in prop and prop["default"] is not None:
        try:
            check_scalar_param(name, prop, prop["default"], check_enum=True)
        except ValueError as e:
            problems.append(f"{where} 的 default 无效：{e}")

    if prop.get("example") is not None:
        try:
            check_scalar_param(name, prop, prop["example"], check_enum=True)
        except ValueError as e:
            problems.append(f"{where} 的 example 无效：{e}")
    elif require_example and _pick_example_sentinel(prop) is _NO_EXAMPLE:
        problems.append(
            f"{where} 无法得到示例值：请提供 example，或 enum，或（数值类型）minimum，否则无法试运行"
        )
    return problems


def validate_params_schema(schema: Any, *, require_example: bool = True) -> list[str]:
    """校验参数 Schema（受限 JSON Schema 子集），返回问题列表（空列表表示通过）。

    `require_example=False` 适用于运行时渲染期，仅检查结构约束而不强制要求每个参数具备示例值。
    """
    if not isinstance(schema, dict):
        return ["参数 Schema 必须是 JSON 对象"]
    problems: list[str] = []
    unknown = sorted(str(k) for k in schema if k not in TOP_KEYS)
    if unknown:
        problems.append(
            f"参数 Schema 含不支持的关键字：{'、'.join(unknown)}（只允许 {'、'.join(sorted(TOP_KEYS))}）"
        )
    if schema.get("type") != "object":
        problems.append('参数 Schema 的 type 必须是 "object"')
    if schema.get("additionalProperties") is not False:
        problems.append("参数 Schema 必须声明 additionalProperties=false（不允许多余参数）")

    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        problems.append("参数 Schema 的 properties 必须是对象")
        return problems
    if len(properties) > MAX_PARAMS:
        problems.append(f"参数不能超过 {MAX_PARAMS} 个（当前 {len(properties)} 个）")
    for name, prop in properties.items():
        problems.extend(_check_property(str(name), prop, require_example))

    required = schema.get("required", [])
    if not isinstance(required, list) or any(not isinstance(r, str) for r in required):
        problems.append("required 必须是字符串数组")
    else:
        if len(set(required)) != len(required):
            problems.append("required 有重复项")
        undefined = sorted(set(required) - set(properties))
        if undefined:
            problems.append(f"required 里的 {'、'.join(undefined)} 没有对应的参数定义")
        not_required = sorted(set(properties) - set(required))
        missing_defaults = [
            n
            for n in not_required
            if not isinstance(properties.get(n), dict) or properties[n].get("default") is None
        ]
        if missing_defaults:
            problems.append(
                f"未列在 required 中的可选参数必须提供合法 default 默认值，缺少：{'、'.join(missing_defaults)}"
            )
    return problems


def coerce_params(params_schema: dict[str, Any], values: Any) -> dict[str, Any]:
    """按 Schema 严格校验并类型化入参；支持可选参数缺失或传 None 时回填 Schema `default`。"""
    if not isinstance(values, dict):
        raise ValueError("参数必须是 JSON 对象")
    properties: dict[str, Any] = params_schema.get("properties") or {}
    required_set = set(params_schema.get("required") or [])
    errors: list[str] = []
    extra = sorted(str(k) for k in values if k not in properties)
    if extra:
        errors.append(f"不允许的参数：{'、'.join(extra)}")
    missing: list[str] = []
    typed: dict[str, Any] = {}
    for name, prop in properties.items():
        raw = values.get(name)
        if raw is None:
            if name not in required_set and prop.get("default") is not None:
                effective = prop["default"]
            else:
                missing.append(name)
                continue
        else:
            effective = raw
        try:
            typed[name] = check_scalar_param(name, prop, effective, check_enum=True)
        except ValueError as e:
            errors.append(str(e))
    if missing:
        errors.insert(0, f"缺少必填参数：{'、'.join(missing)}")
    if errors:
        raise ValueError("；".join(errors))
    return typed


def build_example_values(params_schema: dict[str, Any]) -> dict[str, Any]:
    """依据各参数 example / default / enum 首项 / minimum 构建完整示例参数字典。"""
    values: dict[str, Any] = {}
    for name, prop in (params_schema.get("properties") or {}).items():
        example = _pick_example_sentinel(prop)
        if example is _NO_EXAMPLE:
            raise ValueError(f"参数 {name} 没有示例值")
        values[name] = example
    return values
