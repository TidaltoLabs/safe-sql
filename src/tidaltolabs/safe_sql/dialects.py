"""零第三方依赖的 SQL 方言元信息注册表与默认内置方言集合。

核心约束：
- 仅依赖 Python 标准库，严禁导入 `sqlglot`；
- `DialectSpec` 与 `DialectLexFlags` 均采用不可变 frozen+slots dataclass；
- `DEFAULT_DIALECT_REGISTRY` 为全局只读不可变单例（调用 `register` 直接抛 `TypeError`），
  需要扩展自定义方言时请使用 `build_default_dialect_registry()` 或 `clone()` 获取独立可写副本；
- `explain_prefix` 在构造期强制校验以 `EXPLAIN` 开头且不含分号、注释标记或换行，防止前缀注入。
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Literal

StringEscapeStyle = Literal["standard", "backslash", "pg_escape"]
LimitStyle = Literal["limit", "fetch_first"]

_DIALECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_EXPLAIN_PREFIX_RE = re.compile(r"^EXPLAIN(?:\s|$)", re.IGNORECASE)
_EXPLAIN_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (";", "--", "/*", "*/", "\r", "\n", "\x00")
_VALID_IDENTIFIER_QUOTES: frozenset[str] = frozenset({'"', "`", "["})
_VALID_STRING_ESCAPE_STYLES: frozenset[str] = frozenset({"standard", "backslash", "pg_escape"})
_VALID_LIMIT_STYLES: frozenset[str] = frozenset({"limit", "fetch_first"})


@dataclass(frozen=True, slots=True)
class DialectLexFlags:
    """单个 SQL 方言的词法特性开关集合。"""

    backslash_escape: bool = False
    hash_comment: bool = False
    pg_escape_string: bool = False
    backtick_quote: bool = False
    bracket_ident: bool = False
    dollar_quote: bool = False
    nested_block_comment: bool = False


def _validate_dialect_token(raw: str, *, field_name: str) -> str:
    """归一化并校验方言规范名或别名（小写、非空、仅含安全字符）。"""
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} 必须是字符串，收到 {raw!r}")
    norm = raw.strip().lower()
    if not norm or not _DIALECT_NAME_RE.fullmatch(norm):
        raise ValueError(f"{field_name} 非法：{raw!r}（仅允许小写字母、数字、下划线或连字符，且不能为空）")
    return norm


def _normalize_optional_dialect(raw: str | None) -> str | None:
    """归一化可选 sqlglot 方言名（空串视为 None）。"""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"sqlglot 方言名必须是字符串或 None，收到 {raw!r}")
    norm = raw.strip().lower()
    return norm or None


def _validate_explain_prefix(raw: str) -> str:
    """校验 EXPLAIN 前缀必须以 EXPLAIN 开头且不含注入风险字符。"""
    if not isinstance(raw, str):
        raise ValueError(f"explain_prefix 必须是字符串，收到 {raw!r}")
    stripped = raw.strip()
    if not stripped or not _EXPLAIN_PREFIX_RE.match(stripped):
        raise ValueError(f"explain_prefix 必须去除首尾空白后以 EXPLAIN 开头，收到 {raw!r}")
    for token in _EXPLAIN_FORBIDDEN_SUBSTRINGS:
        if token in raw:
            raise ValueError(f"explain_prefix 不允许包含高危字符或注释标记 {token!r}，收到 {raw!r}")
    return raw


@dataclass(frozen=True, slots=True)
class DialectSpec:
    """不可变 SQL 方言能力、词法与安全基线描述。"""

    name: str
    aliases: tuple[str, ...] = ()
    sqlglot_read: str | None = None
    sqlglot_write: str | None = None
    lex_flags: DialectLexFlags = field(default_factory=DialectLexFlags)
    boolean_keyword: bool = False
    supports_catalog: bool = True
    whole_row_reference_check: bool = False
    identifier_quote: str = '"'
    string_escape_style: StringEscapeStyle = "standard"
    explain_prefix: str = "EXPLAIN "
    limit_style: LimitStyle = "limit"
    forbidden_functions: frozenset[str] = frozenset()
    forbidden_function_prefixes: tuple[str, ...] = ()
    forbidden_schemas: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """归一化名称、别名、禁用清单并严格校验引号、转义、分页风格与 EXPLAIN 前缀。"""
        norm_name = _validate_dialect_token(self.name, field_name="name")
        object.__setattr__(self, "name", norm_name)

        norm_aliases: list[str] = []
        seen_aliases: set[str] = set()
        for alias in self.aliases:
            norm_alias = _validate_dialect_token(alias, field_name="alias")
            if norm_alias == norm_name or norm_alias in seen_aliases:
                continue
            seen_aliases.add(norm_alias)
            norm_aliases.append(norm_alias)
        object.__setattr__(self, "aliases", tuple(norm_aliases))

        object.__setattr__(self, "sqlglot_read", _normalize_optional_dialect(self.sqlglot_read))
        object.__setattr__(self, "sqlglot_write", _normalize_optional_dialect(self.sqlglot_write))

        if not isinstance(self.lex_flags, DialectLexFlags):
            raise ValueError(f"lex_flags 必须是 DialectLexFlags 实例，收到 {type(self.lex_flags).__name__}")

        if self.identifier_quote not in _VALID_IDENTIFIER_QUOTES:
            raise ValueError(
                f"identifier_quote 非法：{self.identifier_quote!r}（仅支持 {sorted(_VALID_IDENTIFIER_QUOTES)}）"
            )
        if self.string_escape_style not in _VALID_STRING_ESCAPE_STYLES:
            raise ValueError(
                f"string_escape_style 非法：{self.string_escape_style!r}"
                f"（仅支持 {sorted(_VALID_STRING_ESCAPE_STYLES)}）"
            )
        if self.limit_style not in _VALID_LIMIT_STYLES:
            raise ValueError(
                f"limit_style 非法：{self.limit_style!r}（仅支持 {sorted(_VALID_LIMIT_STYLES)}）"
            )

        _validate_explain_prefix(self.explain_prefix)

        norm_funcs = frozenset(
            str(fn).strip().lower() for fn in self.forbidden_functions if str(fn).strip()
        )
        object.__setattr__(self, "forbidden_functions", norm_funcs)

        seen_pfx: set[str] = set()
        norm_pfxs: list[str] = []
        for pfx in self.forbidden_function_prefixes:
            cleaned = str(pfx).strip().lower()
            if cleaned and cleaned not in seen_pfx:
                seen_pfx.add(cleaned)
                norm_pfxs.append(cleaned)
        object.__setattr__(self, "forbidden_function_prefixes", tuple(norm_pfxs))

        norm_schemas = frozenset(
            str(schema).strip().lower() for schema in self.forbidden_schemas if str(schema).strip()
        )
        object.__setattr__(self, "forbidden_schemas", norm_schemas)


def _fallback_spec_for_unknown(raw_name: str) -> DialectSpec:
    """为未注册方言构建安全透传的回退规格（词法开关全关闭，保留合法 sqlglot 读写方言透传）。"""
    eff = raw_name.strip().lower()
    if eff and _DIALECT_NAME_RE.fullmatch(eff):
        return DialectSpec(name=eff, sqlglot_read=eff, sqlglot_write=eff, lex_flags=DialectLexFlags())
    return DialectSpec(name="unknown", sqlglot_read=None, sqlglot_write=None, lex_flags=DialectLexFlags())


class DialectRegistry:
    """线程安全的 SQL 方言规格注册表（支持只读冻结与克隆扩展）。"""

    def __init__(self, specs: tuple[DialectSpec, ...] = (), *, readonly: bool = False) -> None:
        self._lock = threading.RLock()
        self._specs: dict[str, DialectSpec] = {}
        self._aliases: dict[str, str] = {}
        self._readonly = False
        for spec in specs:
            self.register(spec)
        self._readonly = readonly

    @property
    def readonly(self) -> bool:
        """指示当前注册表是否为只读不可变实例。"""
        return self._readonly

    def register(self, spec: DialectSpec, *, replace: bool = False) -> None:
        """注册单个方言规格；只读注册表抛 `TypeError`，名称/别名冲突抛 `ValueError`。"""
        if self._readonly:
            raise TypeError(
                "默认方言注册表为只读不可变实例，请先调用 build_default_dialect_registry() 或 clone() 获取可写副本"
            )
        if not isinstance(spec, DialectSpec):
            raise TypeError(f"spec 必须是 DialectSpec 实例，收到 {type(spec).__name__}")

        with self._lock:
            existing_target = self._aliases.get(spec.name)
            if existing_target is not None and existing_target != spec.name:
                raise ValueError(
                    f"方言规范名 {spec.name!r} 与现有方言 {existing_target!r} 的别名冲突"
                )
            if spec.name in self._specs and not replace:
                raise ValueError(f"方言 {spec.name!r} 已存在；如需覆写请显式传入 replace=True")

            for alias in spec.aliases:
                alias_target = self._aliases.get(alias)
                if alias_target is not None and alias_target != spec.name:
                    raise ValueError(
                        f"方言 {spec.name!r} 的别名 {alias!r} 与现有方言 {alias_target!r} 冲突"
                    )

            # 若同规范名覆写，先清理旧 spec 遗留的旧别名，避免悬挂别名映射
            old_spec = self._specs.get(spec.name)
            if old_spec is not None:
                for old_alias in old_spec.aliases:
                    if self._aliases.get(old_alias) == spec.name:
                        del self._aliases[old_alias]

            self._specs[spec.name] = spec
            self._aliases[spec.name] = spec.name
            for alias in spec.aliases:
                self._aliases[alias] = spec.name

    def normalize_name(self, name: str | None) -> str:
        """将方言名（含别名）去空白、转小写并归一化为规范方言名；未注册名称原样返回小写串。"""
        eff = (name or "").strip().lower()
        if not eff:
            return ""
        with self._lock:
            return self._aliases.get(eff, eff)

    def get(self, name: str | None) -> DialectSpec | None:
        """按规范名或别名查找已注册的 `DialectSpec`，未命中返回 `None`。"""
        if name is None:
            return None
        eff = name.strip().lower()
        if not eff:
            return None
        with self._lock:
            canonical = self._aliases.get(eff)
            if canonical is None:
                return None
            return self._specs.get(canonical)

    def resolve(self, name: str | None, *, strict: bool = False) -> DialectSpec:
        """解析方言规格；`strict=True` 时对空名或未注册方言抛 `ValueError`（Fail-Closed）。"""
        eff = (name or "").strip().lower()
        if not eff:
            if strict:
                raise ValueError(f"不支持的 SQL 方言：{name!r}")
            with self._lock:
                ansi_spec = self._specs.get("ansi")
            return ansi_spec if ansi_spec is not None else _fallback_spec_for_unknown("ansi")

        spec = self.get(eff)
        if spec is not None:
            return spec
        if strict:
            raise ValueError(f"不支持的 SQL 方言：{name!r}")
        return _fallback_spec_for_unknown(eff)

    def list_names(self) -> tuple[str, ...]:
        """返回按字典序排列的全部已注册规范方言名元组。"""
        with self._lock:
            return tuple(sorted(self._specs))

    def clone(self, *, readonly: bool = False) -> DialectRegistry:
        """复制当前注册表并返回独立实例（默认可写，可安全注册自定义方言）。"""
        with self._lock:
            specs = tuple(self._specs.values())
        return DialectRegistry(specs, readonly=readonly)


_DEFAULT_DIALECT_SPECS: tuple[DialectSpec, ...] = (
    DialectSpec(
        name="ansi",
        sqlglot_read=None,
        sqlglot_write=None,
        lex_flags=DialectLexFlags(pg_escape_string=True),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="pg_escape",
        limit_style="fetch_first",
    ),
    DialectSpec(
        name="starrocks",
        aliases=("sr",),
        sqlglot_read="starrocks",
        sqlglot_write="starrocks",
        lex_flags=DialectLexFlags(backslash_escape=True, hash_comment=True, backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="backslash",
    ),
    DialectSpec(
        name="doris",
        sqlglot_read="doris",
        sqlglot_write="doris",
        lex_flags=DialectLexFlags(backslash_escape=True, hash_comment=True, backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="backslash",
    ),
    DialectSpec(
        name="postgres",
        aliases=("pg", "postgresql"),
        sqlglot_read="postgres",
        sqlglot_write="postgres",
        lex_flags=DialectLexFlags(
            pg_escape_string=True,
            dollar_quote=True,
            nested_block_comment=True,
        ),
        boolean_keyword=True,
        supports_catalog=False,
        whole_row_reference_check=True,
        identifier_quote='"',
        string_escape_style="pg_escape",
    ),
    DialectSpec(
        name="mysql",
        sqlglot_read="mysql",
        sqlglot_write="mysql",
        lex_flags=DialectLexFlags(backslash_escape=True, hash_comment=True, backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=False,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="backslash",
    ),
    DialectSpec(
        name="trino",
        sqlglot_read="trino",
        sqlglot_write="trino",
        lex_flags=DialectLexFlags(),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="standard",
    ),
    DialectSpec(
        name="presto",
        sqlglot_read="presto",
        sqlglot_write="presto",
        lex_flags=DialectLexFlags(),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="standard",
    ),
    DialectSpec(
        name="clickhouse",
        sqlglot_read="clickhouse",
        sqlglot_write="clickhouse",
        lex_flags=DialectLexFlags(),
        boolean_keyword=False,
        supports_catalog=False,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="standard",
    ),
    DialectSpec(
        name="sqlite",
        sqlglot_read="sqlite",
        sqlglot_write="sqlite",
        lex_flags=DialectLexFlags(backtick_quote=True, bracket_ident=True),
        boolean_keyword=False,
        supports_catalog=False,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="standard",
    ),
    DialectSpec(
        name="duckdb",
        sqlglot_read="duckdb",
        sqlglot_write="duckdb",
        lex_flags=DialectLexFlags(
            pg_escape_string=True,
            backtick_quote=True,
            dollar_quote=True,
            nested_block_comment=True,
        ),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=True,
        identifier_quote='"',
        string_escape_style="pg_escape",
    ),
    DialectSpec(
        name="bigquery",
        sqlglot_read="bigquery",
        sqlglot_write="bigquery",
        lex_flags=DialectLexFlags(backtick_quote=True),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="standard",
    ),
    DialectSpec(
        name="snowflake",
        sqlglot_read="snowflake",
        sqlglot_write="snowflake",
        lex_flags=DialectLexFlags(dollar_quote=True),
        boolean_keyword=True,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote='"',
        string_escape_style="standard",
    ),
    DialectSpec(
        name="spark",
        sqlglot_read="spark",
        sqlglot_write="spark",
        lex_flags=DialectLexFlags(backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="standard",
    ),
    DialectSpec(
        name="hive",
        sqlglot_read="hive",
        sqlglot_write="hive",
        lex_flags=DialectLexFlags(backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="standard",
    ),
    DialectSpec(
        name="databricks",
        sqlglot_read="databricks",
        sqlglot_write="databricks",
        lex_flags=DialectLexFlags(backtick_quote=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="`",
        string_escape_style="standard",
    ),
    DialectSpec(
        name="tsql",
        aliases=("mssql", "sqlserver"),
        sqlglot_read="tsql",
        sqlglot_write="tsql",
        lex_flags=DialectLexFlags(bracket_ident=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="[",
        string_escape_style="standard",
        limit_style="fetch_first",
    ),
    DialectSpec(
        name="access",
        sqlglot_read="access",
        sqlglot_write="access",
        lex_flags=DialectLexFlags(bracket_ident=True),
        boolean_keyword=False,
        supports_catalog=True,
        whole_row_reference_check=False,
        identifier_quote="[",
        string_escape_style="standard",
    ),
)


def build_default_dialect_registry() -> DialectRegistry:
    """构建包含全部内置 SQL 方言的可写独立注册表副本。"""
    return DialectRegistry(_DEFAULT_DIALECT_SPECS, readonly=False)


DEFAULT_DIALECT_REGISTRY: DialectRegistry = DialectRegistry(_DEFAULT_DIALECT_SPECS, readonly=True)
"""全局只读不可变默认 SQL 方言注册表。"""


def normalize_dialect_alias(
    dialect: str | None,
    *,
    dialect_registry: DialectRegistry | None = None,
) -> str:
    """将方言名（含注册表内全部别名）去空白、转小写并归一化为标准方言名（零第三方依赖）。"""
    registry = DEFAULT_DIALECT_REGISTRY if dialect_registry is None else dialect_registry
    return registry.normalize_name(dialect)


__all__ = [
    "DEFAULT_DIALECT_REGISTRY",
    "DialectLexFlags",
    "DialectRegistry",
    "DialectSpec",
    "LimitStyle",
    "StringEscapeStyle",
    "build_default_dialect_registry",
    "normalize_dialect_alias",
]
