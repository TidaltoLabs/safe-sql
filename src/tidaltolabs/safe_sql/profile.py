"""SQL 方言与安全策略配置对象（`SafeSqlProfile`，零 `sqlglot` 顶层依赖）。"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import lexer as _lexer
from . import limit_strip as _limit_strip
from . import template as _template
from .dialects import DialectRegistry, normalize_dialect_alias

if TYPE_CHECKING:
    from ._ast_utils import AllowedTableSpec, TMeta
    from .ast_guard import QueryStaticResult, SqlAstGuardHook
    from .lexer import DialectLexFlags, SqlToken
    from .limit_strip import TopLevelLimitScan
    from .projection_rewrite import HiddenColumnInjectionResult, HiddenColumnSpec


class _UnsetType:
    """内部哨兵类型，用于区分调用方「未传参」与「显式传入 `None`」。"""


_UNSET = _UnsetType()


@dataclass(frozen=True, slots=True)
class SafeSqlProfile:
    """不可变 SQL 方言与静态校验策略配置，绑定全部接收 `dialect`/`default_catalog` 的顶层函数。

    约束：
    - 本模块严禁在顶层导入 `sqlglot`，无 `[ast]` 扩展环境亦可安全导入并使用纯词法与模板渲染方法；
    - 构造时通过 `lexer.normalize_dialect_alias` 自动归一化方言简称（如 `pg` -> `postgres`、`sr` -> `starrocks`）；
    - 每个绑定方法均支持显式传入参数覆盖 Profile 默认值（包括显式传入 `default_catalog=None`）。
    """

    dialect: str = "ansi"
    default_catalog: str | None = None
    require_schema: bool = False
    extra_forbidden_functions: frozenset[str] = frozenset()
    dialect_registry: DialectRegistry | None = None
    extra_forbidden_function_prefixes: tuple[str, ...] = ()
    forbidden_schemas: frozenset[str] = frozenset()
    custom_guards: tuple[SqlAstGuardHook, ...] = ()
    strict_dialect: bool = False

    def __post_init__(self) -> None:
        raw = (self.dialect or "").strip()
        if not raw:
            normalized = "" if self.strict_dialect else "ansi"
        else:
            normalized = normalize_dialect_alias(raw, dialect_registry=self.dialect_registry)
        object.__setattr__(self, "dialect", normalized)
        if not isinstance(self.extra_forbidden_functions, frozenset):
            object.__setattr__(self, "extra_forbidden_functions", frozenset(self.extra_forbidden_functions))
        if not isinstance(self.extra_forbidden_function_prefixes, tuple):
            object.__setattr__(
                self,
                "extra_forbidden_function_prefixes",
                tuple(self.extra_forbidden_function_prefixes),
            )
        if not isinstance(self.forbidden_schemas, frozenset):
            object.__setattr__(self, "forbidden_schemas", frozenset(self.forbidden_schemas))
        if not isinstance(self.custom_guards, tuple):
            object.__setattr__(self, "custom_guards", tuple(self.custom_guards))

    def _eff_dialect(self, dialect: str | None) -> str:
        """计算当次调用的有效方言（显式传参优先，否则回退至 Profile 配置）。"""
        return self.dialect if dialect is None else dialect

    def _eff_catalog(self, default_catalog: str | None | _UnsetType) -> str | None:
        """计算当次调用的有效默认目录（支持显式传入 `None` 覆盖 Profile 默认值）。"""
        return self.default_catalog if isinstance(default_catalog, _UnsetType) else default_catalog

    def _eff_registry(self, dialect_registry: DialectRegistry | None | _UnsetType) -> DialectRegistry | None:
        """计算当次调用的有效方言注册表（支持显式传入 `None` 覆盖 Profile 默认值）。"""
        return self.dialect_registry if isinstance(dialect_registry, _UnsetType) else dialect_registry

    def parse_single_sql(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
        strict_dialect: bool | None = None,
    ) -> Any:
        """按当前 Profile 方言解析并强制要求 SQL 文本恰好为一条语句。"""
        from ._ast_utils import parse_single_sql as _parse_single_sql

        return _parse_single_sql(
            sql,
            dialect=self._eff_dialect(dialect),
            dialect_registry=self._eff_registry(dialect_registry),
            strict_dialect=self.strict_dialect if strict_dialect is None else strict_dialect,
        )

    def extract_referenced_tables(
        self,
        sql_template: str,
        params_schema: Mapping[str, Any] | None = None,
        *,
        dialect: str | None = None,
        default_catalog: str | None | _UnsetType = _UNSET,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
        strict_dialect: bool | None = None,
    ) -> tuple[str, ...]:
        """按当前 Profile 提取参数化 SQL 模板或纯 SQL 中的真实物理表限定名。"""
        from .ast_guard import extract_referenced_tables as _extract_referenced_tables

        return _extract_referenced_tables(
            sql_template,
            params_schema,
            dialect=self._eff_dialect(dialect),
            default_catalog=self._eff_catalog(default_catalog),
            dialect_registry=self._eff_registry(dialect_registry),
            strict_dialect=self.strict_dialect if strict_dialect is None else strict_dialect,
        )

    def check_query_static(
        self,
        sql_template: Any,
        params_schema: Any,
        tables: Sequence[AllowedTableSpec[TMeta]],
        *,
        dialect: str | None = None,
        default_catalog: str | None | _UnsetType = _UNSET,
        require_schema: bool | None = None,
        extra_forbidden_functions: Collection[str] | None = None,
        extra_forbidden_function_prefixes: Collection[str] | None = None,
        forbidden_schemas: Collection[str] | None = None,
        custom_guards: Sequence[SqlAstGuardHook] | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
        strict_dialect: bool | None = None,
    ) -> QueryStaticResult[TMeta]:
        """按当前 Profile 对参数化查询执行端到端静态校验并保留 `TMeta` 泛型透传。"""
        from .ast_guard import check_query_static as _check_query_static

        return _check_query_static(
            sql_template,
            params_schema,
            tables,
            dialect=self._eff_dialect(dialect),
            default_catalog=self._eff_catalog(default_catalog),
            require_schema=self.require_schema if require_schema is None else require_schema,
            extra_forbidden_functions=(
                self.extra_forbidden_functions if extra_forbidden_functions is None else extra_forbidden_functions
            ),
            extra_forbidden_function_prefixes=(
                self.extra_forbidden_function_prefixes
                if extra_forbidden_function_prefixes is None
                else extra_forbidden_function_prefixes
            ),
            forbidden_schemas=self.forbidden_schemas if forbidden_schemas is None else forbidden_schemas,
            custom_guards=self.custom_guards if custom_guards is None else custom_guards,
            dialect_registry=self._eff_registry(dialect_registry),
            strict_dialect=self.strict_dialect if strict_dialect is None else strict_dialect,
        )

    def extract_select_physical_columns(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        expected_count: int | None = None,
        allow_cte: bool = True,
    ) -> list[str]:
        """按当前 Profile 方言从单句 SELECT 投影中按位置提取底层物理列名。"""
        from .projection_rewrite import extract_select_physical_columns as _extract_cols

        return _extract_cols(
            sql,
            dialect=self._eff_dialect(dialect),
            expected_count=expected_count,
            allow_cte=allow_cte,
        )

    def inject_hidden_select_columns(
        self,
        sql: str,
        *,
        available_columns: Collection[str],
        specs: Sequence[HiddenColumnSpec],
        dialect: str | None = None,
        driver_table_names: Collection[str] | None = None,
        blocked_columns: Collection[str] = (),
    ) -> HiddenColumnInjectionResult:
        """按当前 Profile 方言安全地在单句 SELECT 投影尾部条件追加隐藏物理列。"""
        from .projection_rewrite import inject_hidden_select_columns as _inject_cols

        return _inject_cols(
            sql,
            available_columns=available_columns,
            specs=specs,
            dialect=self._eff_dialect(dialect),
            driver_table_names=driver_table_names,
            blocked_columns=blocked_columns,
        )

    def render_literal(
        self,
        value: Any,
        ptype: str,
        *,
        dialect: str | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
    ) -> str:
        """按当前 Profile 方言将类型化标量参数渲染为标准 SQL 字面量。"""
        return _template.render_literal(
            value,
            ptype,
            dialect=self._eff_dialect(dialect),
            dialect_registry=self._eff_registry(dialect_registry),
        )

    def render_template(
        self,
        sql_template: str,
        params_schema: dict[str, Any],
        values: dict[str, Any],
        *,
        dialect: str | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
    ) -> str:
        """按当前 Profile 方言单遍安全渲染参数化 SQL 模板。"""
        return _template.render_template(
            sql_template,
            params_schema,
            values,
            dialect=self._eff_dialect(dialect),
            dialect_registry=self._eff_registry(dialect_registry),
        )

    def dialect_lex_flags(
        self,
        dialect: str | None = None,
        *,
        backslash_escape: bool | None = None,
        backtick_quote: bool | None = None,
        bracket_ident: bool | None = None,
        dollar_quote: bool | None = None,
        hash_comment: bool | None = None,
        nested_block_comment: bool | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
    ) -> DialectLexFlags:
        """返回当前 Profile 方言（或显式覆盖方言）的词法特性开关集合。"""
        return _lexer.dialect_lex_flags(
            self._eff_dialect(dialect),
            backslash_escape=backslash_escape,
            backtick_quote=backtick_quote,
            bracket_ident=bracket_ident,
            dollar_quote=dollar_quote,
            hash_comment=hash_comment,
            nested_block_comment=nested_block_comment,
            dialect_registry=self._eff_registry(dialect_registry),
        )

    def iter_sql_tokens(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        backslash_escape: bool | None = None,
        double_quote_backslash: bool = False,
        backtick_quote: bool | None = None,
        bracket_ident: bool | None = None,
        dollar_quote: bool | None = None,
        hash_comment: bool | None = None,
        nested_block_comment: bool | None = None,
        dialect_registry: DialectRegistry | None | _UnsetType = _UNSET,
    ) -> Iterator[SqlToken]:
        """按当前 Profile 方言单趟无损切分 SQL 文本并产出 `SqlToken` 流。"""
        return _lexer.iter_sql_tokens(
            sql,
            dialect=self._eff_dialect(dialect),
            backslash_escape=backslash_escape,
            double_quote_backslash=double_quote_backslash,
            backtick_quote=backtick_quote,
            bracket_ident=bracket_ident,
            dollar_quote=dollar_quote,
            hash_comment=hash_comment,
            nested_block_comment=nested_block_comment,
            dialect_registry=self._eff_registry(dialect_registry),
        )

    def strip_trailing_sql_comments(self, text: str, *, dialect: str | None = None) -> str:
        """按当前 Profile 方言剥离 SQL 片段末尾的注释与空白。"""
        return _limit_strip.strip_trailing_sql_comments(text, dialect=self._eff_dialect(dialect))

    def scan_top_level_order_and_limit(self, sql: str, *, dialect: str | None = None) -> TopLevelLimitScan:
        """按当前 Profile 方言单趟扫描顶层 `ORDER BY` 与尾部 `LIMIT` / `FETCH`。"""
        return _limit_strip.scan_top_level_order_and_limit(sql, dialect=self._eff_dialect(dialect))

    def strip_top_level_limit(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        preserve_semicolon: bool = True,
        scan: TopLevelLimitScan | None = None,
    ) -> str:
        """按当前 Profile 方言剥离 SQL 顶层尾部 `LIMIT` / `FETCH`。"""
        return _limit_strip.strip_top_level_limit(
            sql,
            dialect=self._eff_dialect(dialect),
            preserve_semicolon=preserve_semicolon,
            scan=scan,
        )
