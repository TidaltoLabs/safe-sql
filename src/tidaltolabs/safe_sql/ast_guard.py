"""基于 sqlglot AST 的参数化 SQL 查询静态沙箱检查门面与编排入口。

具体规则拆分至以下职责单一的子模块：
- `_ast_utils`：`sqlglot` 延迟导入、方言归一化、单句解析与 `AllowedTableSpec`；
- `forbidden_functions`：禁用函数、动态列投影、`SET`/DML/DDL 节点与 MySQL 系统变量拦截；
- `column_scope`：表引用提取、CTE 可见性、重复表别名 fail-closed 与作用域感知列白名单；
- `projection_rewrite`：SELECT 物理列提取与条件性隐藏物理列安全注入。

契约边界说明：
- `QueryStaticResult.error_codes` 与 `StaticCheckIssue.code`（全集见 `STATIC_CHECK_ERROR_CODES` /
  `StaticCheckErrorCode`）属于稳定机器契约，下游测试与业务分支应优先断言错误码及 `issue.details`；
- `StaticCheckIssue.message` 与 `QueryStaticResult.problems` 仅用于人类可读诊断提示，不构成稳定契约，
  后续小版本可能调整措辞。
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Generic, Literal, Protocol, get_args, runtime_checkable

from ._ast_utils import (
    AllowedTableSpec,
    TMeta,
    parse_single_sql,
    require_sqlglot,
)
from .column_scope import analyze_column_scope_detailed, visible_ctes_for_table
from .dialects import DEFAULT_DIALECT_REGISTRY, DialectRegistry, DialectSpec
from .forbidden_functions import (
    FORBIDDEN_FUNCTION_PREFIXES,
    FORBIDDEN_FUNCTIONS,
    dml_node_types,
    forbidden_function_calls,
    forbidden_system_variables,
    has_dynamic_columns,
)
from .projection_rewrite import (
    HIDDEN_COLUMN_SKIP_REASONS,
    HiddenColumnInjectionResult,
    HiddenColumnSkipReason,
    HiddenColumnSpec,
    extract_select_physical_columns,
    inject_hidden_select_columns,
)
from .schema import build_example_values, validate_params_schema
from .template import render_template, validate_template

# `StaticCheckErrorCode` 为 `typing.Literal` 类型别名，可通过 `typing.get_args(StaticCheckErrorCode)` 反射全部合法值
# （请勿当作 `Enum` 迭代）。配套运行时集合常量为 `STATIC_CHECK_ERROR_CODES`（`frozenset[str]`）。
StaticCheckErrorCode = Literal[
    "INVALID_PARAMS_SCHEMA",
    "INVALID_TEMPLATE",
    "EMPTY_ALLOWLIST",
    "TEMPLATE_RENDER_FAILED",
    "SQL_PARSE_FAILED",
    "NON_QUERY_STATEMENT",
    "FORBIDDEN_SQL_CLAUSE",
    "NESTED_WITH_FORBIDDEN",
    "DYNAMIC_COLUMN_PROJECTION",
    "FORBIDDEN_FUNCTION",
    "SYSTEM_VARIABLE_FORBIDDEN",
    "UNSUPPORTED_TABLE_REFERENCE",
    "NO_TABLE_REFERENCE",
    "TABLE_NOT_ALLOWED",
    "AMBIGUOUS_TABLE_REFERENCE",
    "WHOLE_ROW_REFERENCE_FORBIDDEN",
    "BLOCKED_COLUMN",
    "STAR_PROJECTION_FORBIDDEN",
    "NATURAL_JOIN_FORBIDDEN",
    "DUPLICATE_TABLE_ALIAS",
    "COLUMN_NOT_ALLOWED",
    "MISSING_TABLE_SCHEMA",
    "CUSTOM_GUARD_VIOLATION",
    "FORBIDDEN_SCHEMA",
    "UNSUPPORTED_DIALECT",
]

STATIC_CHECK_ERROR_CODES: frozenset[str] = frozenset(get_args(StaticCheckErrorCode))
"""静态校验稳定错误码集合常量（由 `StaticCheckErrorCode` 经 `typing.get_args` 派生）。"""

__all__ = [
    "AllowedTableSpec",
    "FORBIDDEN_FUNCTIONS",
    "FORBIDDEN_FUNCTION_PREFIXES",
    "HIDDEN_COLUMN_SKIP_REASONS",
    "HiddenColumnInjectionResult",
    "HiddenColumnSkipReason",
    "HiddenColumnSpec",
    "QueryStaticResult",
    "STATIC_CHECK_ERROR_CODES",
    "SqlAstGuardContext",
    "SqlAstGuardHook",
    "StaticCheckErrorCode",
    "StaticCheckIssue",
    "check_query_static",
    "extract_referenced_tables",
    "extract_select_physical_columns",
    "forbidden_function_calls",
    "forbidden_system_variables",
    "inject_hidden_select_columns",
    "parse_single_sql",
    "selects_star",
    "table_references",
    "used_columns",
]


@dataclass(frozen=True)
class SqlAstGuardContext:
    """自定义 AST 守卫执行上下文（单趟复用已解析 AST、方言规格与表引用解析结果）。"""

    tree: Any
    sql: str
    dialect: str
    dialect_spec: DialectSpec
    referenced_tables: tuple[AllowedTableSpec[Any], ...]
    raw_table_refs: tuple[Any, ...]


@runtime_checkable
class SqlAstGuardHook(Protocol):
    """自定义 SQL AST 静态守卫钩子协议（返回阻断 issue 列表；抛异常时 Fail-Closed 阻断）。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        """检查已解析 SQL AST 并返回阻断问题序列。"""
        ...


@dataclass(frozen=True, slots=True)
class StaticCheckIssue:
    """单条静态校验阻断问题。

    `code` 属于稳定契约（见 `STATIC_CHECK_ERROR_CODES`），`details` 为不可变只读映射，
    提供可选结构化诊断实体；`message` 为非契约人类可读中文提示。
    """

    code: StaticCheckErrorCode
    message: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """将 `details` 包装为 `MappingProxyType`，防止调用方就地篡改诊断信息。"""
        object.__setattr__(self, "details", MappingProxyType(dict(self.details)))


@dataclass
class QueryStaticResult(Generic[TMeta]):
    """参数化查询完整静态校验结果（保留 `AllowedTableSpec[TMeta]` 泛型元信息透传）。"""

    problems: list[str] = field(default_factory=list)
    issues: list[StaticCheckIssue] = field(default_factory=list)
    example_sql: str | None = None
    explain_sql: str | None = None
    referenced_tables: list[AllowedTableSpec[TMeta]] = field(default_factory=list)
    unresolved_tables: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """未产生任何阻断问题时返回 True。"""
        return not self.problems and not self.issues

    @property
    def error_codes(self) -> list[str]:
        """按记录顺序返回全部阻断问题的稳定错误码列表。"""
        return [item.code for item in self.issues]


def _add_issue(
    result: QueryStaticResult[Any],
    code: StaticCheckErrorCode,
    message: str,
    *,
    details: Mapping[str, Any] | None = None,
) -> None:
    """同步写入结构化 issue 与人类可读 problems，保持两字段严格一致。"""
    payload = dict(details) if details is not None else {}
    result.issues.append(StaticCheckIssue(code=code, message=message, details=payload))
    result.problems.append(message)


def _first_line(exc: BaseException) -> str:
    lines = str(exc).strip().splitlines()
    return (lines[0] if lines else type(exc).__name__)[:200]


def table_references(tree: Any) -> list[Any]:
    """提取 SQL AST 中的真实表引用（仅排除当前作用域合法可见的 CTE；表函数、LATERAL 函数或无名表 fail-closed 拒收）。"""
    _, exp = require_sqlglot()
    for lat in tree.find_all(exp.Lateral):
        inner = lat.this
        while isinstance(inner, exp.Paren):
            inner = inner.this
        if not isinstance(inner, exp.Subquery):
            raise ValueError("不支持 LATERAL 表函数或无名表引用，仅允许直接引用允许清单内的表或显式子查询")
    for container in (*tree.find_all(exp.From), *tree.find_all(exp.Join)):
        src = container.this
        while isinstance(src, exp.Paren):
            src = src.this
        if src is not None and not isinstance(src, (exp.Table, exp.Subquery, exp.Lateral)):
            raise ValueError("不支持表函数或无名表引用，只能直接引用允许清单内的表")

    refs: list[Any] = []
    for t in tree.find_all(exp.Table):
        if not t.name or not isinstance(t.this, exp.Identifier):
            raise ValueError("不支持表函数或无名表引用，只能直接引用允许清单内的表")
        if not t.db and not t.catalog and t.name.lower() in visible_ctes_for_table(t, exp):
            continue
        refs.append(t)
    return refs


def extract_referenced_tables(
    sql_template: str,
    params_schema: Mapping[str, Any] | None = None,
    *,
    dialect: str = "starrocks",
    default_catalog: str | None = None,
    dialect_registry: DialectRegistry | None = None,
    strict_dialect: bool = False,
) -> tuple[str, ...]:
    """从参数化 SQL 模板或纯 SQL 中提取真实物理表限定名（自动剔除合法 CTE，小写去重排序）。

    - 传入 `params_schema` 时先通过 `build_example_values` + `render_template` 渲染示例 SQL；
    - `params_schema` 为 `None` 时直接将 `sql_template` 作为纯 SQL 解析；
    - 经 `parse_single_sql` 与 `table_references` 提取真实表引用（拒绝表函数与无名表）；
    - 按 `catalog.db.name` 拼接并转小写；非两段式方言下若 `catalog` 为空且提供 `default_catalog` 则补全。
    """
    registry = DEFAULT_DIALECT_REGISTRY if dialect_registry is None else dialect_registry
    raw_dialect = "starrocks" if dialect == "" and not strict_dialect else dialect
    dialect_spec = registry.resolve(raw_dialect, strict=strict_dialect)
    eff_dialect = dialect_spec.name
    eff_default_catalog = default_catalog if dialect_spec.supports_catalog else None
    if params_schema is not None:
        schema_dict = dict(params_schema)
        sql_text = render_template(
            sql_template,
            schema_dict,
            build_example_values(schema_dict),
            dialect=eff_dialect,
            dialect_registry=registry,
        )
    else:
        sql_text = sql_template
    tree = parse_single_sql(
        sql_text,
        dialect=eff_dialect,
        dialect_registry=registry,
        strict_dialect=strict_dialect,
    )
    refs = table_references(tree)
    names: set[str] = set()
    for ref in refs:
        catalog = ref.catalog or eff_default_catalog
        qualified = ".".join(part for part in (catalog, ref.db, ref.name) if part)
        if qualified:
            names.add(qualified.lower())
    return tuple(sorted(names))


def used_columns(tree: Any) -> set[str]:
    """提取 AST 中引用的全部小写列名（包含普通列与 JOIN ... USING(...) 列）。"""
    _, exp = require_sqlglot()
    used = {c.name.lower() for c in tree.find_all(exp.Column) if c.name}
    for join in tree.find_all(exp.Join):
        for col in join.args.get("using") or []:
            if getattr(col, "name", None):
                used.add(col.name.lower())
    return used


def _is_exists_top_projection(node: Any, exp: Any) -> bool:
    """判断节点是否直属于 EXISTS(...) 顶层 SELECT（含 UNION 分支）投影，不包含更深层嵌套子查询。"""
    cur = node.parent
    if isinstance(cur, exp.Column):
        cur = cur.parent
    if not isinstance(cur, exp.Select):
        return False
    parent = cur.parent
    while isinstance(parent, exp.Union):
        parent = parent.parent
    return isinstance(parent, exp.Exists)


def selects_star(tree: Any) -> bool:
    """判断 AST 任意位置是否包含非 `COUNT(*)` / 非 `EXISTS (SELECT * / t.* ...)` 的 `*` 展开或 `COLUMNS(...)`。"""
    _, exp = require_sqlglot()
    if has_dynamic_columns(tree, exp):
        return True
    for star in tree.find_all(exp.Star):
        if isinstance(star.parent, exp.Count):
            continue
        if _is_exists_top_projection(star, exp):
            continue
        return True
    return False


def match_tables(
    ref: Any,
    tables: Sequence[AllowedTableSpec[TMeta]],
    default_catalog: str | None,
) -> list[AllowedTableSpec[TMeta]]:
    """将 AST 表引用节点匹配至允许访问的 `AllowedTableSpec` 列表（保留泛型元信息）。"""
    name = str(ref.name).lower()
    db = str(ref.db).lower() if ref.db else None
    catalog = str(ref.catalog).lower() if ref.catalog else None
    hits: list[AllowedTableSpec[TMeta]] = []
    for t in tables:
        if name != t.table.lower():
            continue
        if db is not None and (t.schema is None or t.schema.lower() != db):
            continue
        eff_cat = t.catalog or default_catalog
        if catalog is not None and (eff_cat is None or eff_cat.lower() != catalog):
            continue
        hits.append(t)
    return hits


def _collect_whole_row_column_ids(
    tree: Any,
    pairs: Sequence[tuple[Any, AllowedTableSpec[Any]]],
    exp: Any,
    result: QueryStaticResult[Any],
) -> set[int]:
    """在 PostgreSQL / DuckDB 下拦截受控表的 1/2/3 段整行引用（不豁免别名碰撞或 EXISTS）。"""
    whole_row_col_ids: set[int] = set()
    sensitive_table_idents: set[str] = set()
    sensitive_schema_tables: set[tuple[str, str]] = set()
    for ref, tbl in pairs:
        if tbl.blocked_columns or tbl.columns:
            if ref.alias:
                sensitive_table_idents.add(str(ref.alias).lower())
            if ref.name:
                sensitive_table_idents.add(str(ref.name).lower())
            sensitive_table_idents.add(tbl.table.lower())
            if tbl.schema:
                schema_low = tbl.schema.lower()
                sensitive_schema_tables.add((schema_low, tbl.table.lower()))
                if ref.name:
                    sensitive_schema_tables.add((schema_low, str(ref.name).lower()))

    if not sensitive_table_idents and not sensitive_schema_tables:
        return whole_row_col_ids

    reported_whole = False
    for col in tree.find_all(exp.Column):
        col_name_low = col.name.lower() if col.name else ""
        if not col_name_low:
            continue
        col_table_low = str(col.table).lower() if col.table else ""
        is_unqualified_whole = not col_table_low and not col.db and col_name_low in sensitive_table_idents
        is_schema_whole = bool(col_table_low) and (col_table_low, col_name_low) in sensitive_schema_tables
        if is_unqualified_whole or is_schema_whole:
            whole_row_col_ids.add(id(col))
            if not reported_whole:
                whole_label = ".".join(p for p in (str(col.db) if col.db else "", col.table, col.name) if p)
                _add_issue(
                    result,
                    "WHOLE_ROW_REFERENCE_FORBIDDEN",
                    f"引用的表存在列访问限制，禁止整行引用 `{whole_label}`，请显式列出需要的字段",
                    details={"columns": [whole_label]},
                )
                reported_whole = True
    return whole_row_col_ids


def check_query_static(
    sql_template: Any,
    params_schema: Any,
    tables: Sequence[AllowedTableSpec[TMeta]],
    *,
    dialect: str = "starrocks",
    default_catalog: str | None = None,
    require_schema: bool = False,
    extra_forbidden_functions: Collection[str] = (),
    extra_forbidden_function_prefixes: Collection[str] = (),
    forbidden_schemas: Collection[str] = (),
    custom_guards: Sequence[SqlAstGuardHook] = (),
    dialect_registry: DialectRegistry | None = None,
    strict_dialect: bool = False,
) -> QueryStaticResult[TMeta]:
    """对参数化查询执行端到端静态校验并生成全限定 `EXPLAIN` SQL。

    校验链路：Schema 校验 -> SQL 模板校验 -> 方言解析（strict_dialect=True 拒绝未注册方言） ->
    方言感知示例渲染 -> sqlglot 单句只读 AST 检查 -> 动态列投影、高危函数/前缀与 MySQL 系统变量封堵 ->
    禁用 schema 检查 -> 表白名单归属与歧义检查 -> 禁用列 / `SELECT *` / 整行引用 / `NATURAL JOIN` /
    重复表别名 fail-closed / 作用域感知 `columns` 白名单校验 -> 单趟自定义 AST 守卫 -> 改写生成 `EXPLAIN`。

    已知保守防御限制：在 PostgreSQL / DuckDB 方言下，当表名与列名完全相同（如 `SELECT status FROM public.status`）
    时，会保守触发 `WHOLE_ROW_REFERENCE_FORBIDDEN`（可改写为 `SELECT s.status FROM public.status s` 规避）。
    """
    _, exp = require_sqlglot()
    result: QueryStaticResult[TMeta] = QueryStaticResult()
    for msg in validate_params_schema(params_schema):
        _add_issue(result, "INVALID_PARAMS_SCHEMA", msg)
    for msg in validate_template(sql_template, params_schema):
        _add_issue(result, "INVALID_TEMPLATE", msg)
    if not result.ok:
        return result
    if not tables:
        _add_issue(result, "EMPTY_ALLOWLIST", "未提供允许访问的表清单")
        return result

    registry = DEFAULT_DIALECT_REGISTRY if dialect_registry is None else dialect_registry
    raw_dialect = "starrocks" if dialect == "" and not strict_dialect else dialect
    try:
        dialect_spec = registry.resolve(raw_dialect, strict=strict_dialect)
    except ValueError as e:
        _add_issue(
            result,
            "UNSUPPORTED_DIALECT",
            str(e),
            details={"dialect": str(dialect)},
        )
        return result

    eff_dialect = dialect_spec.name
    sqlglot_dialect = dialect_spec.sqlglot_write
    eff_default_catalog = default_catalog if dialect_spec.supports_catalog else None

    try:
        example_sql = render_template(
            sql_template,
            params_schema,
            build_example_values(params_schema),
            dialect=eff_dialect,
            dialect_registry=registry,
        )
    except ValueError as e:
        _add_issue(result, "TEMPLATE_RENDER_FAILED", f"用示例值渲染模板失败：{e}")
        return result

    result.example_sql = example_sql
    try:
        tree = parse_single_sql(
            example_sql,
            dialect=eff_dialect,
            dialect_registry=registry,
            strict_dialect=strict_dialect,
        )
    except Exception as e:
        _add_issue(result, "SQL_PARSE_FAILED", f"SQL 无法解析：{_first_line(e)}")
        return result
    if not isinstance(tree, exp.Query):
        stmt_key = tree.key.upper()
        _add_issue(
            result,
            "NON_QUERY_STATEMENT",
            f"仅允许查询语句（SELECT / WITH），当前是 {stmt_key}",
            details={"statement": stmt_key},
        )
        return result

    if any(True for _ in tree.find_all(*dml_node_types(exp))):
        _add_issue(result, "FORBIDDEN_SQL_CLAUSE", "查询含写操作、DDL、锁子句、管理语句或 INTO 子句")
        return result
    for w in tree.find_all(exp.With):
        if w.parent is not tree:
            _add_issue(result, "NESTED_WITH_FORBIDDEN", "WITH 只能写在查询的最外层，不能出现在子查询里")
            return result

    if has_dynamic_columns(tree, exp):
        _add_issue(result, "DYNAMIC_COLUMN_PROJECTION", "禁止使用动态列投影（如 COLUMNS(...)），请显式列出需要的字段")
    merged_extra_funcs: set[str] = set(dialect_spec.forbidden_functions)
    merged_extra_funcs.update(str(fn).strip().lower() for fn in extra_forbidden_functions if str(fn).strip())
    merged_extra_prefixes: list[str] = list(dialect_spec.forbidden_function_prefixes)
    merged_extra_prefixes.extend(
        str(pfx).strip().lower() for pfx in extra_forbidden_function_prefixes if str(pfx).strip()
    )
    bad_funcs = forbidden_function_calls(
        tree,
        extra_forbidden=merged_extra_funcs,
        extra_prefixes=merged_extra_prefixes,
    )
    if bad_funcs:
        _add_issue(
            result,
            "FORBIDDEN_FUNCTION",
            f"调用了被禁用的函数 {'、'.join(bad_funcs)}",
            details={"functions": bad_funcs},
        )
    bad_sysvars = forbidden_system_variables(tree)
    if bad_sysvars:
        _add_issue(
            result,
            "SYSTEM_VARIABLE_FORBIDDEN",
            f"禁止访问或修改系统变量 {'、'.join(bad_sysvars)}",
            details={"variables": bad_sysvars},
        )
    if not result.ok:
        return result

    try:
        refs = table_references(tree)
    except ValueError as e:
        _add_issue(result, "UNSUPPORTED_TABLE_REFERENCE", str(e))
        return result
    if not refs:
        _add_issue(result, "NO_TABLE_REFERENCE", "查询至少要引用允许清单内的一张表")
        return result

    merged_forbidden_schemas: frozenset[str] = dialect_spec.forbidden_schemas | frozenset(
        str(schema).strip().lower() for schema in forbidden_schemas if str(schema).strip()
    )
    if merged_forbidden_schemas:
        hit_schemas: set[str] = set()
        hit_schema_tables: set[str] = set()
        for ref in refs:
            if ref.db:
                db_low = str(ref.db).strip().lower()
                if db_low in merged_forbidden_schemas:
                    hit_schemas.add(db_low)
                    label = ".".join(p for p in (ref.catalog, ref.db, ref.name) if p)
                    if label:
                        hit_schema_tables.add(label.lower())
        if hit_schemas:
            sorted_schemas = sorted(hit_schemas)
            sorted_tables = sorted(hit_schema_tables)
            _add_issue(
                result,
                "FORBIDDEN_SCHEMA",
                f"禁止访问受限 schema {'、'.join(sorted_schemas)}",
                details={"schemas": sorted_schemas, "tables": sorted_tables},
            )
            return result

    pairs: list[tuple[Any, AllowedTableSpec[TMeta]]] = []
    unresolved_set: set[str] = set()
    for ref in refs:
        label = ".".join(p for p in (ref.catalog, ref.db, ref.name) if p)
        hits = match_tables(ref, tables, eff_default_catalog)
        if not hits:
            if label:
                unresolved_set.add(label.lower())
            _add_issue(
                result,
                "TABLE_NOT_ALLOWED",
                f"引用了不在允许清单内的表 {label}",
                details={"tables": [label] if label else []},
            )
        elif len(hits) > 1:
            candidate_names = [h.qualified_name for h in hits]
            names = "、".join(candidate_names)
            _add_issue(
                result,
                "AMBIGUOUS_TABLE_REFERENCE",
                f"表引用 {label} 有歧义（匹配到 {names}），请补充目录或库名全限定",
                details={"tables": [label] if label else [], "candidates": candidate_names},
            )
        else:
            pairs.append((ref, hits[0]))

    referenced_map: dict[str, AllowedTableSpec[TMeta]] = {}
    for _, tbl in pairs:
        referenced_map.setdefault(tbl.qualified_name.lower(), tbl)
    referenced_list = [referenced_map[key] for key in sorted(referenced_map)]
    # 即使存在未命中或歧义表，也先回填已唯一命中的表与未命中限定名供调用方诊断
    result.referenced_tables = referenced_list
    result.unresolved_tables = sorted(unresolved_set)
    if not result.ok:
        return result

    if merged_forbidden_schemas:
        matched_forbidden_schemas: set[str] = set()
        matched_forbidden_tables: set[str] = set()
        for tbl in referenced_list:
            if tbl.schema:
                schema_low = tbl.schema.strip().lower()
                if schema_low in merged_forbidden_schemas:
                    matched_forbidden_schemas.add(schema_low)
                    matched_forbidden_tables.add(tbl.qualified_name.lower())
        if matched_forbidden_schemas:
            sorted_schemas = sorted(matched_forbidden_schemas)
            sorted_tables = sorted(matched_forbidden_tables)
            _add_issue(
                result,
                "FORBIDDEN_SCHEMA",
                f"禁止访问受限 schema {'、'.join(sorted_schemas)}",
                details={"schemas": sorted_schemas, "tables": sorted_tables},
            )
            return result

    blocked: set[str] = set()
    has_column_whitelist = False
    for t in referenced_list:
        blocked |= {c.lower() for c in t.blocked_columns if c}
        if t.columns:
            has_column_whitelist = True
    has_column_restriction = bool(blocked) or has_column_whitelist

    # 先在临时结果中收集整行引用节点 ID，再统一执行作用域解析并按既有错误码顺序写入 issue
    whole_row_buf: QueryStaticResult[TMeta] = QueryStaticResult()
    whole_row_col_ids = (
        _collect_whole_row_column_ids(tree, pairs, exp, whole_row_buf)
        if dialect_spec.whole_row_reference_check
        else set()
    )
    scope_analysis = analyze_column_scope_detailed(
        tree,
        pairs,
        exp,
        default_catalog=eff_default_catalog,
        skip_col_ids=whole_row_col_ids,
    )

    bad = sorted((used_columns(tree) | set(scope_analysis.root_columns)) & blocked)
    if bad:
        _add_issue(
            result,
            "BLOCKED_COLUMN",
            f"引用了被禁用的列 {'、'.join(bad)}，禁止查询这些列",
            details={"columns": bad},
        )
    if has_column_restriction and selects_star(tree):
        _add_issue(result, "STAR_PROJECTION_FORBIDDEN", "引用的表存在列访问限制，不能 SELECT *，请显式列出需要的字段")

    result.issues.extend(whole_row_buf.issues)
    result.problems.extend(whole_row_buf.problems)

    if has_column_restriction and any(
        str(j.args.get("method") or j.args.get("kind") or "").upper() == "NATURAL"
        for j in tree.find_all(exp.Join)
    ):
        _add_issue(result, "NATURAL_JOIN_FORBIDDEN", "引用的表存在列访问限制，不能使用 NATURAL JOIN")

    dup_aliases = scope_analysis.duplicate_aliases
    disallowed_cols = scope_analysis.disallowed_columns
    if dup_aliases:
        _add_issue(
            result,
            "DUPLICATE_TABLE_ALIAS",
            f"同一查询作用域内存在重复或模糊的表别名 {'、'.join(dup_aliases)}，请为每个表源指定唯一别名",
            details={"aliases": dup_aliases},
        )
    if disallowed_cols:
        _add_issue(
            result,
            "COLUMN_NOT_ALLOWED",
            f"引用了不在允许列白名单内的列 {'、'.join(disallowed_cols)}，请仅引用授权字段",
            details={"columns": disallowed_cols},
        )

    missing_schema_tables: set[str] = set()
    for tbl in referenced_list:
        eff_cat = (tbl.catalog or eff_default_catalog) if dialect_spec.supports_catalog else None
        if not tbl.schema and (require_schema or bool(eff_cat)):
            missing_schema_tables.add(tbl.table)
    if missing_schema_tables:
        sorted_missing = sorted(missing_schema_tables)
        _add_issue(
            result,
            "MISSING_TABLE_SCHEMA",
            f"表 {'、'.join(sorted_missing)} 缺少 schema 信息，无法生成全限定名",
            details={"tables": sorted_missing},
        )

    if not result.ok:
        return result

    if custom_guards:
        # 向守卫传入拷贝隔离的 AST 与对应表引用节点，彻底杜绝原地篡改绕过后续 explain_sql 生成
        tree_copy = tree.copy()
        guard_ctx = SqlAstGuardContext(
            tree=tree_copy,
            sql=example_sql,
            dialect=eff_dialect,
            dialect_spec=dialect_spec,
            referenced_tables=tuple(referenced_list),
            raw_table_refs=tuple(table_references(tree_copy)),
        )
        for guard in custom_guards:
            try:
                guard_issues = list(guard.check(guard_ctx))
            except (KeyboardInterrupt, SystemExit):
                raise
            except BaseException as exc:
                guard_name = type(guard).__name__
                _add_issue(
                    result,
                    "CUSTOM_GUARD_VIOLATION",
                    f"自定义 AST 守卫 {guard_name} 执行失败（Fail-Closed 阻断）：{_first_line(exc)}",
                    details={"guard": guard_name, "error_type": type(exc).__name__},
                )
                continue
            for issue in guard_issues:
                if issue.code in STATIC_CHECK_ERROR_CODES:
                    result.issues.append(issue)
                    result.problems.append(issue.message)
                else:
                    merged_details = dict(issue.details)
                    if "guard_code" not in merged_details:
                        merged_details["guard_code"] = str(issue.code)
                    else:
                        merged_details.setdefault("original_code", str(issue.code))
                    _add_issue(
                        result,
                        "CUSTOM_GUARD_VIOLATION",
                        issue.message,
                        details=merged_details,
                    )
        if not result.ok:
            return result

    for ref, tbl in pairs:
        # 两段式方言（PostgreSQL/MySQL/SQLite/ClickHouse）即使元数据含 catalog 也不生成三段全限定名
        eff_cat = (tbl.catalog or eff_default_catalog) if dialect_spec.supports_catalog else None
        needs_alias = (
            not ref.alias
            and (
                (bool(tbl.schema or eff_cat) and not ref.db and not ref.catalog)
                or ref.name.lower() != tbl.table.lower()
            )
        )
        if needs_alias:
            ref.set("alias", exp.TableAlias(this=exp.to_identifier(ref.name, quoted=True)))
        ref.set("catalog", exp.to_identifier(eff_cat, quoted=True) if eff_cat else None)
        ref.set("db", exp.to_identifier(tbl.schema, quoted=True) if tbl.schema else None)
        ref.set("this", exp.to_identifier(tbl.table, quoted=True))

    explain_prefix = dialect_spec.explain_prefix
    if explain_prefix and not explain_prefix[-1].isspace():
        explain_prefix += " "
    result.explain_sql = explain_prefix + tree.sql(dialect=sqlglot_dialect)
    return result
