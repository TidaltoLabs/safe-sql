"""基于 sqlglot AST 的参数化 SQL 查询静态沙箱检查。

当宿主机仅安装基础包（未安装 `sqlglot`）时，仅调用本模块中的 AST 解析函数
才会延迟导入并提示安装 `tidaltolabs-safe-sql[ast]`。
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import Any

from .schema import build_example_values, validate_params_schema
from .template import render_template, validate_template


def _require_sqlglot() -> tuple[Any, Any]:
    """按需延迟导入 sqlglot 与表达式模块，缺失时返回清晰的引导错误。"""
    try:
        import sqlglot
        from sqlglot import exp
    except ImportError as exc:  # pragma: no cover - 可选依赖缺失提示
        raise RuntimeError(
            "使用 AST SQL 静态检查需要安装可选依赖：pip install 'tidaltolabs-safe-sql[ast]'"
        ) from exc
    return sqlglot, exp


@dataclass(frozen=True, slots=True)
class AllowedTableSpec:
    """允许访问的物理表静态规格（纯 SQL 语义，不耦合业务宿主字段）。"""

    schema: str | None
    table: str
    columns: frozenset[str] = frozenset()
    blocked_columns: frozenset[str] = frozenset()
    catalog: str | None = None

    @property
    def qualified_name(self) -> str:
        """返回点分限定表名（按存在性依次拼接 catalog / schema / table）。"""
        return ".".join(part for part in (self.catalog, self.schema, self.table) if part)


@dataclass(frozen=True, slots=True)
class StaticCheckIssue:
    """单条静态校验阻断问题（含稳定错误码与中性中文说明）。"""

    code: str
    message: str


@dataclass
class QueryStaticResult:
    """参数化查询完整静态校验结果。"""

    problems: list[str] = field(default_factory=list)
    issues: list[StaticCheckIssue] = field(default_factory=list)
    example_sql: str | None = None
    explain_sql: str | None = None
    referenced_tables: list[AllowedTableSpec] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """未产生任何阻断问题时返回 True。"""
        return not self.problems and not self.issues

    @property
    def error_codes(self) -> list[str]:
        """按记录顺序返回全部阻断问题的稳定错误码列表。"""
        return [item.code for item in self.issues]


def _add_issue(result: QueryStaticResult, code: str, message: str) -> None:
    """同步写入结构化 issue 与人类可读 problems，保持两字段严格一致。"""
    result.issues.append(StaticCheckIssue(code=code, message=message))
    result.problems.append(message)


def _first_line(exc: BaseException) -> str:
    lines = str(exc).strip().splitlines()
    return (lines[0] if lines else type(exc).__name__)[:200]


def _normalize_sqlglot_dialect(dialect: str | None) -> str | None:
    """将方言名归一化为 sqlglot `read`/`write` 参数（`postgresql`->`postgres`，`ansi`/空串->`None`）。"""
    eff = (dialect or "").strip().lower()
    if eff in ("", "ansi"):
        return None
    if eff == "postgresql":
        return "postgres"
    return eff


def parse_single_sql(sql: str, *, dialect: str | None = "starrocks") -> Any:
    """解析并强制要求 SQL 文本恰好为一条语句。"""
    sqlglot, _ = _require_sqlglot()
    stmts = [s for s in sqlglot.parse(sql, read=_normalize_sqlglot_dialect(dialect)) if s is not None]
    if len(stmts) != 1:
        raise ValueError(f"必须是单条语句（解析出 {len(stmts)} 条）")
    return stmts[0]


# 全 AST 禁用的高危函数前缀（覆盖 PG / DuckDB / MySQL / SQLite 文件读写、外联、锁、元数据与延迟探测）
FORBIDDEN_FUNCTION_PREFIXES: tuple[str, ...] = (
    "dblink",
    "pg_read_",
    "pg_ls_",
    "pg_file_",
    "pg_sleep",
    "pg_advisory_",
    "pg_try_advisory_",
    "pg_logical_slot_",
    "lo_",
    "read_csv",
    "read_parquet",
    "read_json",
    "read_ndjson",
    "parquet_",
    "pragma_",
    "duckdb_",
)

# 全 AST 禁用的精确高危函数集合（均为小写规范名）
FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        # PostgreSQL 文件、系统命令、大对象、通知/提权、XML/JSON 导出与配置函数
        "pg_stat_file",
        "pg_write_file",
        "pg_notify",
        "pg_promote",
        "pg_execute_server_program",
        "loread",
        "lowrite",
        "xpath",
        "xpath_exists",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "query_to_xmlschema",
        "table_to_xml",
        "table_to_xml_and_xmlschema",
        "table_to_xmlschema",
        "schema_to_xml",
        "schema_to_xml_and_xmlschema",
        "schema_to_xmlschema",
        "database_to_xml",
        "database_to_xml_and_xmlschema",
        "database_to_xmlschema",
        "cursor_to_xml",
        "cursor_to_xml_and_xmlschema",
        "cursor_to_xmlschema",
        "query_to_json",
        "query_to_json_and_jsonschema",
        "query_to_jsonschema",
        "set_config",
        "current_setting",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_switch_wal",
        "pg_export_snapshot",
        "pg_start_backup",
        "pg_stop_backup",
        "pg_backup_start",
        "pg_backup_stop",
        "pg_create_restore_point",
        "pg_stat_reset",
        "pg_create_physical_replication_slot",
        "pg_create_logical_replication_slot",
        "pg_drop_replication_slot",
        "pg_copy_physical_replication_slot",
        "pg_copy_logical_replication_slot",
        "pg_import_system_collations",
        "pg_log_backend_memory_contexts",
        # MySQL / StarRocks 文件读写、XML 注入、复制等待、时间侧信道、锁与系统执行函数
        "load_file",
        "sleep",
        "benchmark",
        "extractvalue",
        "updatexml",
        "unhex",
        "master_pos_wait",
        "source_pos_wait",
        "wait_for_executed_gtid_set",
        "get_lock",
        "release_lock",
        "release_all_locks",
        "is_free_lock",
        "is_used_lock",
        "sys_eval",
        "sys_exec",
        "files",
        # DuckDB 文件、环境变量、元数据与跨库/网络扫描函数
        "read_text",
        "read_blob",
        "read_xlsx",
        "sniff_csv",
        "glob",
        "getenv",
        "duckdb_secrets",
        "duckdb_settings",
        "iceberg_scan",
        "iceberg_metadata",
        "delta_scan",
        "sqlite_scan",
        "sqlite_attach",
        "postgres_scan",
        "postgres_query",
        "postgres_execute",
        "postgres_attach",
        "mysql_query",
        "mysql_execute",
        "mysql_attach",
        "http_get",
        "http_post",
        "http_put",
        "http_delete",
        "http_head",
        "http_patch",
        "to_file",
        # SQLite 扩展加载、文件读写、大内存构造与分词器注入函数
        "load_extension",
        "readfile",
        "writefile",
        "edit",
        "fts3_tokenizer",
        "zeroblob",
        "randomblob",
    }
)


def _func_canonical_name(node: Any, exp: Any) -> str:
    """提取 SQL 函数节点的小写规范函数名（兼容 `exp.Anonymous` 与 `ReadCSV`/`ToFile` 等具名节点）。"""
    if isinstance(node, exp.Anonymous):
        raw = node.this
        if hasattr(raw, "name") and raw.name:
            return str(raw.name).strip().lower()
        if isinstance(raw, str) and raw.strip():
            return raw.strip().lower()
        return str(node.name or "").strip().lower()
    sql_name = getattr(node, "sql_name", None)
    if callable(sql_name):
        try:
            val = sql_name()
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        except Exception:
            pass
    return str(getattr(node, "key", "") or "").strip().lower()


def _is_dynamic_column_node(node: Any, exp: Any) -> bool:
    """判断单个 AST 节点是否为 DuckDB `COLUMNS(...)` 动态列投影。"""
    columns_cls = getattr(exp, "Columns", None)
    if columns_cls is not None and isinstance(node, columns_cls):
        return True
    return isinstance(node, exp.Anonymous) and _func_canonical_name(node, exp) == "columns"


def _has_dynamic_columns(tree: Any, exp: Any) -> bool:
    """检测 AST 中是否包含 DuckDB `COLUMNS(...)`（覆盖裸调用、`u.COLUMNS(...)`、`s.t.COLUMNS(...)`）。"""
    columns_cls = getattr(exp, "Columns", None)
    if columns_cls is not None and any(True for _ in tree.find_all(columns_cls)):
        return True
    return any(_func_canonical_name(node, exp) == "columns" for node in tree.find_all(exp.Anonymous))


def forbidden_function_calls(tree: Any, *, extra_forbidden: Collection[str] = ()) -> list[str]:
    """扫描 AST 中命中的禁用高危函数调用名（去重排序）。"""
    _, exp = _require_sqlglot()
    extra_low = {str(name).strip().lower() for name in extra_forbidden if str(name).strip()}
    hits: set[str] = set()
    # SQLite GLOB 为纯模式匹配无文件读取风险（在 AST 中为 exp.Glob 非 exp.Func），不会误杀
    for node in tree.find_all(exp.Func):
        fname = _func_canonical_name(node, exp)
        if not fname:
            continue
        if (
            fname in FORBIDDEN_FUNCTIONS
            or fname in extra_low
            or any(fname.startswith(prefix) for prefix in FORBIDDEN_FUNCTION_PREFIXES)
        ):
            hits.add(fname)
    return sorted(hits)


def _visible_ctes_for_table(table_node: Any) -> set[str]:
    """沿着 AST 祖先链收集指定 Table 节点当前作用域内合法可见的小写 CTE 名称。

    规则：
    1. 位于某查询体（非其 `with_` 子句内部）时，该查询同级 `WITH` 中所有 CTE 均可见；
    2. 位于某 `WITH` 的第 `idx` 个 CTE 内部时，仅允许引用前序 CTE `expressions[:idx]`；
    3. 仅当声明了 `WITH RECURSIVE` 且引用处于 `UNION` 右侧递归分支（`expression`）时，才允许自引用当前 CTE。
    """
    _, exp = _require_sqlglot()
    visible: set[str] = set()
    child: Any = table_node
    cur: Any = table_node.parent
    while cur is not None:
        with_node = cur.args.get("with_") if hasattr(cur, "args") else None
        if with_node is not None and child is not with_node and isinstance(with_node, exp.With):
            for cte in with_node.expressions:
                if cte.alias_or_name:
                    visible.add(cte.alias_or_name.lower())
        if isinstance(cur, exp.With) and isinstance(child, exp.CTE):
            exprs = list(cur.expressions)
            try:
                idx = exprs.index(child)
            except ValueError:
                idx = 0
            for prev_cte in exprs[:idx]:
                if prev_cte.alias_or_name:
                    visible.add(prev_cte.alias_or_name.lower())
            if cur.args.get("recursive") and child.alias_or_name:
                cte_body = child.this
                while isinstance(cte_body, (exp.Paren, exp.Subquery)):
                    cte_body = cte_body.this
                if isinstance(cte_body, exp.Union):
                    # sqlglot 对 A UNION ALL B UNION ALL C 构造成左结合树：
                    # 最左非 Union 叶子是锚点分支，其余右臂（包含中间 UNION 分支）均属于可自引用的递归分支。
                    rec_arms: list[Any] = []
                    u_node: Any = cte_body
                    while isinstance(u_node, exp.Union):
                        rec_arms.append(u_node.expression)
                        left = u_node.this
                        while isinstance(left, (exp.Paren, exp.Subquery)):
                            left = left.this
                        u_node = left
                    probe: Any = table_node
                    while probe is not None and probe is not child:
                        if any(probe is arm for arm in rec_arms):
                            visible.add(child.alias_or_name.lower())
                            break
                        probe = probe.parent
        child = cur
        cur = cur.parent
    return visible


def table_references(tree: Any) -> list[Any]:
    """提取 SQL AST 中的真实表引用（仅排除当前作用域合法可见的 CTE；表函数、LATERAL 函数或无名表 fail-closed 拒收）。"""
    _, exp = _require_sqlglot()
    # 拦截 LATERAL / LATERAL VIEW 携带的表值函数（仅放行 LATERAL (SELECT ...) 子查询）
    for lat in tree.find_all(exp.Lateral):
        inner = lat.this
        while isinstance(inner, exp.Paren):
            inner = inner.this
        if not isinstance(inner, exp.Subquery):
            raise ValueError("不支持 LATERAL 表函数或无名表引用，仅允许直接引用允许清单内的表或显式子查询")
    # 拦截 FROM / JOIN 中未包裹为 exp.Table 的裸表函数或未知表源容器（如 ReadCSV/Unnest/JSONTable/Anonymous）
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
        if not t.db and not t.catalog and t.name.lower() in _visible_ctes_for_table(t):
            continue
        refs.append(t)
    return refs


def used_columns(tree: Any) -> set[str]:
    """提取 AST 中引用的全部小写列名（包含普通列与 JOIN ... USING(...) 列）。"""
    _, exp = _require_sqlglot()
    used = {c.name.lower() for c in tree.find_all(exp.Column) if c.name}
    for join in tree.find_all(exp.Join):
        for col in join.args.get("using") or []:
            if getattr(col, "name", None):
                used.add(col.name.lower())
    return used


_WHOLE_ROW_DIALECTS: frozenset[str] = frozenset({"postgres", "postgresql", "duckdb"})
_TWO_PART_DIALECTS: frozenset[str] = frozenset({"postgres", "postgresql", "mysql", "sqlite", "clickhouse"})
_EXTRA_DML_NODE_NAMES: tuple[str, ...] = (
    "Copy",
    "LoadData",
    "Pragma",
    "Attach",
    "Detach",
    "Grant",
    "Revoke",
    "TruncateTable",
)


def _dml_node_types(exp: Any) -> tuple[type[Any], ...]:
    """组装写操作/DDL/管理语句 AST 节点元组，动态探测高版本节点以兼容 `sqlglot>=25`。"""
    base: list[type[Any]] = [
        exp.Insert,
        exp.Update,
        exp.Delete,
        exp.Merge,
        exp.Create,
        exp.Drop,
        exp.Alter,
        exp.Command,
        exp.Into,
        exp.Lock,
    ]
    for name in _EXTRA_DML_NODE_NAMES:
        node_cls = getattr(exp, name, None)
        if node_cls is not None:
            base.append(node_cls)
    return tuple(base)


def _is_exists_top_projection(node: Any, exp: Any) -> bool:
    """判断节点是否直属于 EXISTS(...) 顶层 SELECT（含 UNION 分支）投影，不包含更深层嵌套子查询。"""
    cur = node.parent
    # 放行 EXISTS (SELECT u.* ...) 中 Column(this=Star) 的包裹层
    if isinstance(cur, exp.Column):
        cur = cur.parent
    if not isinstance(cur, exp.Select):
        return False
    # 沿顶层集合运算（UNION/INTERSECT/EXCEPT）向上追溯至直接父节点，绝不越过 Subquery
    parent = cur.parent
    while isinstance(parent, exp.Union):
        parent = parent.parent
    return isinstance(parent, exp.Exists)


def selects_star(tree: Any) -> bool:
    """判断 AST 任意位置是否包含非 `COUNT(*)` / 非 `EXISTS (SELECT * / t.* ...)` 的 `*` 展开或 `COLUMNS(...)`。"""
    _, exp = _require_sqlglot()
    if _has_dynamic_columns(tree, exp):
        return True
    for star in tree.find_all(exp.Star):
        if isinstance(star.parent, exp.Count):
            continue
        if _is_exists_top_projection(star, exp):
            continue
        return True
    return False


def _match_tables(
    ref: Any,
    tables: Sequence[AllowedTableSpec],
    default_catalog: str | None,
) -> list[AllowedTableSpec]:
    name = str(ref.name).lower()
    db = str(ref.db).lower() if ref.db else None
    catalog = str(ref.catalog).lower() if ref.catalog else None
    hits: list[AllowedTableSpec] = []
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


@dataclass(frozen=True, slots=True)
class _SourceInfo:
    """单个 FROM/JOIN 表源信息（物理表含 `spec`，CTE/派生表含推导输出列名集合或 `None`）。"""

    spec: AllowedTableSpec | None
    derived_columns: frozenset[str] | None


def _resolve_visible_cte_node(table_node: Any, exp: Any) -> Any | None:
    """按词法作用域自内向外定位 `table_node` 引用的可见 `exp.CTE` 节点；未找到返回 `None`。"""
    target = str(table_node.name or "").strip().lower()
    if not target or table_node.db or table_node.catalog:
        return None
    child: Any = table_node
    cur: Any = table_node.parent
    while cur is not None:
        with_node = cur.args.get("with_") if hasattr(cur, "args") else None
        if with_node is not None and child is not with_node and isinstance(with_node, exp.With):
            for cte in with_node.expressions:
                if cte.alias_or_name and cte.alias_or_name.lower() == target:
                    return cte
        if isinstance(cur, exp.With) and isinstance(child, exp.CTE):
            exprs = list(cur.expressions)
            try:
                idx = exprs.index(child)
            except ValueError:
                idx = 0
            for prev_cte in reversed(exprs[:idx]):
                if prev_cte.alias_or_name and prev_cte.alias_or_name.lower() == target:
                    return prev_cte
        child = cur
        cur = cur.parent
    return None


def _extract_alias_columns(node: Any, exp: Any) -> frozenset[str] | None:
    """提取 `CTE` / `Subquery` 的显式输出列清单（如 `WITH c(a, b) AS (...)` 或 `AS d(a, b)`）。"""
    alias_node = node.args.get("alias")
    if alias_node is None or not isinstance(alias_node, exp.TableAlias):
        return None
    cols = list(alias_node.columns or ())
    if not cols:
        return None
    names = {str(getattr(c, "name", "") or "").strip().lower() for c in cols}
    names.discard("")
    return frozenset(names) if names else None


def _derive_query_output_columns(node: Any, exp: Any) -> frozenset[str] | None:
    """推导 `SELECT` 或 `UNION` 的输出列名集合；含 `*` / `COLUMNS(...)` 或匿名表达式时返回 `None`（不可推导）。"""
    cur = node
    while isinstance(cur, (exp.Paren, exp.Subquery)):
        cur = cur.this
    if isinstance(cur, exp.Union):
        left = _leftmost_select_of_union(cur, exp)
        return _derive_query_output_columns(left, exp) if left is not None else None
    if not isinstance(cur, exp.Select):
        return None
    exprs = list(cur.expressions or ())
    if not exprs:
        return None
    out: set[str] = set()
    for item in exprs:
        if _is_star_projection(item, exp):
            return None
        if isinstance(item, exp.Alias) and item.alias:
            out.add(str(item.alias).strip().lower())
            continue
        inner = item
        while isinstance(inner, exp.Paren):
            inner = inner.this
        if isinstance(inner, exp.Column) and not isinstance(inner.this, exp.Star) and inner.name:
            out.add(str(inner.name).strip().lower())
            continue
        # 无显式别名的字面量/函数/运算结果，输出列名不可可靠推导
        return None
    return frozenset(out)


def _derive_cte_columns(cte_node: Any, exp: Any, cache: dict[int, frozenset[str] | None]) -> frozenset[str] | None:
    """带记忆化的 `exp.CTE` 输出列名推导（优先取显式列清单，其次推导查询投影）。"""
    cid = id(cte_node)
    if cid in cache:
        return cache[cid]
    # 先写入占位防环
    cache[cid] = None
    explicit = _extract_alias_columns(cte_node, exp)
    result = explicit if explicit is not None else _derive_query_output_columns(cte_node.this, exp)
    cache[cid] = result
    return result


def _derive_subquery_columns(sub_node: Any, exp: Any) -> frozenset[str] | None:
    """推导派生子查询 `exp.Subquery` 的输出列名集合。"""
    explicit = _extract_alias_columns(sub_node, exp)
    if explicit is not None:
        return explicit
    return _derive_query_output_columns(sub_node.this, exp)


def _select_direct_sources(
    sel: Any,
    ref_to_spec: dict[int, AllowedTableSpec],
    exp: Any,
    *,
    default_catalog: str | None = None,
    cte_cache: dict[int, frozenset[str] | None],
) -> tuple[
    dict[str, list[_SourceInfo]],
    dict[tuple[str, str], list[_SourceInfo]],
    dict[tuple[str, str, str], list[_SourceInfo]],
    list[_SourceInfo],
]:
    """提取单个 SELECT 的直接 FROM/JOIN 表源，并构建别名、2 段与 3 段键索引。"""
    alias_map: dict[str, list[_SourceInfo]] = {}
    schema_table_map: dict[tuple[str, str], list[_SourceInfo]] = {}
    catalog_schema_table_map: dict[tuple[str, str, str], list[_SourceInfo]] = {}
    sources: list[_SourceInfo] = []

    containers: list[Any] = []
    from_node = sel.args.get("from_")
    if from_node is not None:
        containers.append(from_node)
    containers.extend(sel.args.get("joins") or ())

    for container in containers:
        src = container.this
        while isinstance(src, exp.Paren):
            src = src.this
        if isinstance(src, exp.Lateral):
            src = src.this
            while isinstance(src, exp.Paren):
                src = src.this
        if isinstance(src, exp.Table):
            spec: AllowedTableSpec | None = ref_to_spec.get(id(src))
            if spec is not None:
                info = _SourceInfo(spec=spec, derived_columns=None)
            else:
                cte_node = _resolve_visible_cte_node(src, exp)
                derived = _derive_cte_columns(cte_node, exp, cte_cache) if cte_node is not None else None
                info = _SourceInfo(spec=None, derived_columns=derived)
            sources.append(info)
            alias = str(src.alias).lower() if src.alias else ""
            name_low = str(src.name).lower() if src.name else ""
            key = alias or name_low
            if key:
                alias_map.setdefault(key, []).append(info)
            if spec is not None and spec.schema:
                schema_low = spec.schema.lower()
                table_low = spec.table.lower()
                schema_table_map.setdefault((schema_low, table_low), []).append(info)
                if name_low and name_low != table_low:
                    schema_table_map.setdefault((schema_low, name_low), []).append(info)
                eff_cat = spec.catalog or default_catalog
                if eff_cat:
                    cat_low = eff_cat.lower()
                    catalog_schema_table_map.setdefault((cat_low, schema_low, table_low), []).append(info)
                    if name_low and name_low != table_low:
                        catalog_schema_table_map.setdefault((cat_low, schema_low, name_low), []).append(info)
        elif isinstance(src, exp.Subquery):
            info = _SourceInfo(spec=None, derived_columns=_derive_subquery_columns(src, exp))
            sources.append(info)
            alias = str(src.alias).lower() if src.alias else ""
            if alias:
                alias_map.setdefault(alias, []).append(info)
    return alias_map, schema_table_map, catalog_schema_table_map, sources


def _collect_source_info(
    src_node: Any,
    ref_to_spec: dict[int, AllowedTableSpec],
    exp: Any,
    cte_cache: dict[int, frozenset[str] | None],
) -> _SourceInfo | None:
    """将单个 FROM/JOIN 目标节点识别为 `_SourceInfo`（未识别表源返回 `None`）。"""
    src = src_node
    while isinstance(src, exp.Paren):
        src = src.this
    if isinstance(src, exp.Lateral):
        src = src.this
        while isinstance(src, exp.Paren):
            src = src.this
    if isinstance(src, exp.Table):
        spec = ref_to_spec.get(id(src))
        if spec is not None:
            return _SourceInfo(spec=spec, derived_columns=None)
        cte_node = _resolve_visible_cte_node(src, exp)
        derived = _derive_cte_columns(cte_node, exp, cte_cache) if cte_node is not None else None
        return _SourceInfo(spec=None, derived_columns=derived)
    if isinstance(src, exp.Subquery):
        return _SourceInfo(spec=None, derived_columns=_derive_subquery_columns(src, exp))
    return None


def _select_projection_aliases(sel: Any, exp: Any) -> set[str]:
    """提取单个 SELECT 投影列表中的所有显式别名（小写）。"""
    aliases: set[str] = set()
    for item in sel.expressions or ():
        if isinstance(item, exp.Alias) and item.alias:
            aliases.add(str(item.alias).strip().lower())
    return aliases


def _is_in_select_clause_shallow(node: Any, owner_select: Any, clauses: tuple[str, ...], exp: Any) -> bool:
    """判断节点是否位于指定 SELECT 的 `group`/`having`/`order` 子句内（不跨越内层 Subquery/Select）。"""
    targets = [owner_select.args.get(key) for key in clauses]
    targets = [t for t in targets if t is not None]
    if not targets:
        return False
    cur = node.parent
    while cur is not None and cur is not owner_select:
        if any(cur is tgt for tgt in targets):
            return True
        if isinstance(cur, (exp.Subquery, exp.Select)):
            return False
        cur = cur.parent
    return False


def _ancestor_selects(node: Any, exp: Any) -> list[Any]:
    """按由近到远顺序返回节点所在全部祖先 `exp.Select` 列表。"""
    sels: list[Any] = []
    cur = node.parent
    while cur is not None:
        if isinstance(cur, exp.Select):
            sels.append(cur)
        cur = cur.parent
    return sels


def _leftmost_select_of_union(union_node: Any, exp: Any) -> Any | None:
    """获取 `UNION`/`INTERSECT`/`EXCEPT` 树最左侧分支的 `exp.Select`。"""
    cur = union_node.this
    while cur is not None:
        if isinstance(cur, (exp.Paren, exp.Subquery)):
            cur = cur.this
            continue
        if isinstance(cur, exp.Union):
            cur = cur.this
            continue
        if isinstance(cur, exp.Select):
            return cur
        return None
    return None


def _is_in_union_order(col: Any, exp: Any) -> Any | None:
    """若列位于集合运算 `UNION` 顶层 `ORDER BY` 中（未跨越内层 Select），返回对应 `exp.Union`。"""
    child = col
    cur = col.parent
    while cur is not None:
        if isinstance(cur, exp.Select):
            return None
        if isinstance(cur, exp.Union):
            if cur.args.get("order") is child:
                return cur
            return None
        child = cur
        cur = cur.parent
    return None


def _check_qualified_sources_allow(sources: Sequence[_SourceInfo], col_low: str) -> bool:
    """校验带表限定符列是否允许访问（指向 CTE/派生表时放行，物理表则校允许列并集）。"""
    if not sources:
        return True
    if any(s.spec is None for s in sources):
        return True
    concrete = [s.spec for s in sources if s.spec is not None]
    if any(not sp.columns for sp in concrete):
        return True
    allowed_union: set[str] = set()
    for sp in concrete:
        allowed_union |= {c.lower() for c in sp.columns if c}
    return col_low in allowed_union


def _check_unqualified_sources_allow(sources: Sequence[_SourceInfo], col_low: str) -> bool:
    """校验无限定符列是否允许访问（派生表/CTE 混查受限物理表时严格 fail-closed）。

    判定优先级：
    1. 若可见范围内无任何声明非空 `columns` 的受控物理表 -> 放行；
    2. 若命中任一可推导派生表/CTE 的显式输出列名 -> 放行；
    3. 若存在未声明 `columns` 的无限制物理表 -> 放行；
    4. 若命中任一受控物理表的允许列名 -> 放行；
    5. 其余情形（含混有无关或不可推导派生表/CTE）-> fail-closed 拦截。
    """
    restricted = [s.spec for s in sources if s.spec is not None and s.spec.columns]
    if not restricted:
        return True
    if any(s.spec is None and s.derived_columns is not None and col_low in s.derived_columns for s in sources):
        return True
    if any(s.spec is not None and not s.spec.columns for s in sources):
        return True
    allowed_union: set[str] = set()
    for sp in restricted:
        allowed_union |= {c.lower() for c in sp.columns if c}
    return col_low in allowed_union


def _find_disallowed_columns(
    tree: Any,
    pairs: Sequence[tuple[Any, AllowedTableSpec]],
    exp: Any,
    *,
    default_catalog: str | None = None,
    skip_col_ids: Collection[int] = (),
) -> list[str]:
    """执行作用域感知的 `AllowedTableSpec.columns` 白名单校验，返回违禁列名（去重排序）。

    规则摘要：
    - 4 段 `catalog.schema.table.col` 优先按 `(catalog, schema, table)` 精确匹配，防止跨 catalog 桶碰撞；
    - 限定符（含关联子查询）沿祖先 `Select` 链解析；命中 CTE 或派生子查询别名时放行；
    - 无限定符列在 `ORDER BY` / `GROUP BY` / `HAVING` 内放行所属 `Select` 显式别名（及 `UNION` 左侧别名）；
    - 无限定符列对派生表/CTE 执行投影输出列名推导：仅命中显式输出列时放行，绝不因混查无关或不可推导
      派生表/CTE 而跳过物理表 `columns` 白名单校验；
    - 同步检查 `JOIN ... USING (...)` 两侧可见表源。
    """
    if not any(spec.columns for _, spec in pairs):
        return []

    ref_to_spec: dict[int, AllowedTableSpec] = {id(ref): spec for ref, spec in pairs}
    cte_cache: dict[int, frozenset[str] | None] = {}
    scope_cache: dict[
        int,
        tuple[
            dict[str, list[_SourceInfo]],
            dict[tuple[str, str], list[_SourceInfo]],
            dict[tuple[str, str, str], list[_SourceInfo]],
            list[_SourceInfo],
        ],
    ] = {}

    def _get_scope(sel: Any) -> tuple[
        dict[str, list[_SourceInfo]],
        dict[tuple[str, str], list[_SourceInfo]],
        dict[tuple[str, str, str], list[_SourceInfo]],
        list[_SourceInfo],
    ]:
        sid = id(sel)
        if sid not in scope_cache:
            scope_cache[sid] = _select_direct_sources(
                sel,
                ref_to_spec,
                exp,
                default_catalog=default_catalog,
                cte_cache=cte_cache,
            )
        return scope_cache[sid]

    skip_ids = set(skip_col_ids)
    using_col_ids: set[int] = set()
    disallowed: set[str] = set()

    for join in tree.find_all(exp.Join):
        using_cols = list(join.args.get("using") or ())
        if not using_cols:
            continue
        for ucol in using_cols:
            using_col_ids.add(id(ucol))
        owner_sel = join.parent if isinstance(join.parent, exp.Select) else None
        left_sources: list[_SourceInfo] = []
        if owner_sel is not None:
            from_node = owner_sel.args.get("from_")
            if from_node is not None:
                finfo = _collect_source_info(from_node.this, ref_to_spec, exp, cte_cache)
                if finfo is not None:
                    left_sources.append(finfo)
            for prev_join in owner_sel.args.get("joins") or ():
                if prev_join is join:
                    break
                pinfo = _collect_source_info(prev_join.this, ref_to_spec, exp, cte_cache)
                if pinfo is not None:
                    left_sources.append(pinfo)
        right_info = _collect_source_info(join.this, ref_to_spec, exp, cte_cache)
        for ucol in using_cols:
            uname = str(getattr(ucol, "name", "") or "").strip().lower()
            if not uname:
                continue
            if right_info is not None and not _check_unqualified_sources_allow([right_info], uname):
                disallowed.add(uname)
                continue
            if left_sources and not _check_unqualified_sources_allow(left_sources, uname):
                disallowed.add(uname)

    for col in tree.find_all(exp.Column):
        if id(col) in skip_ids or id(col) in using_col_ids:
            continue
        if isinstance(col.this, exp.Star):
            continue
        col_low = str(col.name or "").strip().lower()
        if not col_low:
            continue

        ancestors = _ancestor_selects(col, exp)
        col_table_low = str(col.table or "").strip().lower()
        col_db_low = str(col.db or "").strip().lower()
        col_cat_low = str(col.catalog or "").strip().lower()

        if col_table_low:
            resolved: list[_SourceInfo] | None = None
            for sel in ancestors:
                alias_map, schema_table_map, cat_schema_table_map, _ = _get_scope(sel)
                if col_cat_low and col_db_low:
                    hits = cat_schema_table_map.get((col_cat_low, col_db_low, col_table_low))
                    if hits:
                        resolved = hits
                        break
                elif col_db_low:
                    hits = schema_table_map.get((col_db_low, col_table_low))
                    if hits:
                        resolved = hits
                        break
                else:
                    hits = alias_map.get(col_table_low)
                    if hits:
                        resolved = hits
                        break
            if resolved is not None and not _check_qualified_sources_allow(resolved, col_low):
                disallowed.add(col_low)
            continue

        # 无限定符列
        if not ancestors:
            union_node = _is_in_union_order(col, exp)
            if union_node is not None:
                left_sel = _leftmost_select_of_union(union_node, exp)
                if left_sel is not None:
                    if col_low in _select_projection_aliases(left_sel, exp):
                        continue
                    _, _, _, left_srcs = _get_scope(left_sel)
                    if not _check_unqualified_sources_allow(left_srcs, col_low):
                        disallowed.add(col_low)
            continue

        owner_sel = ancestors[0]
        if _is_in_select_clause_shallow(col, owner_sel, ("group", "having", "order"), exp):
            if col_low in _select_projection_aliases(owner_sel, exp):
                continue

        visible_sources: list[_SourceInfo] = []
        for sel in ancestors:
            _, _, _, srcs = _get_scope(sel)
            visible_sources.extend(srcs)
        if not _check_unqualified_sources_allow(visible_sources, col_low):
            disallowed.add(col_low)

    return sorted(disallowed)


def check_query_static(
    sql_template: Any,
    params_schema: Any,
    tables: Sequence[AllowedTableSpec],
    *,
    dialect: str = "starrocks",
    default_catalog: str | None = None,
    require_schema: bool = False,
    extra_forbidden_functions: Collection[str] = (),
) -> QueryStaticResult:
    """对参数化查询执行端到端静态校验并生成全限定 `EXPLAIN` SQL。

    校验链路：Schema 校验 -> SQL 模板校验 -> 方言感知示例渲染 -> sqlglot 单句只读 AST 检查 ->
    动态列投影与高危函数封堵 -> 表白名单归属与歧义检查 -> 禁用列 / `SELECT *` / 整行引用 /
    `NATURAL JOIN` / 作用域感知 `columns` 白名单校验 -> 改写生成 `EXPLAIN`。

    已知保守防御限制：在 PostgreSQL / DuckDB 方言下，当表名与列名完全相同（如 `SELECT status FROM public.status`）
    时，会保守触发 `WHOLE_ROW_REFERENCE_FORBIDDEN`（可改写为 `SELECT s.status FROM public.status s` 规避）。
    """
    _, exp = _require_sqlglot()
    result = QueryStaticResult()
    for msg in validate_params_schema(params_schema):
        _add_issue(result, "INVALID_PARAMS_SCHEMA", msg)
    for msg in validate_template(sql_template, params_schema):
        _add_issue(result, "INVALID_TEMPLATE", msg)
    if not result.ok:
        return result
    if not tables:
        _add_issue(result, "EMPTY_ALLOWLIST", "未提供允许访问的表清单")
        return result

    eff_dialect = (dialect or "starrocks").strip().lower()
    sqlglot_dialect = _normalize_sqlglot_dialect(eff_dialect)
    eff_default_catalog = None if eff_dialect in _TWO_PART_DIALECTS else default_catalog

    try:
        example_sql = render_template(
            sql_template,
            params_schema,
            build_example_values(params_schema),
            dialect=eff_dialect,
        )
    except ValueError as e:
        _add_issue(result, "TEMPLATE_RENDER_FAILED", f"用示例值渲染模板失败：{e}")
        return result

    result.example_sql = example_sql
    try:
        tree = parse_single_sql(example_sql, dialect=eff_dialect)
    except Exception as e:
        _add_issue(result, "SQL_PARSE_FAILED", f"SQL 无法解析：{_first_line(e)}")
        return result
    if not isinstance(tree, exp.Query):
        _add_issue(result, "NON_QUERY_STATEMENT", f"仅允许查询语句（SELECT / WITH），当前是 {tree.key.upper()}")
        return result

    dml = _dml_node_types(exp)
    if any(True for _ in tree.find_all(*dml)):
        _add_issue(result, "FORBIDDEN_SQL_CLAUSE", "查询含写操作、DDL、锁子句、管理语句或 INTO 子句")
        return result
    for w in tree.find_all(exp.With):
        if w.parent is not tree:
            _add_issue(result, "NESTED_WITH_FORBIDDEN", "WITH 只能写在查询的最外层，不能出现在子查询里")
            return result

    if _has_dynamic_columns(tree, exp):
        _add_issue(result, "DYNAMIC_COLUMN_PROJECTION", "禁止使用动态列投影（如 COLUMNS(...)），请显式列出需要的字段")
    bad_funcs = forbidden_function_calls(tree, extra_forbidden=extra_forbidden_functions)
    if bad_funcs:
        _add_issue(result, "FORBIDDEN_FUNCTION", f"调用了被禁用的函数 {'、'.join(bad_funcs)}")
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

    pairs: list[tuple[Any, AllowedTableSpec]] = []
    for ref in refs:
        label = ".".join(p for p in (ref.catalog, ref.db, ref.name) if p)
        hits = _match_tables(ref, tables, eff_default_catalog)
        if not hits:
            _add_issue(result, "TABLE_NOT_ALLOWED", f"引用了不在允许清单内的表 {label}")
        elif len(hits) > 1:
            names = "、".join(h.qualified_name for h in hits)
            _add_issue(
                result,
                "AMBIGUOUS_TABLE_REFERENCE",
                f"表引用 {label} 有歧义（匹配到 {names}），请补充目录或库名全限定",
            )
        else:
            pairs.append((ref, hits[0]))
    if not result.ok:
        return result

    referenced_map: dict[str, AllowedTableSpec] = {}
    for _, tbl in pairs:
        referenced_map.setdefault(tbl.qualified_name.lower(), tbl)
    referenced_list = [referenced_map[key] for key in sorted(referenced_map)]

    blocked: set[str] = set()
    has_column_whitelist = False
    for t in referenced_list:
        blocked |= {c.lower() for c in t.blocked_columns if c}
        if t.columns:
            has_column_whitelist = True
    has_column_restriction = bool(blocked) or has_column_whitelist

    bad = sorted(used_columns(tree) & blocked)
    if bad:
        _add_issue(result, "BLOCKED_COLUMN", f"引用了被禁用的列 {'、'.join(bad)}，禁止查询这些列")
    if has_column_restriction and selects_star(tree):
        _add_issue(result, "STAR_PROJECTION_FORBIDDEN", "引用的表存在列访问限制，不能 SELECT *，请显式列出需要的字段")

    whole_row_col_ids: set[int] = set()
    # 仅在支持整行复合值语法的方言（PostgreSQL / DuckDB）拦截 1/2/3 段整行引用（不豁免别名碰撞或 EXISTS）
    if eff_dialect in _WHOLE_ROW_DIALECTS:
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
        if sensitive_table_idents or sensitive_schema_tables:
            reported_whole = False
            for col in tree.find_all(exp.Column):
                col_name_low = col.name.lower() if col.name else ""
                if not col_name_low:
                    continue
                col_table_low = str(col.table).lower() if col.table else ""
                is_unqualified_whole = not col_table_low and not col.db and col_name_low in sensitive_table_idents
                # 2/3 段整行引用不加 `not col.db` 限制，也不再豁免 `explicit_aliases`
                is_schema_whole = bool(col_table_low) and (col_table_low, col_name_low) in sensitive_schema_tables
                if is_unqualified_whole or is_schema_whole:
                    whole_row_col_ids.add(id(col))
                    if not reported_whole:
                        whole_label = ".".join(
                            p for p in (str(col.db) if col.db else "", col.table, col.name) if p
                        )
                        _add_issue(
                            result,
                            "WHOLE_ROW_REFERENCE_FORBIDDEN",
                            f"引用的表存在列访问限制，禁止整行引用 `{whole_label}`，请显式列出需要的字段",
                        )
                        reported_whole = True

    if has_column_restriction and any(
        str(j.args.get("method") or j.args.get("kind") or "").upper() == "NATURAL"
        for j in tree.find_all(exp.Join)
    ):
        _add_issue(result, "NATURAL_JOIN_FORBIDDEN", "引用的表存在列访问限制，不能使用 NATURAL JOIN")

    disallowed_cols = _find_disallowed_columns(
        tree,
        pairs,
        exp,
        default_catalog=eff_default_catalog,
        skip_col_ids=whole_row_col_ids,
    )
    if disallowed_cols:
        _add_issue(
            result,
            "COLUMN_NOT_ALLOWED",
            f"引用了不在允许列白名单内的列 {'、'.join(disallowed_cols)}，请仅引用授权字段",
        )

    missing_schema_tables: set[str] = set()
    for tbl in referenced_list:
        eff_cat = None if eff_dialect in _TWO_PART_DIALECTS else (tbl.catalog or eff_default_catalog)
        if not tbl.schema and (require_schema or bool(eff_cat)):
            missing_schema_tables.add(tbl.table)
    if missing_schema_tables:
        _add_issue(
            result,
            "MISSING_TABLE_SCHEMA",
            f"表 {'、'.join(sorted(missing_schema_tables))} 缺少 schema 信息，无法生成全限定名",
        )

    if not result.ok:
        return result

    for ref, tbl in pairs:
        # 两段式方言（PostgreSQL/MySQL/SQLite/ClickHouse）即使元数据含 catalog 也不生成三段全限定名
        eff_cat = None if eff_dialect in _TWO_PART_DIALECTS else (tbl.catalog or eff_default_catalog)
        needs_alias = (
            not ref.alias
            and (
                (bool(tbl.schema or eff_cat) and not ref.db and not ref.catalog)
                or ref.name.lower() != tbl.table.lower()
            )
        )
        if needs_alias:
            ref.set("alias", exp.TableAlias(this=exp.to_identifier(ref.name, quoted=True)))
        if eff_cat:
            ref.set("catalog", exp.to_identifier(eff_cat, quoted=True))
        else:
            ref.set("catalog", None)
        if tbl.schema:
            ref.set("db", exp.to_identifier(tbl.schema, quoted=True))
        else:
            ref.set("db", None)
        ref.set("this", exp.to_identifier(tbl.table, quoted=True))

    result.explain_sql = "EXPLAIN " + tree.sql(dialect=sqlglot_dialect)
    result.referenced_tables = referenced_list
    return result


_SAFE_ALIAS_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXTRA_AGG_FUNC_NAMES: frozenset[str] = frozenset(
    {
        "GROUP_CONCAT",
        "STRING_AGG",
        "ARRAY_AGG",
        "HLL_UNION_AGG",
        "BITMAP_UNION_COUNT",
        "PERCENTILE_APPROX",
        "COLLECT_LIST",
        "COLLECT_SET",
    }
)


def _unwrap_projection_to_column_and_table(node: Any, exp: Any) -> tuple[str, str]:
    """将 SELECT 投影项解包为 `(小写物理列名, 小写表限定符)`；非纯列投影返回 `("", "")`。"""
    cur = node.this if isinstance(node, exp.Alias) else node
    while True:
        if isinstance(cur, exp.Paren):
            cur = cur.this
            continue
        if isinstance(cur, (exp.Cast, exp.TryCast)):
            cur = cur.this
            continue
        break
    if isinstance(cur, exp.Column) and not isinstance(cur.this, exp.Star) and cur.name:
        col_low = str(cur.name).strip().lower()
        table_low = str(col_tbl).strip().lower() if (col_tbl := cur.table) else ""
        return col_low, table_low
    return "", ""


def _unwrap_projection_to_physical_column(node: Any, exp: Any) -> str:
    """将 SELECT 投影项安全解包（Alias/Paren/Cast/TryCast）为底层小写物理列名；非纯列投影返回空串。"""
    col_low, _ = _unwrap_projection_to_column_and_table(node, exp)
    return col_low


def _is_star_projection(node: Any, exp: Any) -> bool:
    """判断单个投影项（含被括号或 Alias 包裹情形）是否包含 `*`、`t.*` 或 `COLUMNS(...)`（浅遍历不穿透子查询）。"""
    cur = node.this if isinstance(node, exp.Alias) else node
    while isinstance(cur, exp.Paren):
        cur = cur.this
    if isinstance(cur, exp.Star) or (isinstance(cur, exp.Column) and isinstance(cur.this, exp.Star)):
        return True
    stack: list[Any] = [cur]
    while stack:
        item = stack.pop()
        if item is None:
            continue
        if isinstance(item, exp.Subquery) or (isinstance(item, exp.Select) and item is not cur):
            continue
        if _is_dynamic_column_node(item, exp):
            return True
        args = getattr(item, "args", None)
        if isinstance(args, dict):
            for child in args.values():
                if isinstance(child, list):
                    for elem in child:
                        if hasattr(elem, "args"):
                            stack.append(elem)
                elif hasattr(child, "args"):
                    stack.append(child)
    return False


def _contains_agg_or_window_shallow(node: Any, exp: Any) -> bool:
    """在当前投影项子树内探测聚合或窗口函数，严禁穿透 `exp.Subquery` 或内嵌子 `SELECT` 边界。"""
    stack: list[Any] = [node]
    while stack:
        cur = stack.pop()
        if cur is None:
            continue
        if isinstance(cur, exp.Subquery) or (isinstance(cur, exp.Select) and cur is not node):
            continue
        if isinstance(cur, (exp.AggFunc, exp.Window)):
            return True
        if isinstance(cur, exp.Anonymous) and str(cur.name or "").upper() in _EXTRA_AGG_FUNC_NAMES:
            return True
        args = getattr(cur, "args", None)
        if isinstance(args, dict):
            for child in args.values():
                if isinstance(child, list):
                    for item in child:
                        if hasattr(item, "args"):
                            stack.append(item)
                elif hasattr(child, "args"):
                    stack.append(child)
    return False


def extract_select_physical_columns(
    sql: str,
    *,
    dialect: str = "starrocks",
    expected_count: int | None = None,
    allow_cte: bool = True,
) -> list[str]:
    """从单句 SELECT 投影中按位置提取底层物理列名（小写，fail-safe 回退空串列表）。

    处理规则与回退边界：
    - 仅支持顶层单句 `SELECT`（默认允许外层 CTE）；遇 `UNION`/`INTERSECT`/`EXCEPT`/多语句或解析异常直接回退；
    - 遇 `*` / `t.*` / `COLUMNS(...)` 或投影数与 `expected_count` 不一致时整句位置无法对齐，返回等长空串列表；
    - 逐项剥离外层 `AS` 别名、任意层括号及 `CAST`/`TRY_CAST`（含 PostgreSQL/DuckDB `::type`），
      仅纯物理列引用返回小写去引号列名，其余算术、函数、`CASE` 或字面量位置返回 `""`。
    """
    if expected_count is not None and expected_count <= 0:
        return []

    def _fallback(count: int | None = expected_count) -> list[str]:
        return [""] * count if count is not None and count > 0 else []

    raw_sql = (sql or "").strip()
    if not raw_sql:
        return _fallback()

    _, exp = _require_sqlglot()
    try:
        tree = parse_single_sql(raw_sql, dialect=dialect)
    except Exception:
        return _fallback()

    if not isinstance(tree, exp.Select):
        return _fallback()
    if not allow_cte and tree.args.get("with_") is not None:
        return _fallback()

    items = list(tree.expressions or ())
    if not items:
        return _fallback()
    if expected_count is not None and len(items) != expected_count:
        return _fallback()
    if any(_is_star_projection(it, exp) for it in items):
        return _fallback(expected_count or len(items))

    return [_unwrap_projection_to_physical_column(it, exp) for it in items]


@dataclass(frozen=True)
class HiddenColumnSpec:
    """条件性隐式投影列注入规格（由宿主定义具体隐藏列与满足判定规则）。"""

    alias: str
    candidate_columns: tuple[str, ...]
    satisfied_by_names: frozenset[str] = frozenset()
    satisfied_by_all_groups: tuple[tuple[frozenset[str], ...], ...] = ()


@dataclass(frozen=True)
class HiddenColumnInjectionResult:
    """隐式投影列注入结果；发生任何不确定结构或二次解析失败时无损回退原 SQL。"""

    sql: str
    injected_aliases: tuple[str, ...] = ()
    injected_mapping: dict[str, str] = field(default_factory=dict)
    skipped_reason: str | None = None


def _resolve_join_safe_qualifier(
    from_table: Any,
    joins: Sequence[Any],
    exp: Any,
) -> tuple[Any | None, str | None]:
    """计算驱动表安全列限定符，或在发现派生表、自连接及同名冲突时阻断注入。"""
    alias_node = from_table.args.get("alias")
    explicit_alias = (
        alias_node.this
        if alias_node is not None and isinstance(alias_node.this, exp.Identifier) and alias_node.this.name
        else None
    )

    if not joins:
        return (explicit_alias.copy() if explicit_alias is not None else None), None

    driver_name_low = str(from_table.name).strip().lower()
    driver_qualifier = explicit_alias.copy() if explicit_alias is not None else from_table.this.copy()
    qualifier_low = str(driver_qualifier.name).strip().lower()

    for join in joins:
        method = str(join.args.get("method") or join.args.get("kind") or "").upper()
        if method == "NATURAL":
            return None, "UNSAFE_JOIN"
        j_src = join.this
        while isinstance(j_src, exp.Paren):
            j_src = j_src.this
        if not isinstance(j_src, exp.Table) or not isinstance(j_src.this, exp.Identifier) or not j_src.name:
            return None, "UNSAFE_JOIN"

        j_alias_node = j_src.args.get("alias")
        j_alias_ident = (
            j_alias_node.this
            if j_alias_node is not None and isinstance(j_alias_node.this, exp.Identifier) and j_alias_node.this.name
            else None
        )
        j_name_low = str(j_src.name).strip().lower()
        j_alias_low = str(j_alias_ident.name).strip().lower() if j_alias_ident is not None else ""

        if explicit_alias is not None:
            # 驱动表有显式别名时，任何 JOIN 表（含自身别名或裸表名）撞上该别名即拒绝，防多表歧义
            if j_alias_low == qualifier_low or (j_alias_ident is None and j_name_low == qualifier_low):
                return None, "UNSAFE_JOIN"
        else:
            # 无显式别名时使用驱动表裸表名作限定符，必须拦截自连接及撞名 JOIN 别名
            if j_name_low == driver_name_low or j_alias_low == driver_name_low:
                return None, "UNSAFE_JOIN"

    return driver_qualifier, None


def _is_spec_already_satisfied(
    spec: HiddenColumnSpec,
    selected_phys_cols: set[str],
    selected_phys_aliases: set[str],
) -> bool:
    """判断外层真实驱动表物理列及其物理列别名是否已满足当前隐藏列。"""
    if spec.alias.lower() in selected_phys_aliases:
        return True
    sat_names = {str(n).strip().lower() for n in spec.satisfied_by_names if str(n).strip()}
    if sat_names & selected_phys_cols:
        return True
    for group in spec.satisfied_by_all_groups:
        if not group:
            continue
        if all({str(n).strip().lower() for n in grp if str(n).strip()} & selected_phys_cols for grp in group):
            return True
    return False


def inject_hidden_select_columns(
    sql: str,
    *,
    available_columns: Collection[str],
    specs: Sequence[HiddenColumnSpec],
    dialect: str = "starrocks",
    driver_table_names: Collection[str] | None = None,
    blocked_columns: Collection[str] = (),
) -> HiddenColumnInjectionResult:
    """安全地在单句 SELECT 外层投影尾部条件追加隐藏物理列（全失败路径 100% 无损回退原 SQL）。

    强安全约束：
    - 所有 `HiddenColumnSpec.alias` 必须符合合法标识符正则 `^[A-Za-z_][A-Za-z0-9_]*$`，非法立即抛 `ValueError`；
    - 强制剔除 `blocked_columns` 后再匹配 `available_columns`，绝不穿透敏感列保护；
    - 自动拒绝非单句 `SELECT`、CTE、`DISTINCT`/`GROUP BY`/`HAVING`/`QUALIFY`/窗口/`SELECT *`/`COLUMNS(...)`、
      顶层聚合（不误杀标量子查询）、派生表与自连接/`NATURAL JOIN`；
    - 保留驱动表原 `Identifier.quoted` 属性确保 PG/DuckDB 大小写一致，尾部追加后执行二次解析回环验证。
    """
    for spec in specs:
        if not _SAFE_ALIAS_IDENT_RE.fullmatch(spec.alias or ""):
            raise ValueError(f"非法的隐藏列别名（仅允许字母/数字/下划线且非数字开头）: {spec.alias!r}")

    raw_sql = sql or ""
    if not raw_sql.strip() or not specs:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="EMPTY_INPUT")

    blocked_low = {str(c).strip().lower() for c in blocked_columns if str(c).strip()}
    usable_cols: dict[str, str] = {}
    for col in available_columns:
        raw_c = str(col).strip()
        low_c = raw_c.lower()
        if raw_c and low_c not in blocked_low and low_c not in usable_cols:
            usable_cols[low_c] = raw_c
    if not usable_cols:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="NO_USABLE_COLUMNS")

    _, exp = _require_sqlglot()
    sqlglot_dialect = _normalize_sqlglot_dialect(dialect)
    try:
        tree = parse_single_sql(raw_sql, dialect=dialect)
    except Exception:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="PARSE_FAILED")

    if not isinstance(tree, exp.Select):
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="NOT_PLAIN_SELECT")

    for forbidden_clause in ("with_", "distinct", "group", "having", "qualify", "windows"):
        if tree.args.get(forbidden_clause) is not None:
            return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="UNSUPPORTED_SELECT_CLAUSE")

    from_node = tree.args.get("from_")
    if from_node is None:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="NO_FROM")
    from_src = from_node.this
    while isinstance(from_src, exp.Paren):
        from_src = from_src.this
    if not isinstance(from_src, exp.Table) or not isinstance(from_src.this, exp.Identifier) or not from_src.name:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="NON_TABLE_FROM")

    if driver_table_names is not None:
        allowed_drivers = {str(t).strip().lower() for t in driver_table_names if str(t).strip()}
        if str(from_src.name).strip().lower() not in allowed_drivers:
            return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="DRIVER_TABLE_MISMATCH")

    joins = list(tree.args.get("joins") or ())
    qualifier_ident, join_err = _resolve_join_safe_qualifier(from_src, joins, exp)
    if join_err is not None:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason=join_err)

    items = list(tree.expressions or ())
    if not items:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="EMPTY_PROJECTION")
    if any(_is_star_projection(it, exp) for it in items):
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="SELECTS_STAR")
    if any(_contains_agg_or_window_shallow(it, exp) for it in items):
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="HAS_AGG_OR_WINDOW")
    order_node = tree.args.get("order")
    if order_node is not None and _contains_agg_or_window_shallow(order_node, exp):
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="HAS_AGG_OR_WINDOW")

    driver_qual_low = str(qualifier_ident.name).strip().lower() if qualifier_ident is not None else ""
    selected_phys_cols: set[str] = set()
    selected_phys_aliases: set[str] = set()
    for it in items:
        phys, tbl_qual = _unwrap_projection_to_column_and_table(it, exp)
        if not phys:
            continue
        # 存在 JOIN 时仅认定归属驱动表限定符的真实物理列，防止副表同名列导致漏注入
        if joins and tbl_qual != driver_qual_low:
            continue
        selected_phys_cols.add(phys)
        if isinstance(it, exp.Alias) and it.alias:
            selected_phys_aliases.add(str(it.alias).strip().lower())

    appended_exprs: list[Any] = []
    injected_aliases: list[str] = []
    injected_mapping: dict[str, str] = {}

    for spec in specs:
        if _is_spec_already_satisfied(spec, selected_phys_cols, selected_phys_aliases):
            continue
        chosen_phys: str | None = None
        for cand in spec.candidate_columns:
            cand_low = str(cand).strip().lower()
            if cand_low in usable_cols:
                chosen_phys = usable_cols[cand_low]
                break
        if chosen_phys is None:
            continue

        col_expr = exp.Column(
            this=exp.to_identifier(chosen_phys, quoted=True),
            table=qualifier_ident.copy() if qualifier_ident is not None else None,
        )
        appended_exprs.append(exp.alias_(col_expr, exp.to_identifier(spec.alias, quoted=False)))
        injected_aliases.append(spec.alias)
        injected_mapping[spec.alias] = chosen_phys
        selected_phys_cols.add(chosen_phys.lower())
        selected_phys_aliases.add(spec.alias.lower())

    if not appended_exprs:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="ALREADY_SATISFIED_OR_UNAVAILABLE")

    tree.set("expressions", [*items, *appended_exprs])
    candidate_sql = tree.sql(dialect=sqlglot_dialect)

    try:
        reparsed = parse_single_sql(candidate_sql, dialect=dialect)
        if not isinstance(reparsed, exp.Select):
            raise ValueError("二次解析非 SELECT")
        reparsed_items = list(reparsed.expressions or ())
        if len(reparsed_items) != len(items) + len(appended_exprs):
            raise ValueError("二次解析投影列数量不一致")
        tail_items = reparsed_items[-len(appended_exprs) :]
        for expr, expected_alias in zip(tail_items, injected_aliases, strict=True):
            if not isinstance(expr, exp.Alias) or str(expr.alias) != expected_alias:
                raise ValueError("二次解析尾部别名不一致")
    except Exception:
        return HiddenColumnInjectionResult(sql=raw_sql, skipped_reason="REPARSE_VALIDATION_FAILED")

    return HiddenColumnInjectionResult(
        sql=candidate_sql,
        injected_aliases=tuple(injected_aliases),
        injected_mapping=injected_mapping,
        skipped_reason=None,
    )
