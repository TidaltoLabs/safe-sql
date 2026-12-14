"""基于 sqlglot AST 的 SQL 固定查询静态沙箱检查。

当宿主机仅安装基础包（未安装 `sqlglot`）时，仅调用本模块中的 AST 解析函数
才会延迟导入并提示安装 `tidaltolabs-safe-sql[ast]`。
"""

from __future__ import annotations

from collections.abc import Sequence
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


@dataclass(frozen=True)
class SpaceTable:
    """授权空间内的一张物理表元数据，用于静态表归属验证与敏感列拦截。"""

    asset_id: int
    asset_code: str
    table_name: str
    schema: str | None
    catalog: str | None
    datasource_code: str | None
    blocked_columns: frozenset[str] = frozenset()


@dataclass
class QueryStaticResult:
    """固定查询完整静态校验结果。"""

    problems: list[str] = field(default_factory=list)
    example_sql: str | None = None
    explain_sql: str | None = None
    datasource_code: str | None = None
    asset_ids: list[int] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """未产生任何阻断问题时返回 True。"""
        return not self.problems


def _first_line(exc: BaseException) -> str:
    lines = str(exc).strip().splitlines()
    return (lines[0] if lines else type(exc).__name__)[:200]


def parse_single_sql(sql: str, *, dialect: str = "starrocks") -> Any:
    """解析并强制要求 SQL 文本恰好为一条语句。"""
    sqlglot, _ = _require_sqlglot()
    stmts = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    if len(stmts) != 1:
        raise ValueError(f"必须是单条语句（解析出 {len(stmts)} 条）")
    return stmts[0]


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
            raise ValueError("不支持 LATERAL 表函数或无名表引用，仅允许直接引用资产表或显式子查询")
    # 拦截 FROM / JOIN 中未包裹为 exp.Table 的裸表函数或未知表源容器（如 ReadCSV/Unnest/JSONTable/Anonymous）
    for container in (*tree.find_all(exp.From), *tree.find_all(exp.Join)):
        src = container.this
        while isinstance(src, exp.Paren):
            src = src.this
        if src is not None and not isinstance(src, (exp.Table, exp.Subquery, exp.Lateral)):
            raise ValueError("不支持表函数或无名表引用（如 FILES(...)），只能直接引用资产表")

    refs: list[Any] = []
    for t in tree.find_all(exp.Table):
        if not t.name or not isinstance(t.this, exp.Identifier):
            raise ValueError("不支持表函数或无名表引用（如 FILES(...)），只能直接引用资产表")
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
    """判断 AST 任意位置是否包含非 `COUNT(*)` / 非 `EXISTS (SELECT * / t.* ...)` 的 `*` 展开。"""
    _, exp = _require_sqlglot()
    for star in tree.find_all(exp.Star):
        if isinstance(star.parent, exp.Count):
            continue
        if _is_exists_top_projection(star, exp):
            continue
        return True
    return False


def _match_tables(ref: Any, tables: Sequence[SpaceTable], default_catalog: str | None) -> list[SpaceTable]:
    name = str(ref.name).lower()
    db = str(ref.db).lower() if ref.db else None
    catalog = str(ref.catalog).lower() if ref.catalog else None
    hits: list[SpaceTable] = []
    for t in tables:
        if name not in (t.table_name.lower(), t.asset_code.lower()):
            continue
        if db is not None and (t.schema is None or t.schema.lower() != db):
            continue
        eff_cat = t.catalog or default_catalog
        if catalog is not None and (eff_cat is None or eff_cat.lower() != catalog):
            continue
        hits.append(t)
    return hits


def check_query_static(
    sql_template: Any,
    params_schema: Any,
    tables: Sequence[SpaceTable],
    *,
    dialect: str = "starrocks",
    default_catalog: str | None = None,
) -> QueryStaticResult:
    """对参数化固定查询执行端到端静态校验并生成三段反引号全限定 EXPLAIN SQL。

    校验链路：Schema 校验 → SQL 模板校验 → 示例参数渲染 → sqlglot 单句只读 AST 检查 →
    空间表白名单归属与同名歧义检查 → 敏感列及 SELECT * 拦截 → 单一数据源判定 → 改写生成 EXPLAIN。
    """
    _, exp = _require_sqlglot()
    problems = validate_params_schema(params_schema)
    problems += validate_template(sql_template, params_schema)
    if problems:
        return QueryStaticResult(problems=problems)
    if not tables:
        return QueryStaticResult(problems=["空间里还没有配置表，请先配置表再保存固定查询"])

    try:
        example_sql = render_template(sql_template, params_schema, build_example_values(params_schema))
    except ValueError as e:
        return QueryStaticResult(problems=[f"用示例值渲染模板失败：{e}"])

    eff_dialect = (dialect or "starrocks").strip().lower()
    sqlglot_dialect = "postgres" if eff_dialect == "postgresql" else eff_dialect
    eff_default_catalog = None if eff_dialect in _TWO_PART_DIALECTS else default_catalog

    result = QueryStaticResult(example_sql=example_sql)
    try:
        tree = parse_single_sql(example_sql, dialect=sqlglot_dialect)
    except Exception as e:
        result.problems.append(f"SQL 无法解析：{_first_line(e)}")
        return result
    if not isinstance(tree, exp.Query):
        result.problems.append(f"固定查询只能是查询（SELECT / WITH），当前是 {tree.key.upper()}")
        return result
    dml = (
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
    )
    if any(True for _ in tree.find_all(*dml)):
        result.problems.append("固定查询含写操作、DDL、锁子句或 INTO 子句")
        return result
    for w in tree.find_all(exp.With):
        if w.parent is not tree:
            result.problems.append("WITH 只能写在查询的最外层，不能出现在子查询里")
            return result

    try:
        refs = table_references(tree)
    except ValueError as e:
        result.problems.append(str(e))
        return result
    if not refs:
        result.problems.append("固定查询至少要引用空间内的一张表")
        return result

    pairs: list[tuple[Any, SpaceTable]] = []
    for ref in refs:
        label = ".".join(p for p in (ref.catalog, ref.db, ref.name) if p)
        hits = _match_tables(ref, tables, eff_default_catalog)
        if not hits:
            result.problems.append(f"引用了不在本空间内的表 {label}")
        elif len(hits) > 1:
            names = "、".join(
                f"{h.catalog}.{h.schema}.{h.table_name}" if h.catalog else f"{h.schema}.{h.table_name}"
                for h in hits
            )
            result.problems.append(f"表引用 {label} 有歧义（匹配到 {names}），请补充目录或库名全限定")
        else:
            pairs.append((ref, hits[0]))
    if result.problems:
        return result

    referenced: dict[int, SpaceTable] = {t.asset_id: t for _, t in pairs}
    blocked: set[str] = set()
    for t in referenced.values():
        blocked |= {c.lower() for c in t.blocked_columns if c}
    bad = sorted(used_columns(tree) & blocked)
    if bad:
        result.problems.append(
            f"引用了 identifier / pii / secret 级别的列 {'、'.join(bad)}：身份由服务端注入，固定查询不得引用这些列"
        )
    if blocked and selects_star(tree):
        result.problems.append("引用的表含 identifier / pii / secret 级别的列，不能 SELECT *，请列出需要的字段")
    # 仅在支持整行复合值语法的方言（如 PostgreSQL / DuckDB）拦截无限定整行引用（如 SELECT u / row_to_json(u)），
    # 避免在 StarRocks / MySQL 方言下误杀合法同名列或别名。
    if eff_dialect in _WHOLE_ROW_DIALECTS:
        sensitive_table_idents: set[str] = set()
        sensitive_schema_tables: set[tuple[str, str]] = set()
        explicit_aliases: set[str] = {str(ref.alias).lower() for ref, _ in pairs if ref.alias}
        for ref, tbl in pairs:
            if tbl.blocked_columns:
                if ref.alias:
                    sensitive_table_idents.add(str(ref.alias).lower())
                if ref.name:
                    sensitive_table_idents.add(str(ref.name).lower())
                sensitive_table_idents.add(tbl.table_name.lower())
                sensitive_table_idents.add(tbl.asset_code.lower())
                if tbl.schema:
                    schema_low = tbl.schema.lower()
                    sensitive_schema_tables.add((schema_low, tbl.table_name.lower()))
                    sensitive_schema_tables.add((schema_low, tbl.asset_code.lower()))
                    if ref.name:
                        sensitive_schema_tables.add((schema_low, str(ref.name).lower()))
        if sensitive_table_idents or sensitive_schema_tables:
            for col in tree.find_all(exp.Column):
                col_name_low = col.name.lower() if col.name else ""
                if not col_name_low:
                    continue
                is_unqualified_whole = not col.table and col_name_low in sensitive_table_idents
                col_table_low = str(col.table).lower() if col.table else ""
                is_schema_whole = (
                    bool(col_table_low)
                    and col_table_low not in explicit_aliases
                    and (col_table_low, col_name_low) in sensitive_schema_tables
                )
                if is_unqualified_whole or is_schema_whole:
                    whole_label = f"{col.table}.{col.name}" if col.table else col.name
                    result.problems.append(
                        f"引用的表含 identifier / pii / secret 级别的列，禁止整行引用 `{whole_label}`，"
                        "请显式列出需要的非敏感字段"
                    )
                    break
    if blocked and any(
        str(j.args.get("method") or j.args.get("kind") or "").upper() == "NATURAL"
        for j in tree.find_all(exp.Join)
    ):
        result.problems.append("引用的表含 identifier / pii / secret 级别的列，不能使用 NATURAL JOIN")
    datasources = {t.datasource_code for t in referenced.values()}
    if len(datasources) > 1 or None in datasources:
        result.problems.append("固定查询引用的表必须属于同一个数据源")
    missing_schema = sorted(t.table_name for t in referenced.values() if not t.schema)
    if missing_schema:
        result.problems.append(f"表 {'、'.join(missing_schema)} 缺少 schema 信息，无法生成全限定名")
    if result.problems:
        return result

    for ref, tbl in pairs:
        if not ref.alias and ((not ref.db and not ref.catalog) or ref.name.lower() != tbl.table_name.lower()):
            ref.set("alias", exp.TableAlias(this=exp.to_identifier(ref.name, quoted=True)))
        # 两段式方言（如 PostgreSQL/MySQL/SQLite/ClickHouse）即使元数据含 catalog 也不生成三段全限定名
        eff_cat = None if eff_dialect in _TWO_PART_DIALECTS else (tbl.catalog or eff_default_catalog)
        if eff_cat:
            ref.set("catalog", exp.to_identifier(eff_cat, quoted=True))
        else:
            ref.set("catalog", None)
        ref.set("db", exp.to_identifier(tbl.schema, quoted=True))
        ref.set("this", exp.to_identifier(tbl.table_name, quoted=True))
    result.explain_sql = "EXPLAIN " + tree.sql(dialect=sqlglot_dialect)
    result.datasource_code = next(iter(datasources))
    result.asset_ids = sorted(referenced)
    return result
