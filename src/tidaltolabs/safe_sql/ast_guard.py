"""基于 sqlglot AST 的 SQL 固定查询静态沙箱检查。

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


def _normalize_sqlglot_dialect(dialect: str) -> str:
    eff = (dialect or "starrocks").strip().lower()
    return "postgres" if eff == "postgresql" else eff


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
        table_low = str(cur.table or "").strip().lower()
        return col_low, table_low
    return "", ""


def _unwrap_projection_to_physical_column(node: Any, exp: Any) -> str:
    """将 SELECT 投影项安全解包（Alias/Paren/Cast/TryCast）为底层小写物理列名；非纯列投影返回空串。"""
    col_low, _ = _unwrap_projection_to_column_and_table(node, exp)
    return col_low


def _is_star_projection(node: Any, exp: Any) -> bool:
    """判断单个投影项（含被括号或 Alias 包裹情形）是否包含 `*` 或 `t.*` 展开。"""
    cur = node.this if isinstance(node, exp.Alias) else node
    while isinstance(cur, exp.Paren):
        cur = cur.this
    return isinstance(cur, exp.Star) or (isinstance(cur, exp.Column) and isinstance(cur.this, exp.Star))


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
    - 遇 `*` / `t.*` 或投影数与 `expected_count` 不一致时整句位置无法对齐，返回等长空串列表；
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
    sqlglot_dialect = _normalize_sqlglot_dialect(dialect)
    try:
        tree = parse_single_sql(raw_sql, dialect=sqlglot_dialect)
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
    - 强制剔除 `blocked_columns` 后再匹配 `available_columns`，绝不穿透 `C01` 敏感列保护；
    - 自动拒绝非单句 `SELECT`、CTE、`DISTINCT`/`GROUP BY`/`HAVING`/`QUALIFY`/窗口/`SELECT *`、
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
        tree = parse_single_sql(raw_sql, dialect=sqlglot_dialect)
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
        reparsed = parse_single_sql(candidate_sql, dialect=sqlglot_dialect)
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
