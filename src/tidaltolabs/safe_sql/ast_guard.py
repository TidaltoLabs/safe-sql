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

DEFAULT_CATALOG = "lakehouse"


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


def table_references(tree: Any) -> list[Any]:
    """提取 SQL AST 中的真实表引用（仅排除匿名 CTE 同名引用；表函数或无名表 fail-closed 拒收）。"""
    _, exp = _require_sqlglot()
    cte_names = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
    refs: list[Any] = []
    for t in tree.find_all(exp.Table):
        if not t.name or not isinstance(t.this, exp.Identifier):
            raise ValueError("不支持表函数或无名表引用（如 FILES(...)），只能直接引用资产表")
        if not t.db and not t.catalog and t.name.lower() in cte_names:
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


def selects_star(tree: Any) -> bool:
    """判断任意 SELECT 投影列中是否包含 `*` 或 `alias.*`（忽略 `COUNT(*)` 聚合函数内参数）。"""
    _, exp = _require_sqlglot()
    for sel in tree.find_all(exp.Select):
        for item in sel.expressions:
            if isinstance(item, exp.Star) or (isinstance(item, exp.Column) and isinstance(item.this, exp.Star)):
                return True
    return False


def _match_tables(ref: Any, tables: Sequence[SpaceTable], default_catalog: str) -> list[SpaceTable]:
    name = str(ref.name).lower()
    db = str(ref.db).lower() if ref.db else None
    catalog = str(ref.catalog).lower() if ref.catalog else None
    hits: list[SpaceTable] = []
    for t in tables:
        if name not in (t.table_name.lower(), t.asset_code.lower()):
            continue
        if db is not None and (t.schema is None or t.schema.lower() != db):
            continue
        if catalog is not None and (t.catalog or default_catalog).lower() != catalog:
            continue
        hits.append(t)
    return hits


def check_query_static(
    sql_template: Any,
    params_schema: Any,
    tables: Sequence[SpaceTable],
    *,
    dialect: str = "starrocks",
    default_catalog: str = DEFAULT_CATALOG,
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

    result = QueryStaticResult(example_sql=example_sql)
    try:
        tree = parse_single_sql(example_sql, dialect=dialect)
    except Exception as e:
        result.problems.append(f"SQL 无法解析：{_first_line(e)}")
        return result
    if not isinstance(tree, exp.Query):
        result.problems.append(f"固定查询只能是查询（SELECT / WITH），当前是 {tree.key.upper()}")
        return result
    dml = (exp.Insert, exp.Update, exp.Delete, exp.Merge, exp.Create, exp.Drop, exp.Alter, exp.Command, exp.Into)
    if any(True for _ in tree.find_all(*dml)):
        result.problems.append("固定查询含写操作、DDL 或 INTO 子句")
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
        hits = _match_tables(ref, tables, default_catalog)
        if not hits:
            result.problems.append(f"引用了不在本空间内的表 {label}")
        elif len(hits) > 1:
            names = "、".join(f"{h.schema}.{h.table_name}" for h in hits)
            result.problems.append(f"表引用 {label} 有歧义（匹配到 {names}），请写成 库名.表名")
        else:
            pairs.append((ref, hits[0]))
    if result.problems:
        return result

    referenced: dict[int, SpaceTable] = {t.asset_id: t for _, t in pairs}
    blocked: set[str] = set()
    for t in referenced.values():
        blocked |= set(t.blocked_columns)
    bad = sorted(used_columns(tree) & blocked)
    if bad:
        result.problems.append(
            f"引用了 identifier / pii / secret 级别的列 {'、'.join(bad)}：身份由服务端注入，固定查询不得引用这些列"
        )
    if blocked and selects_star(tree):
        result.problems.append("引用的表含 identifier / pii / secret 级别的列，不能 SELECT *，请列出需要的字段")
    datasources = {t.datasource_code for t in referenced.values()}
    if len(datasources) > 1 or None in datasources:
        result.problems.append("固定查询引用的表必须属于同一个数据源")
    missing_schema = sorted(t.table_name for t in referenced.values() if not t.schema)
    if missing_schema:
        result.problems.append(f"表 {'、'.join(missing_schema)} 缺少 schema 信息，无法生成全限定名")
    if result.problems:
        return result

    for ref, tbl in pairs:
        if not ref.alias:
            ref.set("alias", exp.TableAlias(this=exp.to_identifier(ref.name, quoted=True)))
        ref.set("catalog", exp.to_identifier(tbl.catalog or default_catalog, quoted=True))
        ref.set("db", exp.to_identifier(tbl.schema, quoted=True))
        ref.set("this", exp.to_identifier(tbl.table_name, quoted=True))
    result.explain_sql = "EXPLAIN " + tree.sql(dialect=dialect)
    result.datasource_code = next(iter(datasources))
    result.asset_ids = sorted(referenced)
    return result
