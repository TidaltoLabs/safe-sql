"""SELECT 投影物理列提取与条件性隐藏物理列安全注入原语。

本模块保留仓外 `agent-plugins/docs/integration.md` 约定的公开契约：
`extract_select_physical_columns`、`HiddenColumnSpec`、`HiddenColumnInjectionResult` 与
`inject_hidden_select_columns`，并合并重复的浅 DFS 遍历逻辑。
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, get_args

from ._ast_utils import normalize_sqlglot_dialect, parse_single_sql, require_sqlglot
from .forbidden_functions import is_dynamic_column_node

# `HiddenColumnSkipReason` 为 `typing.Literal` 类型别名，可通过 `typing.get_args(HiddenColumnSkipReason)` 反射全部合法值
# （请勿当作 `Enum` 迭代）。配套运行时集合常量为 `HIDDEN_COLUMN_SKIP_REASONS`（`frozenset[str]`）。
HiddenColumnSkipReason = Literal[
    "EMPTY_INPUT",
    "NO_USABLE_COLUMNS",
    "PARSE_FAILED",
    "NOT_PLAIN_SELECT",
    "UNSUPPORTED_SELECT_CLAUSE",
    "NO_FROM",
    "NON_TABLE_FROM",
    "DRIVER_TABLE_MISMATCH",
    "UNSAFE_JOIN",
    "EMPTY_PROJECTION",
    "SELECTS_STAR",
    "HAS_AGG_OR_WINDOW",
    "ALREADY_SATISFIED_OR_UNAVAILABLE",
    "REPARSE_VALIDATION_FAILED",
]

HIDDEN_COLUMN_SKIP_REASONS: frozenset[str] = frozenset(get_args(HiddenColumnSkipReason))
"""隐藏列注入跳过原因码集合常量（由 `HiddenColumnSkipReason` 经 `typing.get_args` 派生）。"""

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


def _iter_shallow_nodes(root: Any, exp: Any) -> Iterator[Any]:
    """在当前表达式子树内执行浅 DFS，严禁穿透 `exp.Subquery` 或内嵌子 `exp.Select` 边界。"""
    stack: list[Any] = [root]
    while stack:
        cur = stack.pop()
        if cur is None:
            continue
        if isinstance(cur, exp.Subquery) or (isinstance(cur, exp.Select) and cur is not root):
            continue
        yield cur
        args = getattr(cur, "args", None)
        if not isinstance(args, dict):
            continue
        for child in args.values():
            if isinstance(child, list):
                for elem in child:
                    if hasattr(elem, "args"):
                        stack.append(elem)
            elif hasattr(child, "args"):
                stack.append(child)


def _unwrap_projection_to_column_and_table(node: Any, exp: Any) -> tuple[str, str]:
    """将 SELECT 投影项解包为 `(小写物理列名, 小写表限定符)`；非纯列投影返回 `("", "")`。"""
    cur = node.this if isinstance(node, exp.Alias) else node
    while isinstance(cur, (exp.Paren, exp.Cast, exp.TryCast)):
        cur = cur.this
    if isinstance(cur, exp.Column) and not isinstance(cur.this, exp.Star) and cur.name:
        col_low = str(cur.name).strip().lower()
        table_low = str(col_tbl).strip().lower() if (col_tbl := cur.table) else ""
        return col_low, table_low
    return "", ""


def is_star_projection(node: Any, exp: Any) -> bool:
    """判断单个投影项（含被括号或 Alias 包裹情形）是否包含 `*`、`t.*` 或 `COLUMNS(...)`（浅遍历不穿透子查询）。"""
    cur = node.this if isinstance(node, exp.Alias) else node
    while isinstance(cur, exp.Paren):
        cur = cur.this
    if isinstance(cur, exp.Star) or (isinstance(cur, exp.Column) and isinstance(cur.this, exp.Star)):
        return True
    return any(is_dynamic_column_node(item, exp) for item in _iter_shallow_nodes(cur, exp))


def _contains_agg_or_window_shallow(node: Any, exp: Any) -> bool:
    """在当前投影项子树内探测聚合或窗口函数，不穿透 `exp.Subquery` 或内嵌子 `SELECT`。"""
    for cur in _iter_shallow_nodes(node, exp):
        if isinstance(cur, (exp.AggFunc, exp.Window)):
            return True
        if isinstance(cur, exp.Anonymous) and str(cur.name or "").upper() in _EXTRA_AGG_FUNC_NAMES:
            return True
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

    _, exp = require_sqlglot()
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
    if any(is_star_projection(it, exp) for it in items):
        return _fallback(expected_count or len(items))

    return [_unwrap_projection_to_column_and_table(it, exp)[0] for it in items]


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
    skipped_reason: HiddenColumnSkipReason | None = None


def _resolve_join_safe_qualifier(
    from_table: Any,
    joins: Sequence[Any],
    exp: Any,
) -> tuple[Any | None, HiddenColumnSkipReason | None]:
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
        elif j_name_low == driver_name_low or j_alias_low == driver_name_low:
            # 无显式别名时使用驱动表裸表名作限定符，必须拦截自连接及撞名 JOIN 别名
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

    _, exp = require_sqlglot()
    sqlglot_dialect = normalize_sqlglot_dialect(dialect)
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
    if any(is_star_projection(it, exp) for it in items):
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
