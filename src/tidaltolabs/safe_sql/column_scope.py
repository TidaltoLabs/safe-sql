"""AST 表引用提取、CTE 可见性解析、重复表别名 fail-closed 与作用域感知列白名单校验。"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from ._ast_utils import AllowedTableSpec
from .projection_rewrite import is_star_projection


@dataclass(frozen=True, slots=True)
class _SourceInfo:
    """单个 FROM/JOIN 表源信息（物理表含 `spec`，CTE/派生表含推导输出列名集合或 `None`）。"""

    spec: AllowedTableSpec[Any] | None
    derived_columns: frozenset[str] | None


@dataclass(frozen=True, slots=True)
class _ScopeData:
    """单个 SELECT 直接 FROM/JOIN 作用域索引与重复别名统计。"""

    alias_map: dict[str, list[_SourceInfo]]
    schema_table_map: dict[tuple[str, str], list[_SourceInfo]]
    catalog_schema_table_map: dict[tuple[str, str, str], list[_SourceInfo]]
    sources: list[_SourceInfo]
    direct_duplicate_aliases: frozenset[str]
    ambiguous_bare_keys: frozenset[str]


def _iter_visible_cte_nodes(
    table_node: Any,
    exp: Any,
    *,
    include_recursive_self: bool = False,
) -> Iterator[Any]:
    """按词法作用域自内向外遍历 `table_node` 合法可见的 `exp.CTE` 节点。

    规则：
    1. 位于某查询体（非其 `with_` 子句内部）时，该查询同级 `WITH` 中所有 CTE 均可见；
    2. 位于某 `WITH` 的第 `idx` 个 CTE 内部时，仅允许引用前序 CTE `expressions[:idx]`；
    3. 当 `include_recursive_self=True` 且声明了 `WITH RECURSIVE`、引用位于任意 `UNION` 右侧递归分支时，
       额外产出当前 CTE 节点。
    """
    child: Any = table_node
    cur: Any = table_node.parent
    while cur is not None:
        with_node = cur.args.get("with_") if hasattr(cur, "args") else None
        if with_node is not None and child is not with_node and isinstance(with_node, exp.With):
            for cte in with_node.expressions:
                if cte.alias_or_name:
                    yield cte
        if isinstance(cur, exp.With) and isinstance(child, exp.CTE):
            exprs = list(cur.expressions)
            try:
                idx = exprs.index(child)
            except ValueError:
                idx = 0
            for prev_cte in reversed(exprs[:idx]):
                if prev_cte.alias_or_name:
                    yield prev_cte
            if include_recursive_self and cur.args.get("recursive") and child.alias_or_name:
                cte_body = child.this
                while isinstance(cte_body, (exp.Paren, exp.Subquery)):
                    cte_body = cte_body.this
                if isinstance(cte_body, exp.Union):
                    # sqlglot 对 A UNION ALL B UNION ALL C 构造成左结合树：
                    # 最左非 Union 叶子是锚点分支，其余右臂均属于可自引用的递归分支。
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
                            yield child
                            break
                        probe = probe.parent
        child = cur
        cur = cur.parent


def visible_ctes_for_table(table_node: Any, exp: Any) -> set[str]:
    """返回指定 Table 节点当前作用域内合法可见的小写 CTE 名称集合。"""
    return {
        cte.alias_or_name.lower()
        for cte in _iter_visible_cte_nodes(table_node, exp, include_recursive_self=True)
    }


def _resolve_visible_cte_node(table_node: Any, exp: Any) -> Any | None:
    """按词法作用域自内向外定位 `table_node` 引用的可见 `exp.CTE` 节点；未找到返回 `None`。"""
    target = str(table_node.name or "").strip().lower()
    if not target or table_node.db or table_node.catalog:
        return None
    for cte in _iter_visible_cte_nodes(table_node, exp, include_recursive_self=False):
        if cte.alias_or_name.lower() == target:
            return cte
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


def _leftmost_select_of_union(union_node: Any, exp: Any) -> Any | None:
    """获取 `UNION`/`INTERSECT`/`EXCEPT` 树最左侧分支的 `exp.Select`。"""
    cur = union_node.this
    while cur is not None:
        if isinstance(cur, (exp.Paren, exp.Subquery, exp.Union)):
            cur = cur.this
            continue
        if isinstance(cur, exp.Select):
            return cur
        return None
    return None


def _derive_query_output_columns(node: Any, exp: Any) -> frozenset[str] | None:
    """推导 `SELECT` 或 `UNION` 的输出列名集合；含 `*` / `COLUMNS(...)` 或匿名表达式时返回 `None`。"""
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
        if is_star_projection(item, exp):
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
        return None
    return frozenset(out)


def _derive_cte_columns(cte_node: Any, exp: Any, cache: dict[int, frozenset[str] | None]) -> frozenset[str] | None:
    """带记忆化的 `exp.CTE` 输出列名推导（优先取显式列清单，其次推导查询投影）。"""
    cid = id(cte_node)
    if cid in cache:
        return cache[cid]
    cache[cid] = None
    explicit = _extract_alias_columns(cte_node, exp)
    result = explicit if explicit is not None else _derive_query_output_columns(cte_node.this, exp)
    cache[cid] = result
    return result


def _unwrap_source_node(src_node: Any, exp: Any) -> Any:
    """剥离 FROM/JOIN 目标节点外层括号及 `LATERAL` 包裹。"""
    src = src_node
    while isinstance(src, exp.Paren):
        src = src.this
    if isinstance(src, exp.Lateral):
        src = src.this
        while isinstance(src, exp.Paren):
            src = src.this
    return src


def _collect_source_info(
    src_node: Any,
    ref_to_spec: dict[int, AllowedTableSpec[Any]],
    exp: Any,
    cte_cache: dict[int, frozenset[str] | None],
) -> tuple[Any, _SourceInfo] | None:
    """将单个 FROM/JOIN 目标节点统一解析为 `(解包后 AST 节点, _SourceInfo)`。"""
    src = _unwrap_source_node(src_node, exp)
    if isinstance(src, exp.Table):
        spec = ref_to_spec.get(id(src))
        if spec is not None:
            return src, _SourceInfo(spec=spec, derived_columns=None)
        cte_node = _resolve_visible_cte_node(src, exp)
        derived = _derive_cte_columns(cte_node, exp, cte_cache) if cte_node is not None else None
        return src, _SourceInfo(spec=None, derived_columns=derived)
    if isinstance(src, exp.Subquery):
        explicit = _extract_alias_columns(src, exp)
        derived = explicit if explicit is not None else _derive_query_output_columns(src.this, exp)
        return src, _SourceInfo(spec=None, derived_columns=derived)
    return None


def _register_table_index(
    spec: AllowedTableSpec[Any],
    name_low: str,
    info: _SourceInfo,
    default_catalog: str | None,
    schema_table_map: dict[tuple[str, str], list[_SourceInfo]],
    catalog_schema_table_map: dict[tuple[str, str, str], list[_SourceInfo]],
) -> None:
    """将物理表源按 `(schema, table)` 及可选 `(catalog, schema, table)` 写入索引。"""
    if not spec.schema:
        return
    schema_low = spec.schema.lower()
    names = {spec.table.lower()}
    if name_low:
        names.add(name_low)
    eff_cat = (spec.catalog or default_catalog or "").lower()
    for tbl_key in names:
        schema_table_map.setdefault((schema_low, tbl_key), []).append(info)
        if eff_cat:
            catalog_schema_table_map.setdefault((eff_cat, schema_low, tbl_key), []).append(info)


def _build_select_scope(
    sel: Any,
    ref_to_spec: dict[int, AllowedTableSpec[Any]],
    exp: Any,
    *,
    default_catalog: str | None = None,
    cte_cache: dict[int, frozenset[str] | None],
) -> _ScopeData:
    """提取单个 SELECT 的直接 FROM/JOIN 表源，构建索引并识别重复别名。"""
    alias_map: dict[str, list[_SourceInfo]] = {}
    schema_table_map: dict[tuple[str, str], list[_SourceInfo]] = {}
    catalog_schema_table_map: dict[tuple[str, str, str], list[_SourceInfo]] = {}
    sources: list[_SourceInfo] = []
    explicit_alias_keys: set[str] = set()
    has_derived_keys: set[str] = set()
    canonical_key_counts: dict[tuple[str, str], int] = {}

    containers = list(sel.args.get("joins") or ())
    if (from_node := sel.args.get("from_")) is not None:
        containers.insert(0, from_node)

    for container in containers:
        collected = _collect_source_info(container.this, ref_to_spec, exp, cte_cache)
        if collected is None:
            continue
        src, info = collected
        sources.append(info)
        alias = str(src.alias).lower() if src.alias else ""

        if isinstance(src, exp.Table):
            spec = info.spec
            name_low = str(src.name).lower() if src.name else ""
            key = alias or name_low
            if key:
                alias_map.setdefault(key, []).append(info)
                if alias:
                    explicit_alias_keys.add(key)
                if spec is None:
                    has_derived_keys.add(key)
                    canon = f"cte:{name_low}"
                else:
                    eff_cat = (spec.catalog or default_catalog or "").lower()
                    canon = f"tbl:{eff_cat}.{spec.schema.lower() if spec.schema else ''}.{spec.table.lower()}"
                canonical_key_counts[(key, canon)] = canonical_key_counts.get((key, canon), 0) + 1
            if spec is not None:
                _register_table_index(spec, name_low, info, default_catalog, schema_table_map, catalog_schema_table_map)
        elif alias:
            alias_map.setdefault(alias, []).append(info)
            explicit_alias_keys.add(alias)
            has_derived_keys.add(alias)

    direct_dups: set[str] = set()
    ambiguous_bare: set[str] = set()
    same_canon_dups = {k for (k, _), cnt in canonical_key_counts.items() if cnt > 1}
    for key, infos in alias_map.items():
        if len(infos) <= 1:
            continue
        if key in explicit_alias_keys or key in has_derived_keys or key in same_canon_dups:
            direct_dups.add(key)
        else:
            # 不同 schema/catalog 的同名物理表均未写显式别名：仅在出现单段限定 `key.col` 时判定歧义
            ambiguous_bare.add(key)

    return _ScopeData(
        alias_map=alias_map,
        schema_table_map=schema_table_map,
        catalog_schema_table_map=catalog_schema_table_map,
        sources=sources,
        direct_duplicate_aliases=frozenset(direct_dups),
        ambiguous_bare_keys=frozenset(ambiguous_bare),
    )


def _select_projection_aliases(sel: Any, exp: Any) -> set[str]:
    """提取单个 SELECT 投影列表中的所有显式别名（小写）。"""
    return {
        str(item.alias).strip().lower()
        for item in (sel.expressions or ())
        if isinstance(item, exp.Alias) and item.alias
    }


def _is_in_select_clause_shallow(node: Any, owner_select: Any, clauses: tuple[str, ...], exp: Any) -> bool:
    """判断节点是否位于指定 SELECT 的 `group`/`having`/`order` 子句内（不跨越内层 Subquery/Select）。"""
    targets = [t for key in clauses if (t := owner_select.args.get(key)) is not None]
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


def _is_in_union_order(col: Any, exp: Any) -> Any | None:
    """若列位于集合运算 `UNION` 顶层 `ORDER BY` 中（未跨越内层 Select），返回对应 `exp.Union`。"""
    child = col
    cur = col.parent
    while cur is not None:
        if isinstance(cur, exp.Select):
            return None
        if isinstance(cur, exp.Union):
            return cur if cur.args.get("order") is child else None
        child = cur
        cur = cur.parent
    return None


def _check_qualified_sources_allow(sources: Sequence[_SourceInfo], col_low: str) -> bool:
    """校验带表限定符列是否允许访问（多源同名混桶严格 fail-closed）。"""
    if not sources:
        return True
    # 重复别名或混桶时，只要存在任一受控物理表即拒绝静默放行
    if len(sources) > 1 and any(s.spec is not None and s.spec.columns for s in sources):
        return False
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

    已知静态分析边界：当受控物理表（声明非空 `columns`）与未设列白名单的普通物理表
    （`columns` 为空）混查时，由于缺乏完整表 Schema 元数据，无限定符列按现策略放行。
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


@dataclass(frozen=True, slots=True)
class ColumnScopeAnalysis:
    """作用域感知列校验完整结果（包含重复别名、越权列与解析出的物理根列名）。"""

    duplicate_aliases: list[str]
    disallowed_columns: list[str]
    root_columns: list[str]


def _check_unqualified_col(
    col: Any,
    ancestors: Sequence[Any],
    col_name: str,
    *,
    get_scope: Callable[[Any], _ScopeData],
    exp: Any,
    disallowed: set[str],
    allow_projection_alias: bool,
) -> None:
    """按无限定列规则校验普通列或未能解析为表限定的结构体根列名。"""
    if not ancestors:
        union_node = _is_in_union_order(col, exp)
        if union_node is not None:
            left_sel = _leftmost_select_of_union(union_node, exp)
            if left_sel is not None:
                if allow_projection_alias and col_name in _select_projection_aliases(left_sel, exp):
                    return
                if not _check_unqualified_sources_allow(get_scope(left_sel).sources, col_name):
                    disallowed.add(col_name)
        return

    if allow_projection_alias:
        owner_sel = ancestors[0]
        if _is_in_select_clause_shallow(col, owner_sel, ("group", "having", "order"), exp):
            if col_name in _select_projection_aliases(owner_sel, exp):
                return

    visible_sources: list[_SourceInfo] = []
    for sel in ancestors:
        visible_sources.extend(get_scope(sel).sources)
    if not _check_unqualified_sources_allow(visible_sources, col_name):
        disallowed.add(col_name)


def analyze_column_scope_detailed(
    tree: Any,
    pairs: Sequence[tuple[Any, AllowedTableSpec[Any]]],
    exp: Any,
    *,
    default_catalog: str | None = None,
    skip_col_ids: Collection[int] = (),
) -> ColumnScopeAnalysis:
    """执行重复表别名 fail-closed 检查、作用域感知列白名单校验，并收集解析出的物理根列名。

    返回值：`ColumnScopeAnalysis(duplicate_aliases, disallowed_columns, root_columns)`（均已去重排序）。
    """
    ref_to_spec: dict[int, AllowedTableSpec[Any]] = {id(ref): spec for ref, spec in pairs}
    cte_cache: dict[int, frozenset[str] | None] = {}
    scope_cache: dict[int, _ScopeData] = {}
    duplicate_aliases: set[str] = set()

    def _get_scope(sel: Any) -> _ScopeData:
        sid = id(sel)
        if sid not in scope_cache:
            scope_cache[sid] = _build_select_scope(
                sel,
                ref_to_spec,
                exp,
                default_catalog=default_catalog,
                cte_cache=cte_cache,
            )
        return scope_cache[sid]

    # 1. 无条件扫描全部 SELECT 作用域，静态拦截重复显式别名 / 物理表与 CTE/派生表撞名 / 同表无别名自连接
    for sel in tree.find_all(exp.Select):
        duplicate_aliases.update(_get_scope(sel).direct_duplicate_aliases)

    check_columns = any(spec.columns for _, spec in pairs)
    skip_ids = set(skip_col_ids)
    using_col_ids: set[int] = set()
    disallowed: set[str] = set()
    root_columns: set[str] = set()

    # 3. 检查 JOIN ... USING (...) 列
    if check_columns:
        for join in tree.find_all(exp.Join):
            using_cols = list(join.args.get("using") or ())
            if not using_cols:
                continue
            using_col_ids.update(id(ucol) for ucol in using_cols)
            owner_sel = join.parent if isinstance(join.parent, exp.Select) else None
            left_sources: list[_SourceInfo] = []
            if owner_sel is not None:
                left_nodes = [n.this for n in ([owner_sel.args["from_"]] if owner_sel.args.get("from_") else [])]
                for prev_join in owner_sel.args.get("joins") or ():
                    if prev_join is join:
                        break
                    left_nodes.append(prev_join.this)
                left_sources = [c[1] for n in left_nodes if (c := _collect_source_info(n, ref_to_spec, exp, cte_cache))]
            right_collected = _collect_source_info(join.this, ref_to_spec, exp, cte_cache)
            right_info = right_collected[1] if right_collected is not None else None
            for ucol in using_cols:
                uname = str(getattr(ucol, "name", "") or "").strip().lower()
                if not uname:
                    continue
                if (right_info is not None and not _check_unqualified_sources_allow([right_info], uname)) or (
                    left_sources and not _check_unqualified_sources_allow(left_sources, uname)
                ):
                    disallowed.add(uname)

    # 3. 遍历全部列引用：检测单段裸表名歧义，并在启用 columns 白名单时执行作用域校验
    for col in tree.find_all(exp.Column):
        if id(col) in skip_ids or id(col) in using_col_ids:
            continue
        is_star = isinstance(col.this, exp.Star)
        col_table_low = str(col.table or "").strip().lower()
        # 仅跳过无限定 `*`；带限定符的 `<struct>.*` 仍须走作用域解析防 EXISTS/COUNT 绕过
        if is_star and not col_table_low:
            continue
        col_low = str(col.name or "").strip().lower()
        if not is_star and not col_low:
            continue

        ancestors = _ancestor_selects(col, exp)
        col_db_low = str(col.db or "").strip().lower()
        col_cat_low = str(col.catalog or "").strip().lower()

        if col_table_low:
            resolved: list[_SourceInfo] | None = None
            target_col = col_low
            is_unqualified_root = False
            exact_table_match = False
            if col_cat_low and col_db_low:
                # 4 段限定：先精确匹配 (catalog, schema, table)，未命中时按结构体路径依次回退 (schema, table) 与表别名
                for sel in ancestors:
                    hits = _get_scope(sel).catalog_schema_table_map.get((col_cat_low, col_db_low, col_table_low))
                    if hits:
                        resolved = hits
                        exact_table_match = True
                        break
                if resolved is None:
                    for sel in ancestors:
                        hits = _get_scope(sel).schema_table_map.get((col_cat_low, col_db_low))
                        if hits:
                            resolved = hits
                            target_col = col_table_low
                            break
                if resolved is None:
                    for sel in ancestors:
                        scope = _get_scope(sel)
                        if col_cat_low in scope.ambiguous_bare_keys:
                            duplicate_aliases.add(col_cat_low)
                        hits = scope.alias_map.get(col_cat_low)
                        if hits:
                            resolved = hits
                            target_col = col_db_low
                            break
                if resolved is None:
                    target_col = col_cat_low
                    is_unqualified_root = True
            elif col_db_low:
                # 3 段限定：先精确匹配 (schema, table)，未命中时回退至 alias.struct.field 或无限定多层结构体访问
                for sel in ancestors:
                    hits = _get_scope(sel).schema_table_map.get((col_db_low, col_table_low))
                    if hits:
                        resolved = hits
                        exact_table_match = True
                        break
                if resolved is None:
                    for sel in ancestors:
                        scope = _get_scope(sel)
                        if col_db_low in scope.ambiguous_bare_keys:
                            duplicate_aliases.add(col_db_low)
                        hits = scope.alias_map.get(col_db_low)
                        if hits:
                            resolved = hits
                            target_col = col_table_low
                            break
                if resolved is None:
                    target_col = col_db_low
                    is_unqualified_root = True
            else:
                # 2 段限定：先查表别名/裸表名；所有祖先均未命中时视作无限定结构体根列名（fail-closed）
                for sel in ancestors:
                    scope = _get_scope(sel)
                    if col_table_low in scope.ambiguous_bare_keys:
                        duplicate_aliases.add(col_table_low)
                    hits = scope.alias_map.get(col_table_low)
                    if hits:
                        resolved = hits
                        exact_table_match = True
                        break
                if resolved is None:
                    target_col = col_table_low
                    is_unqualified_root = True

            # 表级限定通配符（u.* / public.users.* / cat.public.users.*）不视为结构体根列名
            if is_star and exact_table_match:
                continue

            root_columns.add(target_col)
            if check_columns:
                if is_unqualified_root:
                    _check_unqualified_col(
                        col,
                        ancestors,
                        target_col,
                        get_scope=_get_scope,
                        exp=exp,
                        disallowed=disallowed,
                        allow_projection_alias=False,
                    )
                elif resolved is not None and not _check_qualified_sources_allow(resolved, target_col):
                    disallowed.add(target_col)
            continue

        root_columns.add(col_low)
        if not check_columns:
            continue

        _check_unqualified_col(
            col,
            ancestors,
            col_low,
            get_scope=_get_scope,
            exp=exp,
            disallowed=disallowed,
            allow_projection_alias=True,
        )

    return ColumnScopeAnalysis(
        duplicate_aliases=sorted(duplicate_aliases),
        disallowed_columns=sorted(disallowed),
        root_columns=sorted(root_columns),
    )


def analyze_column_scope(
    tree: Any,
    pairs: Sequence[tuple[Any, AllowedTableSpec[Any]]],
    exp: Any,
    *,
    default_catalog: str | None = None,
    skip_col_ids: Collection[int] = (),
) -> tuple[list[str], list[str]]:
    """执行重复表别名 fail-closed 检查与作用域感知列白名单校验（兼容旧二元组返回签名）。

    返回值：`(duplicate_aliases, disallowed_columns)`（均已去重排序）。
    """
    analysis = analyze_column_scope_detailed(
        tree,
        pairs,
        exp,
        default_catalog=default_catalog,
        skip_col_ids=skip_col_ids,
    )
    return analysis.duplicate_aliases, analysis.disallowed_columns
