"""tidaltolabs-safe-sql v1.2.0rc1 专项单元测试。

覆盖：
1. `AllowedTableSpec[TMeta]` / `QueryStaticResult[TMeta]` 泛型元信息透传与不可哈希 `dict` 键语义；
2. `SafeSqlProfile` 零 `sqlglot` 导入、方言简称归一化及全部 12 个绑定方法与显式参数覆盖；
3. `render_literal` / `render_template` 在 `pg` / `PG` 方言下布尔值统一输出 `TRUE` / `FALSE`（P1 修复）；
4. `STATIC_CHECK_ERROR_CODES`（22 项）、`HIDDEN_COLUMN_SKIP_REASONS`（14 项）
   与 `StaticCheckIssue.details` 结构化准确性。
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any, get_args

import pytest

from tidaltolabs.safe_sql import (
    HIDDEN_COLUMN_SKIP_REASONS,
    STATIC_CHECK_ERROR_CODES,
    AllowedTableSpec,
    HiddenColumnSkipReason,
    HiddenColumnSpec,
    QueryStaticResult,
    SafeSqlProfile,
    StaticCheckErrorCode,
    StaticCheckIssue,
    check_query_static,
    dialect_lex_flags,
    extract_referenced_tables,
    extract_select_physical_columns,
    inject_hidden_select_columns,
    iter_sql_tokens,
    parse_single_sql,
    render_literal,
    render_template,
    scan_top_level_order_and_limit,
    strip_top_level_limit,
    strip_trailing_sql_comments,
)
from tidaltolabs.safe_sql.ast_guard import match_tables

EMPTY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [],
    "properties": {},
}

BOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["active"],
    "properties": {
        "active": {"type": "boolean", "description": "是否启用", "example": True},
    },
}


def test_allowed_table_spec_generic_meta_passthrough_and_hashability() -> None:
    """不可哈希 `dict` meta 可安全放入 `set`/`dict` 键、按表规格判等，且经校验原样透传。"""
    meta_a: dict[str, Any] = {"asset_id": 101, "owner": "analytics", "tags": ["core"]}
    meta_b: dict[str, Any] = {"asset_id": 202, "owner": "other"}
    spec_a: AllowedTableSpec[dict[str, Any]] = AllowedTableSpec(
        schema="mart",
        table="orders",
        catalog="lakehouse",
        columns=frozenset({"id", "amount"}),
        meta=meta_a,
    )
    spec_a_dup: AllowedTableSpec[dict[str, Any]] = AllowedTableSpec(
        schema="mart",
        table="orders",
        catalog="lakehouse",
        columns=frozenset({"id", "amount"}),
        meta=meta_b,
    )

    # compare=False, hash=False：即使 meta 为不可哈希 dict 也可作为 set / dict 键且语义按表规格判等
    assert spec_a == spec_a_dup
    assert hash(spec_a) == hash(spec_a_dup)
    bucket: set[AllowedTableSpec[dict[str, Any]]] = {spec_a, spec_a_dup}
    assert len(bucket) == 1

    # match_tables 与 check_query_static 均原样透传 spec 对象与 meta，meta 不参与 SQL 校验
    tree = parse_single_sql("SELECT id, amount FROM orders", dialect="starrocks")

    res: QueryStaticResult[dict[str, Any]] = check_query_static(
        "SELECT id, amount FROM orders",
        EMPTY_SCHEMA,
        [spec_a],
        dialect="starrocks",
        default_catalog="lakehouse",
    )
    assert res.ok, res.problems
    assert len(res.referenced_tables) == 1
    assert res.referenced_tables[0] is spec_a
    assert res.referenced_tables[0].meta is meta_a

    # match_tables 泛型穿透校验
    from sqlglot import exp

    table_node = next(tree.find_all(exp.Table))
    hits = match_tables(table_node, [spec_a], "lakehouse")
    assert len(hits) == 1 and hits[0] is spec_a


def test_safe_sql_profile_no_sqlglot_import() -> None:
    """独立子进程导入 `SafeSqlProfile` 并执行纯词法/模板方法时，严禁触发 `sqlglot` 导入。"""
    code = (
        "import sys; "
        "from tidaltolabs.safe_sql import SafeSqlProfile; "
        "p = SafeSqlProfile(dialect='pg'); "
        "assert p.dialect == 'postgres'; "
        "assert p.render_literal(True, 'boolean') == 'TRUE'; "
        "assert p.dialect_lex_flags().dollar_quote is True; "
        "assert ''.join(t.text for t in p.iter_sql_tokens('SELECT 1')) == 'SELECT 1'; "
        "assert p.strip_trailing_sql_comments('SELECT 1 -- c') == 'SELECT 1'; "
        "assert p.scan_top_level_order_and_limit('SELECT 1 LIMIT 5').limit_count == 5; "
        "assert p.strip_top_level_limit('SELECT 1 LIMIT 5') == 'SELECT 1'; "
        "assert 'sqlglot' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stderr={proc.stderr!r}, stdout={proc.stdout!r}"


def test_safe_sql_profile_all_12_methods_and_overrides() -> None:
    """验证 `SafeSqlProfile` 方言归一化、全部 12 个绑定方法与显式参数覆盖优先级。"""
    sr_profile = SafeSqlProfile(
        dialect="SR",
        default_catalog="lakehouse",
        require_schema=True,
        extra_forbidden_functions=frozenset({"custom_danger"}),
    )
    assert sr_profile.dialect == "starrocks"
    assert sr_profile.default_catalog == "lakehouse"
    assert sr_profile.require_schema is True
    assert sr_profile.extra_forbidden_functions == frozenset({"custom_danger"})

    # 允许通过非 frozenset 传入并在 __post_init__ 归一为 frozenset
    pg_profile = SafeSqlProfile(dialect="pg", extra_forbidden_functions={"foo"})  # type: ignore[arg-type]
    assert pg_profile.dialect == "postgres"
    assert isinstance(pg_profile.extra_forbidden_functions, frozenset)

    # 1. parse_single_sql
    parsed = sr_profile.parse_single_sql("SELECT `id` FROM t")
    assert parsed.sql(dialect="starrocks") == parse_single_sql("SELECT `id` FROM t", dialect="starrocks").sql(
        dialect="starrocks"
    )
    pg_parsed = sr_profile.parse_single_sql("SELECT $$hi$$", dialect="pg")
    assert pg_parsed.sql(dialect="postgres") == parse_single_sql("SELECT $$hi$$", dialect="postgres").sql(
        dialect="postgres"
    )

    # 2. extract_referenced_tables（含显式 default_catalog=None 覆盖 Profile 默认值）
    assert sr_profile.extract_referenced_tables("SELECT id FROM dws.orders") == extract_referenced_tables(
        "SELECT id FROM dws.orders",
        dialect="starrocks",
        default_catalog="lakehouse",
    )
    assert sr_profile.extract_referenced_tables("SELECT id FROM dws.orders", default_catalog=None) == ("dws.orders",)

    # 3. check_query_static（含 require_schema 与 extra_forbidden_functions 覆盖）
    no_schema_tbl = AllowedTableSpec(schema=None, table="orders", columns=frozenset({"id"}), meta="m1")
    res_req = sr_profile.check_query_static("SELECT id FROM orders", EMPTY_SCHEMA, [no_schema_tbl])
    assert "MISSING_TABLE_SCHEMA" in res_req.error_codes
    res_override_cat = sr_profile.check_query_static(
        "SELECT id FROM orders",
        EMPTY_SCHEMA,
        [no_schema_tbl],
        default_catalog=None,
        require_schema=False,
    )
    assert res_override_cat.ok, res_override_cat.problems
    assert res_override_cat.referenced_tables[0] is no_schema_tbl

    ok_tbl = AllowedTableSpec(schema="dws", table="orders", columns=frozenset({"id"}))
    res_extra = sr_profile.check_query_static("SELECT custom_danger(id) FROM dws.orders", EMPTY_SCHEMA, [ok_tbl])
    assert res_extra.error_codes == ["FORBIDDEN_FUNCTION"]
    assert res_extra.issues[0].details == {"functions": ["custom_danger"]}
    res_clear_extra = sr_profile.check_query_static(
        "SELECT custom_danger(id) FROM dws.orders",
        EMPTY_SCHEMA,
        [ok_tbl],
        extra_forbidden_functions=(),
    )
    assert res_clear_extra.ok, res_clear_extra.problems

    # 4. extract_select_physical_columns
    assert sr_profile.extract_select_physical_columns("SELECT `a` AS x, b FROM t") == extract_select_physical_columns(
        "SELECT `a` AS x, b FROM t", dialect="starrocks"
    )

    # 5. inject_hidden_select_columns
    specs = [HiddenColumnSpec(alias="_hid", candidate_columns=("org_id",))]
    assert sr_profile.inject_hidden_select_columns(
        "SELECT id FROM orders",
        available_columns={"id", "org_id"},
        specs=specs,
    ) == inject_hidden_select_columns(
        "SELECT id FROM orders",
        available_columns={"id", "org_id"},
        specs=specs,
        dialect="starrocks",
    )

    # 6. render_literal 与 7. render_template（及 dialect 覆盖）
    assert sr_profile.render_literal(True, "boolean") == render_literal(True, "boolean", dialect="starrocks") == "1"
    assert sr_profile.render_literal(True, "boolean", dialect="pg") == "TRUE"
    assert pg_profile.render_literal(False, "boolean") == "FALSE"
    assert pg_profile.render_template("SELECT #{active} FROM t", BOOL_SCHEMA, {"active": True}) == (
        "SELECT TRUE FROM t"
    )
    assert pg_profile.render_template(
        "SELECT #{active} FROM t",
        BOOL_SCHEMA,
        {"active": True},
        dialect="mysql",
    ) == "SELECT 1 FROM t"

    # 8. dialect_lex_flags 与显式覆写
    assert sr_profile.dialect_lex_flags() == dialect_lex_flags("starrocks")
    assert sr_profile.dialect_lex_flags(dialect="pg") == dialect_lex_flags("postgres")

    # 9. iter_sql_tokens
    sql_sample = "SELECT 'a\\';b' # c"
    assert list(sr_profile.iter_sql_tokens(sql_sample)) == list(iter_sql_tokens(sql_sample, dialect="starrocks"))
    assert list(sr_profile.iter_sql_tokens("SELECT $$a$$", dialect="pg")) == list(
        iter_sql_tokens("SELECT $$a$$", dialect="postgres")
    )

    # 10. strip_trailing_sql_comments
    assert sr_profile.strip_trailing_sql_comments("SELECT 1 # note") == strip_trailing_sql_comments(
        "SELECT 1 # note", dialect="starrocks"
    )
    assert sr_profile.strip_trailing_sql_comments("SELECT 1 # note", dialect="pg") == "SELECT 1 # note"

    # 11. scan_top_level_order_and_limit
    assert sr_profile.scan_top_level_order_and_limit("SELECT 1 LIMIT 3 # tail") == scan_top_level_order_and_limit(
        "SELECT 1 LIMIT 3 # tail", dialect="starrocks"
    )

    # 12. strip_top_level_limit
    assert sr_profile.strip_top_level_limit("SELECT 1 LIMIT 3 # tail") == strip_top_level_limit(
        "SELECT 1 LIMIT 3 # tail", dialect="starrocks"
    )


@pytest.mark.parametrize("dialect", ["pg", "PG", " pg ", "postgres", "postgresql"])
def test_pg_boolean_rendering_consistency(dialect: str) -> None:
    """修复 P1：`pg` 别名下 render_literal、render_template 与 check_query_static 均输出 TRUE/FALSE。"""
    assert render_literal(True, "boolean", dialect=dialect) == "TRUE"
    assert render_literal(False, "boolean", dialect=dialect) == "FALSE"
    rendered = render_template(
        "SELECT id FROM public.users WHERE active = #{active}",
        BOOL_SCHEMA,
        {"active": True},
        dialect=dialect,
    )
    assert rendered == "SELECT id FROM public.users WHERE active = TRUE"
    rendered_false = render_template(
        "SELECT id FROM public.users WHERE active = #{active}",
        BOOL_SCHEMA,
        {"active": False},
        dialect=dialect,
    )
    assert rendered_false == "SELECT id FROM public.users WHERE active = FALSE"

    users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "active"}))
    res = check_query_static(
        "SELECT id FROM public.users WHERE active = #{active}",
        BOOL_SCHEMA,
        [users],
        dialect=dialect,
    )
    assert res.ok, res.problems
    assert res.example_sql == rendered


def test_error_codes_and_skip_reasons_contract_and_details() -> None:
    """验证全部 22 个稳定错误码、14 个跳过原因码公开契约与 `StaticCheckIssue.details` 结构化填充。"""
    assert len(STATIC_CHECK_ERROR_CODES) == 22
    assert STATIC_CHECK_ERROR_CODES == frozenset(get_args(StaticCheckErrorCode))
    assert len(HIDDEN_COLUMN_SKIP_REASONS) == 14
    assert HIDDEN_COLUMN_SKIP_REASONS == frozenset(get_args(HiddenColumnSkipReason))

    # 两参构造保持 100% 向后兼容
    legacy_issue = StaticCheckIssue("TABLE_NOT_ALLOWED", "表不可用")
    assert legacy_issue.code == "TABLE_NOT_ALLOWED"
    assert legacy_issue.message == "表不可用"
    assert legacy_issue.details == {}

    users = AllowedTableSpec(
        schema="public",
        table="users",
        columns=frozenset({"id", "name"}),
        blocked_columns=frozenset({"secret"}),
    )
    users_dup_a = AllowedTableSpec(schema="a", table="dup")
    users_dup_b = AllowedTableSpec(schema="b", table="dup")
    no_schema = AllowedTableSpec(schema=None, table="raw_tbl")

    cases: list[tuple[str, dict[str, Any], list[AllowedTableSpec[Any]], str, dict[str, Any], str]] = [
        (
            "SELECT id FROM ghost_tbl",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"tables": ["ghost_tbl"]},
            "TABLE_NOT_ALLOWED",
        ),
        (
            "SELECT id FROM dup",
            EMPTY_SCHEMA,
            [users_dup_a, users_dup_b],
            "postgres",
            {"tables": ["dup"], "candidates": ["a.dup", "b.dup"]},
            "AMBIGUOUS_TABLE_REFERENCE",
        ),
        (
            "SELECT secret FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"columns": ["secret"]},
            "BLOCKED_COLUMN",
        ),
        (
            "SELECT email FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"columns": ["email"]},
            "COLUMN_NOT_ALLOWED",
        ),
        (
            "SELECT sleep(1) FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "mysql",
            {"functions": ["sleep"]},
            "FORBIDDEN_FUNCTION",
        ),
        (
            "SELECT @@datadir FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "mysql",
            {"variables": ["@@datadir"]},
            "SYSTEM_VARIABLE_FORBIDDEN",
        ),
        (
            "SELECT u.id FROM public.users u JOIN public.users u ON true",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"aliases": ["u"]},
            "DUPLICATE_TABLE_ALIAS",
        ),
        (
            "SELECT users FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"columns": ["users"]},
            "WHOLE_ROW_REFERENCE_FORBIDDEN",
        ),
        (
            "DELETE FROM public.users",
            EMPTY_SCHEMA,
            [users],
            "postgres",
            {"statement": "DELETE"},
            "NON_QUERY_STATEMENT",
        ),
        (
            "SELECT id FROM raw_tbl",
            EMPTY_SCHEMA,
            [no_schema],
            "starrocks",
            {"tables": ["raw_tbl"]},
            "MISSING_TABLE_SCHEMA",
        ),
    ]
    for sql, schema, tables, dialect, expected_details, expected_code in cases:
        res = check_query_static(sql, schema, tables, dialect=dialect, default_catalog="lakehouse")
        assert not res.ok
        assert set(res.error_codes) <= STATIC_CHECK_ERROR_CODES
        matched_issue = next((it for it in res.issues if it.code == expected_code), None)
        assert matched_issue is not None, (sql, res.error_codes)
        assert matched_issue.details == expected_details, (sql, matched_issue.details)

    # 覆盖 skipped_reason 落在公开全集内
    skip_res = inject_hidden_select_columns(
        "SELECT * FROM orders",
        available_columns={"id", "org_id"},
        specs=[HiddenColumnSpec(alias="_h", candidate_columns=("org_id",))],
    )
    assert skip_res.skipped_reason == "SELECTS_STAR"
    assert skip_res.skipped_reason in HIDDEN_COLUMN_SKIP_REASONS


def test_struct_dot_access_blocked_and_whitelist_and_issue_details_immutable() -> None:
    """v1.2.0-rc.3：结构体/嵌套列点号访问不得绕过 blocked_columns / columns 白名单，且 details 只读不可变。"""
    # 1. StaticCheckIssue.details 只读封装与入参隔离
    raw_details: dict[str, Any] = {"columns": ["secret"]}
    issue = StaticCheckIssue("BLOCKED_COLUMN", "禁用列", details=raw_details)
    raw_details["mutated"] = True
    assert "mutated" not in issue.details
    with pytest.raises(TypeError):
        issue.details["inject"] = "boom"  # type: ignore[index]

    # 2. 结构体访问：包含 blocked_columns={"ssn_struct", "u"} 与 columns={"id", "allowed_struct"}
    # 故意把表别名同名 "u" 放入 blocked_columns，验证绝不把表别名误判为禁用列名
    users = AllowedTableSpec(
        schema="public",
        table="users",
        columns=frozenset({"id", "allowed_struct"}),
        blocked_columns=frozenset({"ssn_struct", "u"}),
    )
    users_cat = AllowedTableSpec(
        catalog="cat",
        schema="public",
        table="users",
        columns=frozenset({"id", "allowed_struct"}),
        blocked_columns=frozenset({"ssn_struct"}),
    )
    users_blocked_only = AllowedTableSpec(
        schema="public",
        table="users",
        blocked_columns=frozenset({"ssn_struct", "u"}),
    )

    # 合法结构体访问必须放行（含无限定 2 段、表别名 3 段、嵌套 4 段与别名与 blocked 同名）
    for ok_sql, tbls, dialect in (
        ("SELECT allowed_struct.val FROM public.users", [users], "postgres"),
        ("SELECT u.allowed_struct.val FROM public.users u", [users], "postgres"),
        ("SELECT u.allowed_struct.nested.val FROM public.users u", [users], "starrocks"),
        ("SELECT public.users.allowed_struct.val FROM public.users", [users], "postgres"),
        ("SELECT u.id FROM public.users u", [users_blocked_only], "postgres"),
        ("SELECT u.allowed_struct.val FROM public.users u", [users_blocked_only], "postgres"),
    ):
        ok_res = check_query_static(ok_sql, EMPTY_SCHEMA, tbls, dialect=dialect)
        assert ok_res.ok, (ok_sql, ok_res.error_codes, ok_res.problems)

    # 违规结构体访问必须拦截：同时命中 BLOCKED_COLUMN 与 COLUMN_NOT_ALLOWED（根列名精准为 ssn_struct）
    for bad_sql, tbls, dialect in (
        ("SELECT ssn_struct.val FROM public.users", [users], "postgres"),
        ("SELECT u.ssn_struct.val FROM public.users u", [users], "postgres"),
        ("SELECT ssn_struct.nested.val FROM public.users", [users], "starrocks"),
        ("SELECT u.ssn_struct.nested.val FROM public.users u", [users], "starrocks"),
        ("SELECT public.users.ssn_struct.val FROM public.users", [users], "postgres"),
        ("SELECT cat.public.users.ssn_struct.val FROM cat.public.users", [users_cat], "starrocks"),
    ):
        bad_res = check_query_static(bad_sql, EMPTY_SCHEMA, tbls, dialect=dialect)
        assert not bad_res.ok, bad_sql
        assert "BLOCKED_COLUMN" in bad_res.error_codes, (bad_sql, bad_res.error_codes)
        assert "COLUMN_NOT_ALLOWED" in bad_res.error_codes, (bad_sql, bad_res.error_codes)
        blk_issue = next(it for it in bad_res.issues if it.code == "BLOCKED_COLUMN")
        wl_issue = next(it for it in bad_res.issues if it.code == "COLUMN_NOT_ALLOWED")
        assert blk_issue.details == {"columns": ["ssn_struct"]}, (bad_sql, blk_issue.details)
        assert wl_issue.details == {"columns": ["ssn_struct"]}, (bad_sql, wl_issue.details)

    # 仅设 blocked_columns（无 columns 白名单）时也必须精准拦截 ssn_struct.val 与 u.ssn_struct.val
    for bad_blk_sql in (
        "SELECT ssn_struct.val FROM public.users",
        "SELECT u.ssn_struct.val FROM public.users u",
        "SELECT u.ssn_struct.nested.val FROM public.users u",
        "SELECT public.users.ssn_struct.val FROM public.users",
    ):
        res_blk = check_query_static(bad_blk_sql, EMPTY_SCHEMA, [users_blocked_only], dialect="starrocks")
        assert res_blk.error_codes == ["BLOCKED_COLUMN"], (bad_blk_sql, res_blk.error_codes)
        assert res_blk.issues[0].details == {"columns": ["ssn_struct"]}

    # 仅设 columns 白名单时，非白名单结构体 secret_struct.val 必须按 COLUMN_NOT_ALLOWED 拦截
    res_secret = check_query_static(
        "SELECT secret_struct.val FROM public.users",
        EMPTY_SCHEMA,
        [users],
        dialect="duckdb",
    )
    assert res_secret.error_codes == ["COLUMN_NOT_ALLOWED"], res_secret.error_codes
    assert res_secret.issues[0].details == {"columns": ["secret_struct"]}

    # 3. EXISTS / COUNT 中 <struct>.* 通配符不得绕过 blocked_columns 与 columns 白名单，
    #    同时必须放行合法表级通配符 u.* / public.users.* / cat.public.users.* 与授权结构体通配符
    for ok_star_sql, tbls, dialect in (
        ("SELECT id FROM public.users WHERE EXISTS (SELECT u.* FROM public.users u)", [users], "postgres"),
        ("SELECT id FROM public.users WHERE EXISTS (SELECT public.users.* FROM public.users)", [users], "postgres"),
        (
            "SELECT id FROM cat.public.users WHERE EXISTS (SELECT cat.public.users.* FROM cat.public.users)",
            [users_cat],
            "starrocks",
        ),
        (
            "SELECT id FROM public.users WHERE EXISTS (SELECT u.allowed_struct.* FROM public.users u)",
            [users],
            "postgres",
        ),
        (
            "SELECT id FROM public.users WHERE EXISTS (SELECT allowed_struct.* FROM public.users)",
            [users],
            "duckdb",
        ),
    ):
        res_ok_star = check_query_static(ok_star_sql, EMPTY_SCHEMA, tbls, dialect=dialect)
        assert res_ok_star.ok, (ok_star_sql, res_ok_star.error_codes, res_ok_star.problems)

    for bad_star_sql, tbls, dialect in (
        (
            "SELECT id FROM public.users WHERE EXISTS (SELECT u.ssn_struct.* FROM public.users u)",
            [users],
            "postgres",
        ),
        (
            "SELECT id FROM public.users WHERE EXISTS (SELECT ssn_struct.* FROM public.users)",
            [users],
            "duckdb",
        ),
        (
            "SELECT id FROM public.users WHERE EXISTS (SELECT public.users.ssn_struct.* FROM public.users)",
            [users],
            "postgres",
        ),
        (
            "SELECT id FROM public.users u WHERE EXISTS (SELECT u.ssn_struct.nested.* FROM public.users u)",
            [users],
            "postgres",
        ),
        (
            "SELECT id FROM public.users u WHERE EXISTS "
            "(SELECT 1 FROM public.users UNION SELECT u.ssn_struct.* FROM public.users u)",
            [users],
            "postgres",
        ),
        (
            "SELECT COUNT(u.ssn_struct.*) FROM public.users u",
            [users],
            "postgres",
        ),
    ):
        res_bad_star = check_query_static(bad_star_sql, EMPTY_SCHEMA, tbls, dialect=dialect)
        assert "BLOCKED_COLUMN" in res_bad_star.error_codes, (bad_star_sql, res_bad_star.error_codes)
        assert "COLUMN_NOT_ALLOWED" in res_bad_star.error_codes, (bad_star_sql, res_bad_star.error_codes)
        blk_issue = next(it for it in res_bad_star.issues if it.code == "BLOCKED_COLUMN")
        wl_issue = next(it for it in res_bad_star.issues if it.code == "COLUMN_NOT_ALLOWED")
        assert blk_issue.details == {"columns": ["ssn_struct"]}, (bad_star_sql, blk_issue.details)
        assert wl_issue.details == {"columns": ["ssn_struct"]}, (bad_star_sql, wl_issue.details)
