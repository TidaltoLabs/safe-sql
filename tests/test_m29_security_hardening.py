"""M29c safe-sql 安全加固、作用域列白名单、方言字面量与中性化文案回归测试。"""

from __future__ import annotations

import pytest

from tidaltolabs.safe_sql import (
    FORBIDDEN_FUNCTION_PREFIXES,
    FORBIDDEN_FUNCTIONS,
    INT64_MAX,
    INT64_MIN,
    AllowedTableSpec,
    StaticCheckIssue,
    check_query_static,
    forbidden_function_calls,
    parse_single_sql,
    render_literal,
    render_template,
    selects_star,
    validate_params_schema,
    validate_template,
)

EMPTY_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {},
    "required": [],
    "additionalProperties": False,
}


def test_pg_duckdb_whole_row_alias_collision_and_three_part_bypass_blocked() -> None:
    """封堵 1：PG/DuckDB 别名碰撞、3 段整行引用、EXISTS 内部整行及 columns 白名单整行绕过。"""
    users_blocked = AllowedTableSpec(
        schema="public",
        table="users",
        catalog="main_cat",
        blocked_columns=frozenset({"ssn"}),
    )
    other_tbl = AllowedTableSpec(schema="public", table="other", catalog="main_cat")
    users_whitelist_only = AllowedTableSpec(
        schema="public",
        table="users",
        columns=frozenset({"id", "name"}),
    )

    for dialect in ("postgres", "postgresql", "duckdb"):
        # 别名 `public` 碰撞企图绕过 `public.users` 整行拦截
        res_collision = check_query_static(
            "SELECT row_to_json(public.users) FROM public.users u JOIN public.other public ON u.id = public.id",
            EMPTY_SCHEMA,
            [users_blocked, other_tbl],
            dialect=dialect,
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_collision.error_codes, (dialect, res_collision.problems)

        # 3 段整行引用（不加 `not col.db` 限制）
        res_3part = check_query_static(
            "SELECT row_to_json(main_cat.public.users) FROM main_cat.public.users u",
            EMPTY_SCHEMA,
            [users_blocked],
            dialect=dialect,
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_3part.error_codes, (dialect, res_3part.problems)

        # EXISTS 子查询内整行引用不豁免
        res_exists_whole = check_query_static(
            "SELECT u.id FROM public.users u WHERE EXISTS (SELECT public.users FROM public.users)",
            EMPTY_SCHEMA,
            [users_blocked],
            dialect=dialect,
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_exists_whole.error_codes, (dialect, res_exists_whole.problems)

        # 仅声明 `columns` 白名单的表同样拦截整行引用、SELECT * 与 NATURAL JOIN
        res_wl_whole = check_query_static(
            "SELECT u FROM public.users u",
            EMPTY_SCHEMA,
            [users_whitelist_only],
            dialect=dialect,
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_wl_whole.error_codes

    res_wl_star = check_query_static("SELECT * FROM public.users", EMPTY_SCHEMA, [users_whitelist_only])
    assert res_wl_star.error_codes == ["STAR_PROJECTION_FORBIDDEN"]

    res_wl_nat = check_query_static(
        "SELECT u.id FROM public.users u NATURAL JOIN public.other o",
        EMPTY_SCHEMA,
        [users_whitelist_only, other_tbl],
    )
    assert res_wl_nat.error_codes == ["NATURAL_JOIN_FORBIDDEN"]


def test_duckdb_dynamic_columns_blocked_unconditionally() -> None:
    """封堵 2：无条件阻断 DuckDB COLUMNS(...) 全部形态（含 u.COLUMNS / schema.table.COLUMNS）。"""
    plain_users = AllowedTableSpec(schema="public", table="users")
    cases = [
        "SELECT COLUMNS('.*') FROM public.users",
        "SELECT u.COLUMNS('.*') FROM public.users u",
        "SELECT public.users.COLUMNS('.*') FROM public.users",
        "SELECT COLUMNS('id|email') FROM public.users",
    ]
    for sql in cases:
        tree = parse_single_sql(sql, dialect="duckdb")
        assert selects_star(tree) is True, sql
        res = check_query_static(sql, EMPTY_SCHEMA, [plain_users], dialect="duckdb")
        assert not res.ok, sql
        assert res.error_codes == ["DYNAMIC_COLUMN_PROJECTION"], (sql, res.error_codes)


def test_forbidden_functions_and_prefixes_full_ast_block() -> None:
    """封堵 3：全 AST 危险函数拦截（Anonymous / 具名节点 / 前缀 / 自定义扩展）与 SQLite GLOB 零误杀。"""
    assert "pg_read_" in FORBIDDEN_FUNCTION_PREFIXES
    assert "read_csv" in FORBIDDEN_FUNCTION_PREFIXES
    assert "read_parquet" in FORBIDDEN_FUNCTION_PREFIXES
    assert "duckdb_secrets" in FORBIDDEN_FUNCTIONS
    assert "load_extension" in FORBIDDEN_FUNCTIONS

    users = AllowedTableSpec(schema="public", table="users")
    attack_cases = [
        ("postgres", "SELECT pg_read_file('/etc/passwd') FROM public.users", "pg_read_file"),
        ("postgres", "SELECT pg_ls_dir('/') FROM public.users", "pg_ls_dir"),
        ("postgres", "SELECT dblink('host=127.0.0.1', 'SELECT 1') FROM public.users", "dblink"),
        ("postgres", "SELECT pg_advisory_lock(1) FROM public.users", "pg_advisory_lock"),
        ("postgres", "SELECT pg_terminate_backend(123) FROM public.users", "pg_terminate_backend"),
        ("postgres", "SELECT set_config('x', 'y', false) FROM public.users", "set_config"),
        ("postgres", "SELECT current_setting('data_directory') FROM public.users", "current_setting"),
        ("postgres", "SELECT query_to_xmlschema('SELECT 1', true, false, '') FROM public.users", "query_to_xmlschema"),
        ("postgres", "SELECT query_to_json('SELECT 1') FROM public.users", "query_to_json"),
        ("postgres", "SELECT pg_create_logical_replication_slot('s', 'p') FROM public.users", "pg_create_logical"),
        ("postgres", "SELECT lo_import('/etc/passwd') FROM public.users", "lo_import"),
        ("duckdb", "SELECT id FROM read_csv('/etc/passwd')", "read_csv"),
        ("duckdb", "SELECT id FROM read_parquet('/tmp/a.parquet')", "read_parquet"),
        ("duckdb", "SELECT id FROM read_json_auto('/tmp/a.json')", "read_json_auto"),
        ("duckdb", "SELECT id FROM read_ndjson_objects('/tmp/a.ndjson')", "read_ndjson_objects"),
        ("duckdb", "SELECT id FROM parquet_metadata('/tmp/a.parquet')", "parquet_metadata"),
        ("duckdb", "SELECT read_text('/etc/passwd') FROM public.users", "read_text"),
        ("duckdb", "SELECT id FROM duckdb_secrets()", "duckdb_secrets"),
        ("duckdb", "SELECT getenv('AWS_SECRET_ACCESS_KEY') FROM public.users", "getenv"),
        ("duckdb", "SELECT to_file('/tmp/x') FROM public.users", "to_file"),
        ("mysql", "SELECT load_file('/etc/passwd') FROM public.users", "load_file"),
        ("mysql", "SELECT sleep(10) FROM public.users", "sleep"),
        ("mysql", "SELECT benchmark(1000000, 1+1) FROM public.users", "benchmark"),
        ("sqlite", "SELECT load_extension('/tmp/evil.so') FROM public.users", "load_extension"),
        ("sqlite", "SELECT fts3_tokenizer('simple') FROM public.users", "fts3_tokenizer"),
        ("sqlite", "SELECT pragma_table_info('users') FROM public.users", "pragma_table_info"),
    ]
    for dialect, sql, expected_substr in attack_cases:
        tree = parse_single_sql(sql, dialect=dialect)
        hits = forbidden_function_calls(tree)
        assert any(expected_substr in h for h in hits), (dialect, sql, hits)
        res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect=dialect)
        assert res.error_codes == ["FORBIDDEN_FUNCTION"], (dialect, sql, res.error_codes)

    # 自定义禁用函数列表
    custom_res = check_query_static(
        "SELECT my_risky_udf(id) FROM public.users",
        EMPTY_SCHEMA,
        [users],
        extra_forbidden_functions=("MY_RISKY_UDF",),
    )
    assert custom_res.error_codes == ["FORBIDDEN_FUNCTION"]

    # SQLite GLOB 运算符属 exp.Glob，零误杀；但 DuckDB glob() 函数仍必须阻断
    sqlite_glob = parse_single_sql("SELECT id FROM users WHERE name GLOB 'A*'", dialect="sqlite")
    assert forbidden_function_calls(sqlite_glob) == []
    sqlite_res = check_query_static(
        "SELECT id FROM users WHERE name GLOB 'A*'",
        EMPTY_SCHEMA,
        [AllowedTableSpec(schema=None, table="users")],
        dialect="sqlite",
    )
    assert sqlite_res.ok, sqlite_res.problems


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        ("duckdb", "COPY users TO '/tmp/out.csv'"),
        ("spark", "LOAD DATA INPATH '/tmp/a.csv' INTO TABLE users"),
        ("sqlite", "PRAGMA table_info(users)"),
        ("sqlite", "ATTACH DATABASE '/tmp/x.db' AS x"),
        ("sqlite", "DETACH DATABASE x"),
        ("postgres", "GRANT ALL ON users TO public"),
        ("postgres", "REVOKE ALL ON users FROM public"),
        ("postgres", "TRUNCATE TABLE users"),
    ],
)
def test_extended_non_query_and_admin_statements_blocked(dialect: str, sql: str) -> None:
    """扩展管理与写操作语句必须全部阻断。"""
    users = AllowedTableSpec(schema="public", table="users")
    res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect=dialect)
    assert not res.ok
    assert res.error_codes[0] in ("NON_QUERY_STATEMENT", "FORBIDDEN_SQL_CLAUSE")


def test_allowed_columns_scope_aware_whitelist() -> None:
    """作用域感知 AllowedTableSpec.columns 白名单：CTE、派生表、关联子查询、别名、USING 与 3 段引用。"""
    users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "name", "dept_id"}))
    orders = AllowedTableSpec(schema="public", table="orders", columns=frozenset({"id", "user_id", "amount"}))
    unrestricted = AllowedTableSpec(schema="public", table="logs")

    # 1. 单表允许/拒绝
    assert check_query_static("SELECT id, name FROM public.users", EMPTY_SCHEMA, [users], dialect="postgres").ok
    bad_single = check_query_static("SELECT id, email FROM public.users", EMPTY_SCHEMA, [users], dialect="postgres")
    assert bad_single.error_codes == ["COLUMN_NOT_ALLOWED"]
    assert "email" in bad_single.problems[0]

    # 2. CTE 与派生表派生别名放行
    ok_cte = check_query_static(
        "WITH c AS (SELECT id, name AS display_name FROM public.users) SELECT c.id, c.display_name FROM c",
        EMPTY_SCHEMA,
        [users],
        dialect="postgres",
    )
    assert ok_cte.ok, ok_cte.problems

    ok_sub = check_query_static(
        "SELECT s.total_amt FROM (SELECT user_id, SUM(amount) AS total_amt FROM public.orders GROUP BY user_id) s",
        EMPTY_SCHEMA,
        [orders],
        dialect="postgres",
    )
    assert ok_sub.ok, ok_sub.problems

    # 3. 关联子查询引用外层列（含有限定与无限定）
    ok_corr_qual = check_query_static(
        "SELECT u.id FROM public.users u WHERE EXISTS (SELECT 1 FROM public.orders o WHERE o.user_id = u.id)",
        EMPTY_SCHEMA,
        [users, orders],
        dialect="postgres",
    )
    assert ok_corr_qual.ok, ok_corr_qual.problems

    ok_corr_unqual = check_query_static(
        "SELECT id FROM public.users WHERE EXISTS (SELECT 1 FROM public.orders WHERE user_id = id)",
        EMPTY_SCHEMA,
        [users, orders],
        dialect="postgres",
    )
    assert ok_corr_unqual.ok, ok_corr_unqual.problems

    # 4. GROUP BY / HAVING / ORDER BY 放行外层投影别名；WHERE 中不放行投影别名
    ok_alias_clauses = check_query_static(
        "SELECT dept_id, COUNT(id) AS cnt FROM public.users GROUP BY dept_id HAVING cnt > 1 ORDER BY cnt DESC",
        EMPTY_SCHEMA,
        [users],
        dialect="postgres",
    )
    assert ok_alias_clauses.ok, ok_alias_clauses.problems

    bad_where_alias = check_query_static(
        "SELECT id AS uid FROM public.users WHERE uid = 1",
        EMPTY_SCHEMA,
        [users],
        dialect="postgres",
    )
    assert bad_where_alias.error_codes == ["COLUMN_NOT_ALLOWED"]

    # 5. UNION ORDER BY 引用左侧分支别名
    ok_union_order = check_query_static(
        "SELECT id AS uid FROM public.users UNION SELECT user_id FROM public.orders ORDER BY uid",
        EMPTY_SCHEMA,
        [users, orders],
        dialect="postgres",
    )
    assert ok_union_order.ok, ok_union_order.problems

    # 6. JOIN ... USING 检查
    ok_using = check_query_static(
        "SELECT u.name, o.amount FROM public.users u JOIN public.orders o USING (id)",
        EMPTY_SCHEMA,
        [users, orders],
        dialect="postgres",
    )
    assert ok_using.ok, ok_using.problems

    bad_using = check_query_static(
        "SELECT u.name FROM public.users u JOIN public.orders o USING (dept_id)",
        EMPTY_SCHEMA,
        [users, orders],
        dialect="postgres",
    )
    assert bad_using.error_codes == ["COLUMN_NOT_ALLOWED"]

    # 7. 混合受控与未受控表：限定到受控表仍严格校验，无限定列不误杀
    bad_mixed = check_query_static(
        "SELECT u.secret_col, l.msg FROM public.users u JOIN public.logs l ON u.id = l.user_id",
        EMPTY_SCHEMA,
        [users, unrestricted],
        dialect="postgres",
    )
    assert bad_mixed.error_codes == ["COLUMN_NOT_ALLOWED"]

    ok_mixed_unqual = check_query_static(
        "SELECT msg FROM public.users u JOIN public.logs l ON u.id = l.user_id",
        EMPTY_SCHEMA,
        [users, unrestricted],
        dialect="postgres",
    )
    assert ok_mixed_unqual.ok, ok_mixed_unqual.problems

    # 8. 3 段 schema.table.col 校验
    bad_3part_col = check_query_static(
        "SELECT public.users.email FROM public.users",
        EMPTY_SCHEMA,
        [users],
        dialect="postgres",
    )
    assert bad_3part_col.error_codes == ["COLUMN_NOT_ALLOWED"]


def test_render_literal_dialect_booleans_and_strict_checks() -> None:
    """校验 render_literal 强类型/字符/范围与布尔方言渲染，及 check_query_static 透传方言。"""
    for d in ("postgres", "postgresql", "ansi", "duckdb", "trino", "presto", "snowflake", "bigquery"):
        assert render_literal(True, "boolean", dialect=d) == "TRUE"
        assert render_literal(False, "boolean", dialect=d) == "FALSE"
    for d_num in (None, "mysql", "starrocks", "sqlite"):
        assert render_literal(True, "boolean", dialect=d_num) == "1"
        assert render_literal(False, "boolean", dialect=d_num) == "0"

    assert render_literal(-42, "integer") == "(-42)"
    assert render_literal(-0.0, "number") == "0.0"

    with pytest.raises(ValueError, match="布尔值"):
        render_literal(1, "boolean")
    with pytest.raises(ValueError, match="字符串"):
        render_literal(123, "string")
    with pytest.raises(ValueError, match="反斜杠"):
        render_literal("a\\b", "string")
    with pytest.raises(ValueError, match="控制字符"):
        render_literal("a\nb", "string")
    for tok in ("/*", "*/", "--", ";"):
        with pytest.raises(ValueError, match="不允许包含"):
            render_literal(f"x{tok}y", "string")
    with pytest.raises(ValueError, match="整数"):
        render_literal(1.5, "integer")
    with pytest.raises(ValueError, match="超出范围"):
        render_literal(INT64_MAX + 1, "integer")
    with pytest.raises(ValueError, match="超出范围"):
        render_literal(INT64_MIN - 1, "integer")
    with pytest.raises(ValueError, match="数量级"):
        render_literal(1e20, "number")

    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["active"],
        "properties": {"active": {"type": "boolean", "description": "是否启用", "example": True}},
    }
    rendered_bool = render_template(
        "SELECT id FROM t WHERE active = #{active}",
        schema,
        {"active": False},
        dialect="duckdb",
    )
    assert rendered_bool == "SELECT id FROM t WHERE active = FALSE"
    res = check_query_static(
        "SELECT id FROM users WHERE active = #{active}",
        schema,
        [AllowedTableSpec(schema="public", table="users")],
        dialect="postgres",
    )
    assert res.ok and res.example_sql == "SELECT id FROM users WHERE active = TRUE"


def test_sqlite_no_schema_compat_and_neutral_messages() -> None:
    """SQLite schema=None 且 require_schema=False 时不插入多余 AS 别名；全链路文案中性化。"""
    tbl = AllowedTableSpec(schema=None, table="users")
    res_ok = check_query_static("SELECT id FROM users", EMPTY_SCHEMA, [tbl], dialect="sqlite")
    assert res_ok.ok, res_ok.problems
    assert res_ok.explain_sql == 'EXPLAIN SELECT id FROM "users"'
    assert 'AS "users"' not in res_ok.explain_sql

    res_req = check_query_static("SELECT id FROM users", EMPTY_SCHEMA, [tbl], dialect="sqlite", require_schema=True)
    assert res_req.error_codes == ["MISSING_TABLE_SCHEMA"]

    # ansi/"" 方言归一化解析验证
    tree_ansi = parse_single_sql("SELECT id FROM users", dialect="ansi")
    assert tree_ansi.sql() == "SELECT id FROM users"

    # 中性文案检查与 StaticCheckIssue 同步性
    forbidden_terms = (
        "空间",
        "固定查询",
        "资产表",
        "identifier / pii / secret",
        "同一个数据源",
        "供大模型阅读",
        "否则无法试运行",
    )
    all_msgs: list[str] = []
    all_msgs.extend(
        validate_params_schema(
            {"type": "object", "additionalProperties": False, "properties": {"a": {"type": "string"}}}
        )
    )
    all_msgs.extend(validate_template("SELECT #{a?} FROM t", EMPTY_SCHEMA))
    for bad_res in (
        check_query_static("SELECT id FROM users", EMPTY_SCHEMA, []),
        check_query_static("DELETE FROM users", EMPTY_SCHEMA, [tbl], dialect="sqlite"),
        check_query_static("SELECT id FROM other_tbl", EMPTY_SCHEMA, [tbl], dialect="sqlite"),
        check_query_static(
            "SELECT phone FROM users",
            EMPTY_SCHEMA,
            [AllowedTableSpec(schema=None, table="users", blocked_columns=frozenset({"phone"}))],
            dialect="sqlite",
        ),
    ):
        assert len(bad_res.issues) == len(bad_res.problems)
        assert all(isinstance(it, StaticCheckIssue) for it in bad_res.issues)
        all_msgs.extend(bad_res.problems)

    for term in forbidden_terms:
        assert all(term not in msg for msg in all_msgs), f"发现未中性化文案词条: {term}"


def test_p0_derived_table_and_cte_cannot_bypass_columns_whitelist() -> None:
    """P0 回归：派生表/CTE 混查受限物理表时必须精确推导输出列，绝不放行未授权物理列。"""
    users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "name"}))

    # 3 条审查复现绕过 SQL 全部必须拦截为 COLUMN_NOT_ALLOWED
    bypass_sqls = [
        "SELECT secret_col FROM public.users JOIN (SELECT 1 AS x) d ON public.users.id = d.x",
        "WITH c AS (SELECT 1 AS x) SELECT ssn FROM public.users, c",
        "SELECT id FROM public.users WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS a) d WHERE ssn = 1)",
        # 不可推导派生表（无显式别名表达式）混查受限物理表同样 fail-closed 拦截
        "WITH c AS (SELECT 1 + 2 FROM public.users) SELECT ssn FROM public.users, c",
        "SELECT ssn FROM public.users JOIN (SELECT 1 + 2) d ON 1=1",
    ]
    for sql in bypass_sqls:
        res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect="postgres")
        assert res.error_codes == ["COLUMN_NOT_ALLOWED"], (sql, res.error_codes, res.problems)

    # 不可推导 CTE（SELECT *）同时拦截 STAR_PROJECTION_FORBIDDEN 与 COLUMN_NOT_ALLOWED
    res_star_cte = check_query_static(
        "WITH c AS (SELECT * FROM public.users) SELECT ssn FROM public.users, c",
        EMPTY_SCHEMA,
        [users],
        dialect="postgres",
    )
    assert "COLUMN_NOT_ALLOWED" in res_star_cte.error_codes
    assert "STAR_PROJECTION_FORBIDDEN" in res_star_cte.error_codes

    # 正当混查查询必须零误杀放行
    valid_sqls = [
        "WITH c AS (SELECT id, name FROM public.users) SELECT c.id, x FROM c JOIN (SELECT 1 AS x) d ON 1=1",
        "SELECT id FROM public.users WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS a) d WHERE a = 1)",
        "WITH c(alias_a, alias_b) AS (SELECT 1, 2) SELECT alias_a, id FROM public.users, c",
        "SELECT d_col, id FROM public.users JOIN (SELECT 1 AS d_col UNION SELECT 2 AS d_col) d ON 1=1",
    ]
    for sql in valid_sqls:
        res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect="postgres")
        assert res.ok, (sql, res.problems)


def test_p1_catalog_schema_table_bucket_isolation() -> None:
    """P1 回归：4 段 `catalog.schema.table.col` 必须按 3 元键精确匹配，防跨 catalog 桶碰撞。"""
    cat1_users = AllowedTableSpec(schema="public", table="users", catalog="cat1", columns=frozenset({"id"}))
    cat2_users = AllowedTableSpec(schema="public", table="users", catalog="cat2", columns=frozenset({"id", "ssn"}))

    bad_cross_cat = check_query_static(
        "SELECT cat1.public.users.ssn FROM cat1.public.users "
        "JOIN cat2.public.users ON cat1.public.users.id = cat2.public.users.id",
        EMPTY_SCHEMA,
        [cat1_users, cat2_users],
        dialect="starrocks",
    )
    assert bad_cross_cat.error_codes == ["COLUMN_NOT_ALLOWED"]

    ok_cross_cat = check_query_static(
        "SELECT cat2.public.users.ssn FROM cat1.public.users "
        "JOIN cat2.public.users ON cat1.public.users.id = cat2.public.users.id",
        EMPTY_SCHEMA,
        [cat1_users, cat2_users],
        dialect="starrocks",
    )
    assert ok_cross_cat.ok, ok_cross_cat.problems


def test_p1_extended_forbidden_functions_and_redacted_placeholder() -> None:
    """P1/P2 回归：新增危险函数、`duckdb_` 前缀及 `summarize_db_error(..., redacted_placeholder=...)`。"""
    from tidaltolabs.safe_sql import summarize_db_error

    assert "duckdb_" in FORBIDDEN_FUNCTION_PREFIXES
    users = AllowedTableSpec(schema="public", table="users")
    extra_attacks = [
        ("postgres", "SELECT pg_write_file('/tmp/x', 'a') FROM public.users", "pg_write_file"),
        ("postgres", "SELECT pg_notify('ch', 'msg') FROM public.users", "pg_notify"),
        ("postgres", "SELECT pg_promote() FROM public.users", "pg_promote"),
        ("postgres", "SELECT xpath('/a', '<a/>'::xml) FROM public.users", "xpath"),
        ("postgres", "SELECT xpath_exists('/a', '<a/>'::xml) FROM public.users", "xpath_exists"),
        ("mysql", "SELECT extractvalue('<a/>', '/a') FROM public.users", "extractvalue"),
        ("mysql", "SELECT updatexml('<a/>', '/a', 'b') FROM public.users", "updatexml"),
        ("mysql", "SELECT unhex('4142') FROM public.users", "unhex"),
        ("mysql", "SELECT master_pos_wait('binlog.001', 1) FROM public.users", "master_pos_wait"),
        ("mysql", "SELECT source_pos_wait('binlog.001', 1) FROM public.users", "source_pos_wait"),
        ("mysql", "SELECT wait_for_executed_gtid_set('uuid:1') FROM public.users", "wait_for_executed_gtid_set"),
        ("duckdb", "SELECT id FROM duckdb_tables()", "duckdb_tables"),
        ("duckdb", "SELECT id FROM duckdb_columns()", "duckdb_columns"),
        ("duckdb", "SELECT id FROM duckdb_views()", "duckdb_views"),
        ("duckdb", "SELECT http_put('http://x', 'a') FROM public.users", "http_put"),
        ("duckdb", "SELECT http_delete('http://x') FROM public.users", "http_delete"),
        ("duckdb", "SELECT http_head('http://x') FROM public.users", "http_head"),
        ("duckdb", "SELECT http_patch('http://x', 'a') FROM public.users", "http_patch"),
        ("sqlite", "SELECT zeroblob(100000000) FROM public.users", "zeroblob"),
        ("sqlite", "SELECT randomblob(100000000) FROM public.users", "randomblob"),
    ]
    for dialect, sql, expected_fn in extra_attacks:
        assert check_query_static(sql, EMPTY_SCHEMA, [users], dialect=dialect).error_codes == ["FORBIDDEN_FUNCTION"], (
            dialect,
            sql,
        )
        assert expected_fn in forbidden_function_calls(parse_single_sql(sql, dialect=dialect))

    # 自定义脱敏占位符
    masked = summarize_db_error(
        RuntimeError("connect failed to 10.0.0.1:5432"),
        redacted_placeholder="[REDACTED]",
    )
    assert "10.0.0.1" not in masked
    assert "[REDACTED]" in masked

    # 文档记录限制：表名与列名完全相同且无表别名时保守拦截
    same_name_tbl = AllowedTableSpec(schema="public", table="status", blocked_columns=frozenset({"secret"}))
    assert check_query_static(
        "SELECT status FROM public.status",
        EMPTY_SCHEMA,
        [same_name_tbl],
        dialect="postgres",
    ).error_codes == ["WHOLE_ROW_REFERENCE_FORBIDDEN"]
    assert check_query_static(
        "SELECT s.status FROM public.status s",
        EMPTY_SCHEMA,
        [same_name_tbl],
        dialect="postgres",
    ).ok
