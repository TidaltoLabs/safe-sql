"""M06 safe-sql v1.0.0-beta.4 多方言与脱敏实证回归测试。"""

from __future__ import annotations

from tidaltolabs.safe_sql import (
    SpaceTable,
    check_query_static,
    summarize_db_error,
    validate_template,
)


def _tbl_dept() -> SpaceTable:
    return SpaceTable(
        asset_id=1,
        asset_code="dept",
        table_name="dept",
        schema="dws",
        catalog="lakehouse",
        datasource_code="sr_main",
        blocked_columns=frozenset({"id_card"}),
    )


def test_starrocks_allows_same_name_column_and_alias_without_false_positive() -> None:
    """StarRocks 方言下同名列与表别名不应触发 PG 专属整行引用拦截。"""
    tbl = _tbl_dept()
    res = check_query_static(
        "SELECT dept, COUNT(*) AS cnt FROM dept GROUP BY dept",
        {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        [tbl],
        dialect="starrocks",
    )
    assert res.ok, f"StarRocks 合法同名列被误杀: {res.problems}"

    # PostgreSQL 方言下仍应严格拦截整行引用
    pg_tbl = SpaceTable(
        asset_id=2,
        asset_code="users",
        table_name="users",
        schema="public",
        catalog="",
        datasource_code="pg_main",
        blocked_columns=frozenset({"password_hash"}),
    )
    res_pg = check_query_static(
        "SELECT u FROM users u",
        {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        [pg_tbl],
        dialect="postgres",
    )
    assert not res_pg.ok
    assert any("整行引用" in p for p in res_pg.problems)


def test_dollar_quote_allows_regex_inside_single_quoted_literal() -> None:
    """单引号正则字面量中的 `$` 不应触发 PG 美元引号误杀，外部 `$$` 仍必须拦截。"""
    schema = {
        "type": "object",
        "properties": {"p": {"type": "string", "example": "abc"}},
        "required": ["p"],
    }
    ok_probs = validate_template("SELECT id FROM t WHERE REGEXP_EXTRACT(col, '^abc$|^def$') = #{p}", schema)
    assert ok_probs == []

    bad_probs = validate_template("SELECT $$hello$$ FROM t WHERE a = #{p}", schema)
    assert any("美元引号" in p for p in bad_probs)


def test_postgres_catalog_not_forced_to_lakehouse_and_exists_star_allowed() -> None:
    """非三段 Catalog 方言不强塞 lakehouse；EXISTS (SELECT * ...) 放行。"""
    pg_tbl = SpaceTable(
        asset_id=2,
        asset_code="users",
        table_name="users",
        schema="public",
        catalog="",
        datasource_code="pg_main",
        blocked_columns=frozenset({"phone"}),
    )
    res = check_query_static(
        "SELECT id FROM users WHERE EXISTS (SELECT u.* FROM users u)",
        {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        [pg_tbl],
        dialect="PostgreSQL",
    )
    assert res.ok, f"EXISTS(SELECT u.*) 或 PG catalog 校验失败: {res.problems}"
    assert "lakehouse" not in (res.explain_sql or "")

    # PG 下引用 lakehouse.public.users 不应与 catalog='' 的表误匹配
    res_bad_cat = check_query_static(
        "SELECT id FROM lakehouse.public.users",
        {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        [pg_tbl],
        dialect="postgres",
    )
    assert not res_bad_cat.ok

    # #{x?} 提示文案应指引使用 paramsSchema 非 required + default
    q_probs = validate_template(
        "SELECT id FROM t WHERE a = #{x?}",
        {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
    )
    assert any("paramsSchema" in p for p in q_probs)


def test_summarize_db_error_preserves_time_and_table_names() -> None:
    """报错脱敏不应误伤 HH:MM:SS / ISO 时间或普通表名，且完整遮盖数字开头合法主机名。"""
    s1 = summarize_db_error(RuntimeError("ERROR 1064: time 2026-12-13T12:34:56 invalid"))
    assert "12:34:56" in s1
    s2 = summarize_db_error(RuntimeError("ERROR: invalid syntax at a1:b2"))
    assert "a1:b2" in s2
    s3 = summarize_db_error(RuntimeError("ERROR: error on 'my_table' column"))
    assert "my_table" in s3
    # 真实 IPv4/IPv6/数字开头主机端口/驱动连接提示依然完整脱敏
    s4 = summarize_db_error(
        RuntimeError("Lost connection to server on 'db-prod.internal' (10.0.1.25:9030, fe80::1)")
    )
    assert "db-prod.internal" not in s4
    assert "10.0.1.25" not in s4
    assert "fe80::1" not in s4
    for raw_host in ("10node:9030", "123-456:9030", "3rd-db.internal:5432", "01.prod.internal:5432"):
        masked = summarize_db_error(RuntimeError(f"connect failed to {raw_host}"))
        assert raw_host not in masked
        assert "<内部地址>" in masked
        assert "3rd-" not in masked and "01." not in masked


def test_b6_rc_schema_whole_row_two_part_explain_and_constants() -> None:
    """验证 schema 限定整行引用拦截、两段方言 EXPLAIN 不拼 catalog、常量导出与数值边界。"""
    import pytest

    import tidaltolabs.safe_sql as safe_sql_pkg
    from tidaltolabs.safe_sql import (
        FORBIDDEN_VALUE_TOKENS,
        NAME_RE,
        PROP_KEYS,
        TOP_KEYS,
        render_literal,
        validate_params_schema,
    )

    assert not hasattr(safe_sql_pkg, "DEFAULT_CATALOG")
    assert TOP_KEYS and PROP_KEYS and NAME_RE and FORBIDDEN_VALUE_TOKENS

    pg_users = SpaceTable(
        asset_id=2,
        asset_code="users",
        table_name="users",
        schema="public",
        catalog="prod_cat",
        datasource_code="pg_main",
        blocked_columns=frozenset({"password_hash"}),
    )
    empty_schema = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}

    # 1. schema 限定整行引用必须被拦截
    res_whole = check_query_static(
        "SELECT row_to_json(public.users) FROM public.users",
        empty_schema,
        [pg_users],
        dialect="postgres",
    )
    assert not res_whole.ok
    assert any("整行引用" in p and "public.users" in p for p in res_whole.problems)

    # 2. 合法别名列查询不应误杀，且两段式方言 EXPLAIN 不输出 SpaceTable.catalog
    res_ok = check_query_static(
        "SELECT u.id FROM public.users u",
        empty_schema,
        [pg_users],
        dialect="sqlite",
    )
    assert res_ok.ok, res_ok.problems
    assert "prod_cat" not in (res_ok.explain_sql or "")

    # 3. 跨 catalog 歧义报错包含 catalog
    cat_a = SpaceTable(10, "orders", "orders", "dws", "cat_a", "sr")
    cat_b = SpaceTable(11, "orders", "orders", "dws", "cat_b", "sr")
    res_ambig = check_query_static("SELECT id FROM orders", empty_schema, [cat_a, cat_b], dialect="starrocks")
    assert not res_ambig.ok
    assert any("cat_a.dws.orders" in p and "cat_b.dws.orders" in p for p in res_ambig.problems)

    # 4. 转义引号内占位符检测 + render_literal bool/负零边界
    p_schema = {"type": "object", "properties": {"x": {"type": "string", "example": "a"}}, "required": ["x"]}
    probs_escaped = validate_template("SELECT 'it''s #{x}' FROM t WHERE a = #{x}", p_schema)
    assert any("不能放在引号里" in p for p in probs_escaped)

    with pytest.raises(ValueError, match="布尔"):
        render_literal(True, "number")
    assert render_literal(-0.0, "number") == "0.0"

    # 5. enum 数值等价去重 [1, 1.0]
    num_probs = validate_params_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"n": {"type": "number", "description": "数量", "enum": [1, 1.0], "example": 1}},
            "required": ["n"],
        }
    )
    assert any("重复取值" in p for p in num_probs)


def test_b6_r2_lateral_sandbox_render_literal_and_socket_redaction() -> None:
    """验证 LATERAL / LATERAL VIEW 表函数全拦截、render_literal 边界校验与 Unix Socket 脱敏。"""
    import pytest

    from tidaltolabs.safe_sql import render_literal, summarize_db_error

    empty_schema = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}
    users = SpaceTable(1, "users", "users", "public", None, "pg")

    attack_sqls = [
        ("postgres", "SELECT a.id, f FROM users a JOIN LATERAL pg_read_file('/etc/passwd') f ON true"),
        (
            "postgres",
            "SELECT a.id, r.x FROM users a JOIN LATERAL "
            "dblink('host=127.0.0.1', 'SELECT current_user') AS r(x text) ON true",
        ),
        ("duckdb", "SELECT a.id, f.col FROM users a, LATERAL read_csv('/etc/passwd') f"),
        ("duckdb", "SELECT a.id, f.col FROM users a, LATERAL read_parquet('/tmp/a.parquet') f"),
        ("starrocks", "SELECT a.id FROM users a, LATERAL FILES('path' = 's3://evil/x') f"),
        ("starrocks", "SELECT a.id FROM users a LATERAL VIEW FILES('path' = 's3://evil/x') t AS v"),
        ("clickhouse", "SELECT a.id FROM users a JOIN LATERAL url('http://169.254.169.254/') u ON 1=1"),
    ]
    for dialect, sql in attack_sqls:
        res = check_query_static(sql, empty_schema, [users], dialect=dialect)
        assert not res.ok, f"{dialect} LATERAL 攻击未被拦截: {sql}"

    # 合法 LATERAL (SELECT ...) 仍应允许且内部表继续受白名单校验
    ok_lat = check_query_static(
        "SELECT a.id, s.id FROM users a JOIN LATERAL (SELECT u.id FROM users u) s ON true",
        empty_schema,
        [users],
        dialect="postgres",
    )
    assert ok_lat.ok, ok_lat.problems
    bad_lat = check_query_static(
        "SELECT a.id, s.id FROM users a JOIN LATERAL (SELECT s.id FROM secrets s) s ON true",
        empty_schema,
        [users],
        dialect="postgres",
    )
    assert not bad_lat.ok

    # render_literal 非有限浮点与未知 ptype
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="有限"):
            render_literal(bad_float, "number")
    with pytest.raises(ValueError, match="不支持的参数类型"):
        render_literal("abc", "unknown_type")

    # Unix socket 路径脱敏
    sock_err = RuntimeError("Can't connect to local server through socket '/var/run/mysqld/mysqld.sock' (2)")
    sock_msg = summarize_db_error(sock_err)
    assert "/var/run/mysqld/mysqld.sock" not in sock_msg
    assert "<内部地址>" in sock_msg
