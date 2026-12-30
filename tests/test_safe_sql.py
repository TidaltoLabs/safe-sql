"""tidaltolabs-safe-sql 完整单元测试与黄金契约验证。"""

from __future__ import annotations

import math

import pytest

from tidaltolabs.safe_sql import (
    INT64_MAX,
    AllowedTableSpec,
    build_example_values,
    check_query_static,
    coerce_params,
    load_golden_cases,
    parse_single_sql,
    pick_example_value,
    render_template,
    selects_star,
    summarize_db_error,
    table_references,
    used_columns,
    validate_params_schema,
    validate_template,
)


def _sample_tables() -> list[AllowedTableSpec]:
    return [
        AllowedTableSpec(
            schema="dws",
            table="dws_health_summary",
            catalog="lakehouse",
            blocked_columns=frozenset({"id_card", "phone"}),
        ),
        AllowedTableSpec(
            schema="dim",
            table="dim_org",
            catalog="lakehouse",
        ),
        AllowedTableSpec(
            schema="ods_a",
            table="dup_tbl",
            catalog="lakehouse",
        ),
        AllowedTableSpec(
            schema="dwd_b",
            table="dup_tbl",
            catalog="lakehouse",
        ),
    ]


def test_golden_contract_cases() -> None:
    """内置 26 条跨语言黄金契约测试全部与预期一致。"""
    cases = load_golden_cases()
    assert len(cases) >= 25
    for case in cases:
        cid = case["id"]
        if case["expectOk"]:
            out = render_template(case["template"], case["schema"], case["values"])
            assert out == case["expectedSql"], f"{cid} mismatch"
        else:
            with pytest.raises(ValueError, match=case["errorContains"]):
                render_template(case["template"], case["schema"], case["values"])


def test_schema_validation_edge_cases() -> None:
    """覆盖 Schema 关键字白名单、可选 default、example 推理与标量边界。"""
    assert validate_params_schema("not-dict")
    probs = validate_params_schema({"type": "array", "extraKey": 1, "properties": "bad", "required": [1]})
    assert len(probs) >= 3

    bad_prop_schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["1bad", "dup", "dup", "missing"],
        "properties": {
            "1bad": {"type": "string", "description": "x"},
            "bad_kw": {"type": "string", "pattern": ".*", "description": "x"},
            "bad_type": {"type": "object", "description": "x"},
            "empty_desc": {"type": "string", "description": "   "},
            "long_desc": {"type": "string", "description": "x" * 305},
            "bad_minmax": {"type": "string", "minimum": 1, "maximum": 2, "format": "email", "maxLength": 0},
            "bad_range": {"type": "integer", "description": "n", "minimum": 10, "maximum": 5, "format": "date"},
            "bad_bool_min": {"type": "integer", "description": "n", "minimum": True, "maxLength": 10},
            "bad_enum": {"type": "integer", "description": "n", "enum": [], "default": None},
            "dup_enum": {"type": "integer", "description": "n", "enum": [1, 1], "example": 2},
            "no_ex": {"type": "string", "description": "缺示例"},
            "opt_no_def": {"type": "string", "description": "缺默认", "example": "a"},
        },
    }
    issues = validate_params_schema(bad_prop_schema)
    joined = "\n".join(issues)
    assert "不支持的关键字" in joined
    assert "minimum 不能大于 maximum" in joined
    assert "default 不能为 null" in joined
    assert "opt_no_def" in joined
    assert "必须提供合法 default 默认值" in joined
    assert "供大模型阅读" not in joined
    assert "否则无法试运行" not in joined

    assert pick_example_value({"type": "number", "minimum": 2.5}) == 2.5
    assert pick_example_value({"type": "string"}) is None
    with pytest.raises(ValueError, match="没有示例值"):
        build_example_values({"properties": {"x": {"type": "string"}}})

    with pytest.raises(ValueError, match="NaN"):
        coerce_params(
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["v"],
                "properties": {"v": {"type": "number", "description": "v", "example": 1.0}},
            },
            {"v": math.nan},
        )
    with pytest.raises(ValueError, match="整数范围"):
        coerce_params(
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["n"],
                "properties": {"n": {"type": "integer", "description": "n", "example": 1}},
            },
            {"n": INT64_MAX + 1},
        )


def test_template_validation_errors() -> None:
    """模板长度、非法占位符、未声明/未使用参数与双引号转义。"""
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["a"],
        "properties": {"a": {"type": "string", "description": "A", "example": "x"}},
    }
    assert validate_template("  ", schema) == ["SQL 模板不能为空"]
    assert any("8000" in p for p in validate_template("SELECT " + "x" * 8001, schema))
    errs = validate_template('SELECT #{1bad}, "#{a}", #{ghost} FROM t -- c /* b */ \\', schema)
    text = "\n".join(errs)
    assert "参数名不合法" in text
    assert "不能放在引号里" in text
    assert "没有对应的参数定义" in text
    assert any("没有在模板中使用" in p for p in validate_template("SELECT id FROM t", schema))


def test_ast_guard_static_checks() -> None:
    """覆盖静态校验成功重写、CTE 放行、表函数拒收、禁用列拦截、多库歧义与缺失 schema。"""
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["org"],
        "properties": {"org": {"type": "string", "description": "组织", "example": "一厂"}},
    }
    tables = _sample_tables()

    ok_res = check_query_static(
        "WITH base AS (SELECT org_id, COUNT(*) AS cnt FROM dws_health_summary "
        "WHERE org_name = #{org} GROUP BY org_id) "
        "SELECT b.org_id, o.org_name, b.cnt FROM base b JOIN dim_org o ON b.org_id = o.id",
        schema,
        tables,
        default_catalog="lakehouse",
    )
    assert ok_res.ok
    assert ok_res.issues == []
    assert ok_res.error_codes == []
    assert [t.qualified_name for t in ok_res.referenced_tables] == [
        "lakehouse.dim.dim_org",
        "lakehouse.dws.dws_health_summary",
    ]
    assert ok_res.explain_sql is not None
    assert "`lakehouse`.`dws`.`dws_health_summary`" in ok_res.explain_sql
    assert "`lakehouse`.`dim`.`dim_org`" in ok_res.explain_sql

    # 默认 default_catalog=None 时使用表自带 catalog 或两段限定，不再暗塞 lakehouse
    no_cat_tables = [AllowedTableSpec(schema="dws", table="tbl_plain")]
    plain_res = check_query_static("SELECT id FROM tbl_plain WHERE name = #{org}", schema, no_cat_tables)
    assert plain_res.ok
    assert plain_res.explain_sql is not None
    assert "lakehouse" not in plain_res.explain_sql

    # 禁用列与 SELECT * 拦截
    pii_res = check_query_static(
        "SELECT id_card FROM dws_health_summary WHERE org_name = #{org}",
        schema,
        tables,
    )
    assert not pii_res.ok
    assert pii_res.error_codes == ["BLOCKED_COLUMN"]
    assert "被禁用的列" in pii_res.problems[0]

    star_res = check_query_static(
        "SELECT * FROM dws_health_summary WHERE org_name = #{org}",
        schema,
        tables,
    )
    assert not star_res.ok
    assert star_res.error_codes == ["STAR_PROJECTION_FORBIDDEN"]

    # 已知高危表函数拦截（FORBIDDEN_FUNCTION）与未知表函数 fail-closed（UNSUPPORTED_TABLE_REFERENCE）
    fn_res = check_query_static(
        "SELECT id FROM FILES('path' = 'a') WHERE x = #{org}",
        schema,
        tables,
    )
    assert not fn_res.ok
    assert fn_res.error_codes == ["FORBIDDEN_FUNCTION"]

    unknown_fn_res = check_query_static(
        "SELECT id FROM MY_CUSTOM_TVF('a') WHERE x = #{org}",
        schema,
        tables,
    )
    assert not unknown_fn_res.ok
    assert unknown_fn_res.error_codes == ["UNSUPPORTED_TABLE_REFERENCE"]

    sub_with = check_query_static(
        "SELECT * FROM (WITH inner_t AS (SELECT 1) SELECT * FROM dim_org WHERE name = #{org}) sub",
        schema,
        tables,
    )
    assert not sub_with.ok
    assert sub_with.error_codes == ["NESTED_WITH_FORBIDDEN"]

    # 非 SELECT 语句与 DML
    dml_res = check_query_static("DELETE FROM dim_org WHERE name = #{org}", schema, tables)
    assert not dml_res.ok
    assert dml_res.error_codes == ["NON_QUERY_STATEMENT"]

    # 多库同名歧义阻断
    amb_res = check_query_static("SELECT id FROM dup_tbl WHERE name = #{org}", schema, tables)
    assert not amb_res.ok
    assert amb_res.error_codes == ["AMBIGUOUS_TABLE_REFERENCE"]

    # 缺失 schema（带 catalog 或 require_schema=True）与空允许表清单
    empty_res = check_query_static("SELECT id FROM dim_org WHERE name = #{org}", schema, [])
    assert not empty_res.ok
    assert empty_res.error_codes == ["EMPTY_ALLOWLIST"]

    no_schema = [AllowedTableSpec(schema=None, table="x_tbl", catalog="lakehouse")]
    miss_res = check_query_static("SELECT id FROM x_tbl WHERE name = #{org}", schema, no_schema)
    assert not miss_res.ok
    assert miss_res.error_codes == ["MISSING_TABLE_SCHEMA"]

    # AST 辅助函数
    tree = parse_single_sql("SELECT a.col1 FROM t1 a JOIN t2 b USING (join_key)")
    assert len(table_references(tree)) == 2
    assert "join_key" in used_columns(tree)
    assert selects_star(parse_single_sql("SELECT t.* FROM t")) is True
    assert selects_star(parse_single_sql("SELECT COUNT(*) FROM t")) is False


def test_summarize_db_error_masks_topology() -> None:
    """验证错误摘要脱敏不会泄漏内网地址与账号，只放行语法摘要。"""

    class FakeDbErr(Exception):
        pass

    assert "连接失败" in summarize_db_error(FakeDbErr(2003, "Can't connect to MySQL server on '10.0.0.8'"))
    assert "没有权限" in summarize_db_error(FakeDbErr(1045, "Access denied for user 'root'@'10.0.0.1'"))

    masked = summarize_db_error(RuntimeError("Unknown column 'foo' on '192.168.10.220:9030' https://secret:8080/a"))
    assert "192.168.10.220" not in masked
    assert "secret:8080" not in masked
    assert "<内部地址>" in masked


def test_m01_safe_sql_adversarial_hardening() -> None:
    """验证 M01 安全加固：CTE 作用域遮蔽绕过、ROW/ARRAY(*)、锁子句、NATURAL JOIN、$$ 引号与 IPv6/SQLSTATE 脱敏。"""
    import tidaltolabs.safe_sql as pkg

    assert pkg.__version__ == "1.5.0"
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["org"],
        "properties": {"org": {"type": "string", "description": "组织", "example": "一厂"}},
    }
    tables = _sample_tables()

    # 1. 同名 CTE 遮蔽未授权物理表绕过必须被拦截（自引用与未递归右支均拒绝）
    shadow_res = check_query_static(
        "WITH secret_tbl AS (SELECT id FROM secret_tbl WHERE name = #{org}) SELECT id FROM secret_tbl",
        schema,
        tables,
    )
    assert not shadow_res.ok
    assert shadow_res.error_codes == ["TABLE_NOT_ALLOWED"]

    # 锚点分支非法自引用同样拒收，合法 WITH RECURSIVE（锚点查允许表，递归右支自引用）放行
    bad_rec = check_query_static(
        "WITH RECURSIVE r AS (SELECT id FROM r UNION ALL SELECT id FROM dim_org WHERE name = #{org}) SELECT id FROM r",
        schema,
        tables,
    )
    assert not bad_rec.ok
    assert bad_rec.error_codes == ["TABLE_NOT_ALLOWED"]

    ok_rec = check_query_static(
        "WITH RECURSIVE r AS (SELECT id FROM dim_org WHERE name = #{org} "
        "UNION ALL SELECT r.id FROM r) SELECT id FROM r",
        schema,
        tables,
    )
    assert ok_rec.ok

    # 2. blocked_columns 大写自动归一化 + 非 SELECT 位置的 Star（ROW(*)/ARRAY(*)）+ NATURAL JOIN + FOR UPDATE
    upper_blocked = [
        AllowedTableSpec(
            schema="dws",
            table="sec_tbl",
            catalog="lakehouse",
            blocked_columns=frozenset({"ID_CARD"}),
        )
    ]
    assert check_query_static(
        "SELECT id_card FROM sec_tbl WHERE org = #{org}", schema, upper_blocked
    ).error_codes == ["BLOCKED_COLUMN"]
    assert selects_star(parse_single_sql("SELECT ROW(*) FROM t")) is True
    assert selects_star(parse_single_sql("SELECT ARRAY(*) FROM t")) is True
    assert check_query_static(
        "SELECT ROW(*) FROM sec_tbl WHERE org = #{org}", schema, upper_blocked
    ).error_codes == ["STAR_PROJECTION_FORBIDDEN"]

    nat_res = check_query_static(
        "SELECT d.org_id FROM dws_health_summary d NATURAL JOIN dim_org WHERE d.org_name = #{org}",
        schema,
        tables,
    )
    assert nat_res.error_codes == ["NATURAL_JOIN_FORBIDDEN"]

    lock_res = check_query_static("SELECT id FROM dim_org WHERE name = #{org} FOR UPDATE", schema, tables)
    assert lock_res.error_codes == ["FORBIDDEN_SQL_CLAUSE"]

    # 3. 带 schema 限定列名重写时不注入同表名别名冲突，也不破坏 dws.dws_health_summary.org_id
    qual_res = check_query_static(
        "SELECT dws.dws_health_summary.org_id FROM dws.dws_health_summary WHERE org_name = #{org}",
        schema,
        tables,
    )
    assert qual_res.ok and qual_res.explain_sql is not None
    assert "AS `dws_health_summary`" not in qual_res.explain_sql

    # 4. PostgreSQL $$ / $tag$ 美元引号拦截 + 极端浮点数数量级守卫
    dollar_errs = validate_template("SELECT id FROM dim_org WHERE name = $$#{org}$$", schema)
    assert any("美元引号" in e for e in dollar_errs)
    assert any("美元引号" in e for e in validate_template("SELECT $tag$abc$tag$ FROM t WHERE x = #{org}", schema))

    num_schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["val"],
        "properties": {"val": {"type": "number", "description": "数值", "example": 1.0}},
    }
    assert coerce_params(num_schema, {"val": 0.0})["val"] == 0.0
    assert coerce_params(num_schema, {"val": 1e-7})["val"] == pytest.approx(1e-7)
    with pytest.raises(ValueError, match="数量级"):
        coerce_params(num_schema, {"val": 1e-300})
    with pytest.raises(ValueError, match="数量级"):
        coerce_params(num_schema, {"val": 1e300})

    # 5. IPv6 / user@host 脱敏与 PG SQLSTATE 归类
    masked_ipv6 = summarize_db_error(RuntimeError("connect failed for admin@db.internal at [2001:db8::1]:5432"))
    assert "2001:db8::1" not in masked_ipv6
    assert "admin@db.internal" not in masked_ipv6
    assert "<内部地址>" in masked_ipv6

    class _PgConnErr(Exception):
        pgcode = "08006"

    class _PgAuthErr(Exception):
        sqlstate = "28P01"

    class _PgPrivErr(Exception):
        sqlstate = "42501"

    assert "连接失败" in summarize_db_error(_PgConnErr("conn down"))
    assert "没有权限" in summarize_db_error(_PgAuthErr("bad pw"))
    assert "没有权限" in summarize_db_error(_PgPrivErr("permission denied"))

    # 6. 复审补测：Unicode 美元引号（$中$）、PG 整行引用绕过、压缩 IPv6、极值 minimum 与 3 分支递归 CTE
    unicode_dollar = validate_template("SELECT $中$#{org}$中$ AS x FROM dim_org", schema)
    assert any("美元引号" in e for e in unicode_dollar)

    pg_whole_row = check_query_static(
        "SELECT row_to_json(u) FROM sec_tbl u WHERE u.org = #{org}",
        schema,
        upper_blocked,
        dialect="postgres",
    )
    assert pg_whole_row.error_codes == ["WHOLE_ROW_REFERENCE_FORBIDDEN"]
    pg_tbl_row = check_query_static(
        "SELECT to_jsonb(sec_tbl) FROM sec_tbl WHERE org = #{org}",
        schema,
        upper_blocked,
        dialect="postgres",
    )
    assert pg_tbl_row.error_codes == ["WHOLE_ROW_REFERENCE_FORBIDDEN"]

    for ipv6_raw in (
        "::1",
        "::ffff:10.0.0.5",
        "::FFFF:10.0.0.5",
        "fe80::",
        "fe80::1:2",
        "2001:db8::8a2e:370:7334",
    ):
        m = summarize_db_error(RuntimeError(f"connect failed on {ipv6_raw} port 5432"))
        assert ipv6_raw not in m and "<内部地址>" in m and ".0.0.5" not in m and "7334" not in m

    bad_min_probs = validate_params_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"v": {"type": "number", "description": "num", "minimum": 1e100}},
        }
    )
    assert bad_min_probs

    rec3 = check_query_static(
        (
            "WITH RECURSIVE r AS ("
            "SELECT id FROM dim_org WHERE name = #{org} "
            "UNION ALL SELECT r.id FROM r "
            "UNION ALL SELECT r.id FROM r"
            ") SELECT id FROM r"
        ),
        schema,
        tables,
    )
    assert rec3.ok


def test_find_quoted_placeholders_and_clean_exports() -> None:
    """验证 find_quoted_placeholders 公开导出与词法转义兼容，且 __all__ 恰好 70 个符号且无下划线私有符号。"""
    import tidaltolabs.safe_sql as pkg

    assert pkg.__version__ == "1.5.0"
    assert len(pkg.__all__) == 70
    assert all(not name.startswith("_") or name == "__version__" for name in pkg.__all__)
    assert "find_quoted_placeholders" in pkg.__all__
    assert "AllowedTableSpec" in pkg.__all__
    assert "StaticCheckIssue" in pkg.__all__
    assert "StaticCheckErrorCode" in pkg.__all__
    assert "STATIC_CHECK_ERROR_CODES" in pkg.__all__
    assert "HiddenColumnSkipReason" in pkg.__all__
    assert "HIDDEN_COLUMN_SKIP_REASONS" in pkg.__all__
    assert "SafeSqlProfile" in pkg.__all__
    assert "DialectSpec" in pkg.__all__
    assert "DialectRegistry" in pkg.__all__
    assert "DEFAULT_DIALECT_REGISTRY" in pkg.__all__
    assert "build_default_dialect_registry" in pkg.__all__
    assert "LimitStyle" in pkg.__all__
    assert "StringEscapeStyle" in pkg.__all__
    assert "SqlAstGuardContext" in pkg.__all__
    assert "SqlAstGuardHook" in pkg.__all__
    assert "extract_referenced_tables" in pkg.__all__
    assert "FORBIDDEN_FUNCTIONS" in pkg.__all__
    assert "FORBIDDEN_FUNCTION_PREFIXES" in pkg.__all__
    assert "forbidden_function_calls" in pkg.__all__
    assert "forbidden_system_variables" in pkg.__all__
    assert "DialectLexFlags" in pkg.__all__
    assert "dialect_lex_flags" in pkg.__all__
    assert "iter_sql_tokens" in pkg.__all__
    assert "SqlToken" in pkg.__all__
    assert "strip_top_level_limit" in pkg.__all__
    assert not hasattr(pkg, "SpaceTable")
    assert not hasattr(pkg, "ExportLimitResult")
    assert not hasattr(pkg, "strip_or_preserve_export_limit")

    sql = (
        "SELECT * FROM t WHERE a = '#{in_single}' "
        "AND b = \"#{in_double}\" "
        "AND c = 'it\\'s #{escaped_single} ok' "
        "AND d = 'it''s #{doubled_single}' "
        "AND `#{in_backtick}` = #{unquoted}"
    )
    assert pkg.find_quoted_placeholders(sql) == [
        "in_single",
        "in_double",
        "escaped_single",
        "doubled_single",
        "in_backtick",
    ]
    assert pkg.find_quoted_placeholders("SELECT #{a} FROM t WHERE name = 'plain'") == []


def test_unresolved_tables_and_extract_referenced_tables() -> None:
    """验证未命中表诊断保留、extract_referenced_tables（CTE 剔除/去重排序/参数模板）与 pg/sr 简称。"""
    from tidaltolabs.safe_sql import extract_referenced_tables

    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["org"],
        "properties": {"org": {"type": "string", "description": "组织", "example": "一厂"}},
    }
    tables = _sample_tables()

    # 1. TABLE_NOT_ALLOWED 时同时保留已唯一命中表与小写去重排序的未命中表限定名
    mixed_res = check_query_static(
        "SELECT o.id, s.x, s2.y FROM dim_org o "
        "JOIN Secret_DB.Ghost_Tbl s ON o.id = s.id "
        "JOIN secret_db.ghost_tbl s2 ON o.id = s2.id "
        "JOIN other_tbl x ON o.id = x.id "
        "WHERE o.org_name = #{org}",
        schema,
        tables,
        default_catalog="lakehouse",
    )
    assert not mixed_res.ok
    assert "TABLE_NOT_ALLOWED" in mixed_res.error_codes
    assert [t.qualified_name for t in mixed_res.referenced_tables] == ["lakehouse.dim.dim_org"]
    assert mixed_res.unresolved_tables == ["other_tbl", "secret_db.ghost_tbl"]

    # 2. AMBIGUOUS_TABLE_REFERENCE 时同样保留已唯一命中表，歧义表不归入 unresolved_tables
    ambig_res = check_query_static(
        "SELECT o.id, d.x FROM dim_org o JOIN dup_tbl d ON o.id = d.id WHERE o.org_name = #{org}",
        schema,
        tables,
        default_catalog="lakehouse",
    )
    assert not ambig_res.ok
    assert ambig_res.error_codes == ["AMBIGUOUS_TABLE_REFERENCE"]
    assert [t.qualified_name for t in ambig_res.referenced_tables] == ["lakehouse.dim.dim_org"]
    assert ambig_res.unresolved_tables == []

    # 3. extract_referenced_tables 纯 SQL：自动剔除多层 CTE、多表去重排序并补全 default_catalog
    pure_sql = (
        "WITH c1 AS (SELECT id FROM DWS.Orders), "
        "c2 AS (SELECT c1.id FROM c1 JOIN dim.Dim_Org o ON c1.id = o.id) "
        "SELECT c2.id FROM c2 "
        "JOIN dws.orders o2 ON c2.id = o2.id "
        "JOIN other_cat.ods.Logs l ON c2.id = l.id"
    )
    assert extract_referenced_tables(pure_sql, default_catalog="lakehouse") == (
        "lakehouse.dim.dim_org",
        "lakehouse.dws.orders",
        "other_cat.ods.logs",
    )
    assert extract_referenced_tables(pure_sql, dialect="sr", default_catalog="lakehouse") == (
        "lakehouse.dim.dim_org",
        "lakehouse.dws.orders",
        "other_cat.ods.logs",
    )

    # 4. extract_referenced_tables 带参数模板（sr / SR 简称）
    param_sql = (
        "WITH filtered AS (SELECT id, org_id FROM dws.Orders WHERE org_name = #{org}) "
        "SELECT f.id FROM filtered f JOIN dim.org o ON f.org_id = o.id"
    )
    assert extract_referenced_tables(param_sql, schema, dialect="SR", default_catalog="lakehouse") == (
        "lakehouse.dim.org",
        "lakehouse.dws.orders",
    )

    # 5. pg / PG 两段式方言简称：不补全 default_catalog，且与 postgres 全称一致
    pg_sql = (
        "WITH cte AS (SELECT id FROM Public.Users WHERE name = #{org}) "
        "SELECT id FROM cte JOIN public.orders o ON cte.id = o.user_id"
    )
    expected_pg = ("public.orders", "public.users")
    assert extract_referenced_tables(pg_sql, schema, dialect="pg", default_catalog="lakehouse") == expected_pg
    assert extract_referenced_tables(pg_sql, schema, dialect="PG", default_catalog="lakehouse") == expected_pg
    assert extract_referenced_tables(pg_sql, schema, dialect="postgres", default_catalog="lakehouse") == expected_pg

    # 6. check_query_static 支持 pg / sr 简称
    pg_tables = [AllowedTableSpec(schema="public", table="users")]
    pg_check = check_query_static(
        "SELECT id FROM public.users WHERE name = #{org}",
        schema,
        pg_tables,
        dialect="pg",
        default_catalog="lakehouse",
    )
    assert pg_check.ok
    assert pg_check.explain_sql is not None
    assert "lakehouse" not in pg_check.explain_sql

    sr_check = check_query_static(
        "SELECT id FROM dim_org WHERE name = #{org}",
        schema,
        tables,
        dialect="sr",
        default_catalog="lakehouse",
    )
    assert sr_check.ok
    assert sr_check.explain_sql is not None
    assert "`lakehouse`.`dim`.`dim_org`" in sr_check.explain_sql
