"""tidaltolabs-safe-sql 完整单元测试与黄金契约验证。"""

from __future__ import annotations

import math

import pytest

from tidaltolabs.safe_sql import (
    INT64_MAX,
    SpaceTable,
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


def _sample_tables() -> list[SpaceTable]:
    return [
        SpaceTable(
            asset_id=101,
            asset_code="dws_health_summary",
            table_name="dws_health_summary",
            schema="dws",
            catalog="lakehouse",
            datasource_code="sr-prod",
            blocked_columns=frozenset({"id_card", "phone"}),
        ),
        SpaceTable(
            asset_id=102,
            asset_code="dim_org",
            table_name="dim_org",
            schema="dim",
            catalog="lakehouse",
            datasource_code="sr-prod",
        ),
        SpaceTable(
            asset_id=103,
            asset_code="ods_dup",
            table_name="dup_tbl",
            schema="ods_a",
            catalog="lakehouse",
            datasource_code="sr-prod",
        ),
        SpaceTable(
            asset_id=104,
            asset_code="dwd_dup",
            table_name="dup_tbl",
            schema="dwd_b",
            catalog="lakehouse",
            datasource_code="sr-other",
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
    """覆盖静态校验成功重写、CTE 放行、表函数拒收、敏感列拦截、跨源与多库歧义。"""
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
    )
    assert ok_res.ok
    assert ok_res.datasource_code == "sr-prod"
    assert ok_res.asset_ids == [101, 102]
    assert ok_res.explain_sql is not None
    assert "`lakehouse`.`dws`.`dws_health_summary`" in ok_res.explain_sql
    assert "`lakehouse`.`dim`.`dim_org`" in ok_res.explain_sql

    # 敏感列与 SELECT * 拦截
    pii_res = check_query_static(
        "SELECT id_card FROM dws_health_summary WHERE org_name = #{org}",
        schema,
        tables,
    )
    assert not pii_res.ok and "identifier / pii / secret" in pii_res.problems[0]

    star_res = check_query_static(
        "SELECT * FROM dws_health_summary WHERE org_name = #{org}",
        schema,
        tables,
    )
    assert not star_res.ok and "SELECT *" in star_res.problems[0]

    # 表函数与嵌套 WITH 拦截
    fn_res = check_query_static(
        "SELECT id FROM FILES('path' = 'a') WHERE x = #{org}",
        schema,
        tables,
    )
    assert not fn_res.ok and "不支持表函数" in fn_res.problems[0]

    sub_with = check_query_static(
        "SELECT * FROM (WITH inner_t AS (SELECT 1) SELECT * FROM dim_org WHERE name = #{org}) sub",
        schema,
        tables,
    )
    assert not sub_with.ok and "最外层" in sub_with.problems[0]

    # 非 SELECT 语句与 DML
    dml_res = check_query_static("DELETE FROM dim_org WHERE name = #{org}", schema, tables)
    assert not dml_res.ok and "只能是查询" in dml_res.problems[0]

    # 多库同名歧义与跨数据源阻断
    amb_res = check_query_static("SELECT id FROM dup_tbl WHERE name = #{org}", schema, tables)
    assert not amb_res.ok and "有歧义" in amb_res.problems[0]

    cross_ds = check_query_static(
        "SELECT a.id FROM dim_org a JOIN dwd_b.dup_tbl b ON a.id = b.id WHERE a.name = #{org}",
        schema,
        tables,
    )
    assert not cross_ds.ok and "同一个数据源" in cross_ds.problems[0]

    # 缺失 schema 与无表空间
    assert not check_query_static("SELECT id FROM dim_org WHERE name = #{org}", schema, []).ok
    no_schema = [SpaceTable(1, "x", "x_tbl", None, "lakehouse", "sr-prod")]
    assert not check_query_static("SELECT id FROM x_tbl WHERE name = #{org}", schema, no_schema).ok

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
