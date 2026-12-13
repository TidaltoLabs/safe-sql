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
