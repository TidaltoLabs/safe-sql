"""safe-sql 顶层 LIMIT / ORDER BY 词法扫描与导出剥离单元测试。"""

from __future__ import annotations

import re

from tidaltolabs.safe_sql import (
    scan_top_level_order_and_limit,
    strip_or_preserve_export_limit,
    strip_trailing_sql_comments,
)


def test_strip_trailing_sql_comments_preserves_string_literals_and_dollar_quotes() -> None:
    """单引号/PG 美元引号内的 `--`、`#` 与 `/* */` 绝对不可误剥，仅剥离真实尾部注释。"""
    s1 = "100 -- 预览行数 'quote'\n# mysql\n/* tail */  "
    assert strip_trailing_sql_comments(s1) == "100"

    s2 = "'abc -- keep /* not comment */'  -- real tail"
    assert strip_trailing_sql_comments(s2) == "'abc -- keep /* not comment */'"

    s3 = "'it''s -- ok' /* block */"
    assert strip_trailing_sql_comments(s3) == "'it''s -- ok'"

    s4 = "$tag$keep -- comment /* and */ ORDER BY LIMIT 1$tag$ -- strip me"
    assert strip_trailing_sql_comments(s4) == "$tag$keep -- comment /* and */ ORDER BY LIMIT 1$tag$"


def test_scan_top_level_order_and_limit_dialects_and_nesting() -> None:
    """验证各 SQL 方言 LIMIT/OFFSET、中间注释、引号与美元引号保护、窗口函数边界与 UNION/EXCEPT 重置。"""
    sc1 = scan_top_level_order_and_limit("SELECT id, name FROM t ORDER /* mid */ BY score DESC LIMIT /* c */ 20;")
    assert sc1.has_order_by is True
    assert sc1.limit_count == 20
    assert sc1.offset == 0
    assert sc1.trailing_semicolon == ";"
    assert sc1.limit_start is not None and sc1.limit_end is not None

    sc2 = scan_top_level_order_and_limit("SELECT * FROM t LIMIT 50 /* c */ OFFSET 100 # tail")
    assert sc2.has_order_by is False
    assert sc2.limit_count == 50
    assert sc2.offset == 100

    sc3 = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id LIMIT 10, 25")
    assert sc3.has_order_by is True
    assert sc3.offset == 10
    assert sc3.limit_count == 25

    # PostgreSQL 前置 OFFSET M LIMIT N
    sc_pg_off = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id OFFSET 10 LIMIT 20;")
    assert sc_pg_off.offset == 10
    assert sc_pg_off.limit_count == 20
    assert sc_pg_off.trailing_semicolon == ";"

    sc_all = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id LIMIT ALL")
    assert sc_all.limit_start is not None
    assert sc_all.limit_count is None

    # 引号内反斜杠（单引号）、双引号结尾反斜杠（ANSI 不转义）、反引号及美元引号边界保护
    quoted = (
        r"""SELECT 'it\'s LIMIT 1', "col\\", `tbl``LIMIT`, $$foo ORDER BY LIMIT 9$$, $1 """
        "AS order_id, ROW_NUMBER() OVER (ORDER BY id) FROM t WHERE LIMIT_FLAG = 1"
    )
    sc_quoted = scan_top_level_order_and_limit(quoted)
    assert sc_quoted.limit_start is None
    assert sc_quoted.has_order_by is False

    # 非尾部 LIMIT 后接非常规非数字表达式触发安全回退
    sc_bad_tail = scan_top_level_order_and_limit("SELECT * FROM t LIMIT abc")
    assert sc_bad_tail.limit_start is None

    # 字符串/注释/子查询/CTE 内含 LIMIT 不得误识别为外层 LIMIT
    nested = (
        "WITH top10 AS (SELECT id FROM t ORDER BY amt DESC LIMIT 10) "
        "SELECT id, 'SELECT 1 LIMIT 5' AS txt FROM top10 /* LIMIT 99 */"
    )
    sc_nested = scan_top_level_order_and_limit(nested)
    assert sc_nested.limit_start is None
    assert sc_nested.has_order_by is False

    # UNION / EXCEPT 重置外层状态
    union_sql = "(SELECT a FROM t1 ORDER BY a) EXCEPT SELECT a FROM t2 LIMIT 20"
    sc_union = scan_top_level_order_and_limit(union_sql)
    assert sc_union.has_order_by is False
    assert sc_union.limit_count == 20


def test_strip_or_preserve_export_limit_policy() -> None:
    """验证导出 Top-N 意图保留、自定义正则联动数字阈值、前导行注释分号保留及剥离边界。"""
    # 无 LIMIT 原样返回
    assert strip_or_preserve_export_limit("SELECT a FROM t").sql == "SELECT a FROM t"

    sql_top20 = "SELECT dept, amt FROM sales ORDER BY amt DESC -- 排序\nLIMIT 20; -- preview"
    res_strip = strip_or_preserve_export_limit(sql_top20, user_goal="导出全部部门明细")
    assert res_strip.limit_mode == "full_export_capped"
    assert res_strip.stripped_preview_limit == 20
    # 剥离尾注释后再补分号，分号不会被 `-- 排序` 吞入行注释
    assert res_strip.sql == "SELECT dept, amt FROM sales ORDER BY amt DESC;"

    res_keep = strip_or_preserve_export_limit(sql_top20, user_goal="查看消费前20名排行")
    assert res_keep.limit_mode == "preserved_top_n"
    assert res_keep.top_n_limit == 20
    assert res_keep.sql == sql_top20

    # MySQL offset=0 语法保留 Top-N + 显式 500 边界放宽 + query_code 传参
    res_mysql_zero = strip_or_preserve_export_limit(
        "SELECT dept, amt FROM sales ORDER BY amt DESC LIMIT 0, 500",
        query_code="top 500",
    )
    assert res_mysql_zero.limit_mode == "preserved_top_n"
    assert res_mysql_zero.top_n_limit == 500

    res_over_500 = strip_or_preserve_export_limit(
        "SELECT dept, amt FROM sales ORDER BY amt DESC LIMIT 501",
        user_goal="top 501",
    )
    assert res_over_500.limit_mode == "full_export_capped"

    # 前置 OFFSET 10 LIMIT 20 必须整体剥离并视为分页（不误留 Top-N）
    res_pg_off = strip_or_preserve_export_limit(
        "SELECT dept FROM sales ORDER BY amt DESC OFFSET 10 LIMIT 20;",
        user_goal="前20名",
    )
    assert res_pg_off.limit_mode == "full_export_capped"
    assert res_pg_off.sql == "SELECT dept FROM sales ORDER BY amt DESC;"

    # 自定义意图正则直接从匹配片段提取显式数字上限（支持 > 100 如 200）
    custom_res = strip_or_preserve_export_limit(
        "SELECT x FROM t ORDER BY x LIMIT 200",
        user_goal="head 200",
        top_n_intent_pattern=re.compile(r"head\s+\d+", re.IGNORECASE),
    )
    assert custom_res.limit_mode == "preserved_top_n"
    assert strip_or_preserve_export_limit("  ").sql == ""
