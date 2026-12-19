"""safe-sql 顶层 LIMIT / FETCH / ORDER BY 方言感知词法扫描与剥离单元测试。"""

from __future__ import annotations

from tidaltolabs.safe_sql import (
    scan_top_level_order_and_limit,
    strip_top_level_limit,
    strip_trailing_sql_comments,
)


def test_strip_trailing_sql_comments_preserves_string_literals_and_dollar_quotes() -> None:
    """单引号/PG 美元引号内的 `--`、`#` 与 `/* */` 绝对不可误剥，仅剥离真实尾部注释。"""
    s1 = "100 -- 预览行数 'quote'\n# mysql\n/* tail */  "
    assert strip_trailing_sql_comments(s1, dialect="mysql") == "100"

    # ANSI/PG 方言默认不把 `#` 当注释
    s_pg_hash = "SELECT a #>> '{k}' FROM t -- tail"
    assert strip_trailing_sql_comments(s_pg_hash, dialect="postgres") == "SELECT a #>> '{k}' FROM t"

    s2 = "'abc -- keep /* not comment */'  -- real tail"
    assert strip_trailing_sql_comments(s2) == "'abc -- keep /* not comment */'"

    s3 = "'it''s -- ok' /* block */"
    assert strip_trailing_sql_comments(s3) == "'it''s -- ok'"

    s4 = "$tag$keep -- comment /* and */ ORDER BY LIMIT 1$tag$ -- strip me"
    assert strip_trailing_sql_comments(s4, dialect="postgres") == (
        "$tag$keep -- comment /* and */ ORDER BY LIMIT 1$tag$"
    )


def test_scan_top_level_order_and_limit_dialects_and_nesting() -> None:
    """验证各 SQL 方言 LIMIT/FETCH/OFFSET、中间注释、引号与美元引号保护及 UNION/EXCEPT 重置。"""
    sc1 = scan_top_level_order_and_limit("SELECT id, name FROM t ORDER /* mid */ BY score DESC LIMIT /* c */ 20;")
    assert sc1.has_order_by is True
    assert sc1.clause_kind == "limit"
    assert sc1.limit_count == 20
    assert sc1.offset == 0
    assert sc1.trailing_semicolon == ";"
    assert sc1.limit_start is not None and sc1.limit_end is not None

    # MySQL `#` 行注释
    sc2 = scan_top_level_order_and_limit("SELECT * FROM t LIMIT 50 /* c */ OFFSET 100 # tail", dialect="mysql")
    assert sc2.has_order_by is False
    assert sc2.clause_kind == "limit"
    assert sc2.limit_count == 50
    assert sc2.offset == 100

    sc3 = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id LIMIT 10, 25")
    assert sc3.has_order_by is True
    assert sc3.clause_kind == "limit"
    assert sc3.offset == 10
    assert sc3.limit_count == 25

    # OFFSET N ROW[S] LIMIT M 与 LIMIT M OFFSET N ROW[S]
    sc_pg_off = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id OFFSET 10 ROWS LIMIT 20;")
    assert sc_pg_off.offset == 10
    assert sc_pg_off.limit_count == 20
    assert sc_pg_off.clause_kind == "limit"
    assert sc_pg_off.trailing_semicolon == ";"

    sc_pg_off_post = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id LIMIT 20 OFFSET 10 ROW")
    assert sc_pg_off_post.offset == 10
    assert sc_pg_off_post.limit_count == 20
    assert sc_pg_off_post.clause_kind == "limit"

    # ANSI FETCH FIRST / NEXT [N] ROW[S] ONLY | WITH TIES
    sc_fetch = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id FETCH FIRST 15 ROWS ONLY;")
    assert sc_fetch.clause_kind == "fetch"
    assert sc_fetch.limit_count == 15
    assert sc_fetch.offset == 0
    assert sc_fetch.trailing_semicolon == ";"

    sc_fetch_one = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id FETCH NEXT ROW WITH TIES")
    assert sc_fetch_one.clause_kind == "fetch"
    assert sc_fetch_one.limit_count == 1
    assert sc_fetch_one.offset == 0

    # 列名 `limit` 不得遮挡后续 `OFFSET 10 ROWS FETCH FIRST 20 ROWS ONLY`
    sc_col_limit = scan_top_level_order_and_limit(
        "SELECT limit FROM t ORDER BY id OFFSET 10 ROWS FETCH FIRST 20 ROWS ONLY;"
    )
    assert sc_col_limit.clause_kind == "fetch"
    assert sc_col_limit.offset == 10
    assert sc_col_limit.limit_count == 20
    assert sc_col_limit.trailing_semicolon == ";"

    sc_all = scan_top_level_order_and_limit("SELECT * FROM t ORDER BY id LIMIT ALL")
    assert sc_all.limit_start is not None
    assert sc_all.limit_count is None
    assert sc_all.clause_kind == "limit"

    # MySQL 方言引号反斜杠转义与反引号保护（MySQL 不启用美元引号）
    quoted_mysql = (
        r"""SELECT 'it\'s LIMIT 1', "col\\", `tbl``LIMIT`, $1 """
        "AS order_id, ROW_NUMBER() OVER (ORDER BY id) FROM t WHERE LIMIT_FLAG = 1"
    )
    sc_quoted_mysql = scan_top_level_order_and_limit(quoted_mysql, dialect="mysql")
    assert sc_quoted_mysql.limit_start is None
    assert sc_quoted_mysql.has_order_by is False
    assert sc_quoted_mysql.clause_kind is None

    # MySQL 不将 `$$` 视为美元引号定界符
    sc_mysql_dollar = scan_top_level_order_and_limit("SELECT '$$', id FROM t LIMIT 4", dialect="mysql")
    assert sc_mysql_dollar.limit_count == 4
    sc_mysql_dollar_bare = scan_top_level_order_and_limit("SELECT $$ FROM t LIMIT 8", dialect="mysql")
    assert sc_mysql_dollar_bare.limit_count == 8

    # PG 美元引号保护；且 PG 不把反引号当引号
    sc_pg_dollar = scan_top_level_order_and_limit("SELECT $$foo ORDER BY LIMIT 9$$ FROM t", dialect="postgres")
    assert sc_pg_dollar.limit_start is None
    assert sc_pg_dollar.has_order_by is False
    sc_pg_backtick = scan_top_level_order_and_limit("SELECT a ` b FROM t LIMIT 9", dialect="postgres")
    assert sc_pg_backtick.limit_count == 9

    # 行注释识别独立 `\r` 与 `\r\n`
    sc_cr = scan_top_level_order_and_limit("SELECT id FROM t -- c\rLIMIT 5")
    assert sc_cr.limit_count == 5
    assert strip_top_level_limit("SELECT id FROM t -- c\rLIMIT 5") == "SELECT id FROM t"

    # PG / DuckDB 嵌套块注释深度计数
    for nested_dialect in ("postgres", "duckdb"):
        sc_nested_cmt = scan_top_level_order_and_limit(
            "SELECT id FROM t /* outer /* inner */ LIMIT 10 */",
            dialect=nested_dialect,
        )
        assert sc_nested_cmt.limit_start is None
        sc_nested_real = scan_top_level_order_and_limit(
            "SELECT id FROM t /* outer /* inner */ still comment */ LIMIT 6",
            dialect=nested_dialect,
        )
        assert sc_nested_real.limit_count == 6

    # FETCH 兼容可选括号整数：`FETCH FIRST (5) ROWS ONLY`
    sc_fetch_paren = scan_top_level_order_and_limit("SELECT id FROM t ORDER BY id FETCH FIRST (5) ROWS ONLY;")
    assert sc_fetch_paren.clause_kind == "fetch"
    assert sc_fetch_paren.limit_count == 5
    assert sc_fetch_paren.trailing_semicolon == ";"
    assert strip_top_level_limit("SELECT id FROM t ORDER BY id FETCH FIRST (5) ROWS ONLY;") == (
        "SELECT id FROM t ORDER BY id;"
    )

    # ANSI/PG 方言默认关闭 `\` 转义，`'C:\'` 正确闭合；独立 `E'...'` 开启转义，但 `LIKE'C:\'` 不误伤
    sc_win_path = scan_top_level_order_and_limit(r"SELECT * FROM t WHERE p = 'C:\' LIMIT 5")
    assert sc_win_path.limit_count == 5

    sc_like_path = scan_top_level_order_and_limit(r"SELECT * FROM t WHERE p LIKE'C:\' LIMIT 7")
    assert sc_like_path.limit_count == 7

    sc_pg_e = scan_top_level_order_and_limit(r"SELECT E'it\'s LIMIT 99' FROM t LIMIT 3", dialect="postgres")
    assert sc_pg_e.limit_count == 3

    sc_pg_hash_op = scan_top_level_order_and_limit("SELECT doc #>> '{a,b}' FROM t LIMIT 6", dialect="postgres")
    assert sc_pg_hash_op.limit_count == 6

    # 非尾部 LIMIT 后接非常规非数字表达式触发安全回退
    sc_bad_tail = scan_top_level_order_and_limit("SELECT * FROM t LIMIT abc")
    assert sc_bad_tail.limit_start is None
    assert sc_bad_tail.clause_kind is None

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


def test_strip_top_level_limit_offsets_and_comments() -> None:
    """验证 strip_top_level_limit 前导空白偏移精确、残留注释清理与分号保留控制。"""
    assert strip_top_level_limit("SELECT a FROM t") == "SELECT a FROM t"
    assert strip_top_level_limit("  ") == "  "

    # 前导空白不导致偏移错位，且清除剥离后残留行注释避免吞掉分号
    sql_leading = "   SELECT dept, amt FROM sales ORDER BY amt DESC -- 排序\nLIMIT 20; -- preview"
    assert strip_top_level_limit(sql_leading) == "   SELECT dept, amt FROM sales ORDER BY amt DESC;"
    assert strip_top_level_limit(sql_leading, preserve_semicolon=False) == (
        "   SELECT dept, amt FROM sales ORDER BY amt DESC"
    )

    # 剥离前置 OFFSET + FETCH
    sql_fetch = "SELECT limit FROM t ORDER BY id OFFSET 10 ROWS FETCH FIRST 20 ROWS ONLY;"
    assert strip_top_level_limit(sql_fetch) == "SELECT limit FROM t ORDER BY id;"

    # 剥离前置 OFFSET + LIMIT
    sql_pg_off = "SELECT dept FROM sales ORDER BY amt DESC OFFSET 10 ROW LIMIT 20;"
    assert strip_top_level_limit(sql_pg_off) == "SELECT dept FROM sales ORDER BY amt DESC;"

    # 复用预扫描结果
    sql_mysql = "SELECT a FROM t LIMIT 50 # c"
    pre_scan = scan_top_level_order_and_limit(sql_mysql, dialect="mysql")
    assert strip_top_level_limit(sql_mysql, dialect="mysql", scan=pre_scan) == "SELECT a FROM t"
