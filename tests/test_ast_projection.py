"""M16 `safe-sql[ast]` 多方言 SELECT 物理列提取与条件隐藏列注入原语测试。"""

from __future__ import annotations

import pytest

from tidaltolabs.safe_sql import (
    HiddenColumnSpec,
    extract_select_physical_columns,
    inject_hidden_select_columns,
)


@pytest.mark.parametrize("dialect", ["starrocks", "mysql", "postgres", "postgresql", "duckdb"])
def test_extract_select_physical_columns_multidialect_unwrap(dialect: str) -> None:
    """验证 4 大方言下剥离别名、括号、CAST/TRY_CAST 及表达式混合位精确映射。"""
    cast_expr = "emp_id::text" if dialect in ("postgres", "postgresql", "duckdb") else "CAST(emp_id AS CHAR)"
    quote = '"' if dialect in ("postgres", "postgresql", "duckdb") else "`"
    sql = (
        f"SELECT {quote}User_Name{quote} AS user_name, "
        f"(({cast_expr})) AS emp_id_str, "
        f"dept_id, "
        f"COUNT(*) OVER() AS total_cnt, "
        f"salary + 100 AS gross "
        f"FROM t_employee"
    )
    cols = extract_select_physical_columns(sql, dialect=dialect, expected_count=5)
    assert cols == ["user_name", "emp_id", "dept_id", "", ""]


def test_extract_select_physical_columns_fail_safe_boundaries() -> None:
    """验证遇星号、UNION、CTE 禁用、列数不匹配与非法 SQL 时安全回退。"""
    assert extract_select_physical_columns("SELECT a, * FROM t", expected_count=2) == ["", ""]
    assert extract_select_physical_columns("SELECT t.*, b FROM t") == ["", ""]
    assert extract_select_physical_columns(
        "SELECT a FROM t1 UNION ALL SELECT a FROM t2",
        expected_count=1,
    ) == [""]
    assert extract_select_physical_columns(
        "WITH c AS (SELECT id FROM t) SELECT id FROM c",
        allow_cte=True,
        expected_count=1,
    ) == ["id"]
    assert extract_select_physical_columns(
        "WITH c AS (SELECT id FROM t) SELECT id FROM c",
        allow_cte=False,
        expected_count=1,
    ) == [""]
    assert extract_select_physical_columns("SELECT a, b FROM t", expected_count=3) == ["", "", ""]
    assert extract_select_physical_columns("", expected_count=2) == ["", ""]
    assert extract_select_physical_columns("SELECT a FROM t; SELECT b FROM t", expected_count=1) == [""]
    assert extract_select_physical_columns("SELECT a FROM t", expected_count=0) == []


@pytest.mark.parametrize("dialect", ["starrocks", "mysql", "postgres", "duckdb"])
def test_inject_hidden_select_columns_single_and_join_multidialect(dialect: str) -> None:
    """验证单表无别名、多表 JOIN 保留驱动表原引号大小写及候选列顺序注入与二次回环校验。"""
    specs = [
        HiddenColumnSpec(
            alias="_hidden_emp_uid",
            candidate_columns=("emp_uid", "user_id"),
            satisfied_by_names=frozenset({"emp_uid", "user_id"}),
        ),
        HiddenColumnSpec(
            alias="_hidden_org_code",
            candidate_columns=("org_code", "dept_code"),
            satisfied_by_all_groups=((frozenset({"org_code", "dept_code"}), frozenset({"org_name", "dept_name"})),),
        ),
    ]

    # 1. 单表无别名：不强制加表限定符，按优先级选中 user_id 与 org_code
    res_single = inject_hidden_select_columns(
        "SELECT emp_name FROM hr_employee WHERE status = 1",
        available_columns=("emp_name", "user_id", "org_code"),
        specs=specs,
        dialect=dialect,
        driver_table_names=("hr_employee",),
    )
    assert res_single.skipped_reason is None
    assert res_single.injected_aliases == ("_hidden_emp_uid", "_hidden_org_code")
    assert res_single.injected_mapping == {"_hidden_emp_uid": "user_id", "_hidden_org_code": "org_code"}
    assert extract_select_physical_columns(res_single.sql, dialect=dialect, expected_count=3) == [
        "emp_name",
        "user_id",
        "org_code",
    ]

    # 2. JOIN 无显式别名时保留驱动表原未引号 Identifier（避免 PostgreSQL/DuckDB 强行加双引号导致表名大小写失效）
    res_join = inject_hidden_select_columns(
        "SELECT MyEmp.emp_name, d.dept_name FROM MyEmp LEFT JOIN dim_dept d ON MyEmp.dept_id = d.id",
        available_columns=("emp_name", "emp_uid", "org_code"),
        specs=specs,
        dialect=dialect,
    )
    assert res_join.skipped_reason is None
    assert '"MyEmp".' not in res_join.sql
    assert "`MyEmp`." not in res_join.sql
    assert "MyEmp." in res_join.sql
    assert extract_select_physical_columns(res_join.sql, dialect=dialect, expected_count=4) == [
        "emp_name",
        "dept_name",
        "emp_uid",
        "org_code",
    ]


def test_inject_hidden_select_columns_guards_blocked_and_subquery_and_fail_safe() -> None:
    """验证敏感列阻断、满足性跳过、防歧义 JOIN 拦截、不误伤标量子查询及非法 alias 拒收。"""
    specs = [
        HiddenColumnSpec(
            alias="_hidden_uid",
            candidate_columns=("secret_id", "public_id"),
            satisfied_by_names=frozenset({"public_id"}),
        ),
        HiddenColumnSpec(
            alias="_hidden_org",
            candidate_columns=("org_code",),
            satisfied_by_all_groups=((frozenset({"org_code"}), frozenset({"org_name"})),),
        ),
    ]

    # 1. 非法 alias 抛 ValueError 防注入
    with pytest.raises(ValueError, match="非法"):
        inject_hidden_select_columns(
            "SELECT a FROM t",
            available_columns=("a", "org_code"),
            specs=[HiddenColumnSpec(alias="bad; DROP TABLE t--", candidate_columns=("org_code",))],
        )

    # 2. blocked_columns 不得穿透：secret_id 被剔除后顺延选择 public_id；satisfied_by_all_groups 未全满足则仍注入
    res_blocked = inject_hidden_select_columns(
        "SELECT org_code FROM emp",
        available_columns=("secret_id", "public_id", "org_code"),
        blocked_columns=("secret_id",),
        specs=specs,
    )
    assert res_blocked.injected_mapping == {"_hidden_uid": "public_id", "_hidden_org": "org_code"}

    # 3. satisfied_by_all_groups 全满足时跳过
    res_sat = inject_hidden_select_columns(
        "SELECT public_id, org_code, org_name FROM emp",
        available_columns=("public_id", "org_code", "org_name"),
        specs=specs,
    )
    assert res_sat.injected_aliases == ()
    assert res_sat.skipped_reason == "ALREADY_SATISFIED_OR_UNAVAILABLE"

    # 4. 投影含标量子查询内聚合（如 MAX）但外层无聚合/窗口 -> 不得误杀，应正常注入
    res_scalar_sub = inject_hidden_select_columns(
        "SELECT emp_name, (SELECT MAX(d.id) FROM dim_dept d) AS max_d FROM emp",
        available_columns=("emp_name", "public_id", "org_code"),
        specs=specs,
    )
    assert res_scalar_sub.injected_aliases == ("_hidden_uid", "_hidden_org")

    # 5. 自连接 / NATURAL JOIN / 外层聚合 / CTE / SELECT * -> 安全回退原 SQL
    for unsafe_sql, expected_reason in [
        ("SELECT e.name FROM emp e JOIN emp e2 ON e.id = e2.mgr_id", None),  # 不同别名可安全限定 e.
        ("SELECT emp.name FROM emp JOIN emp e2 ON emp.id = e2.mgr_id", "UNSAFE_JOIN"),
        ("SELECT name FROM emp NATURAL JOIN dept", "UNSAFE_JOIN"),
        ("SELECT COUNT(*) AS cnt FROM emp", "HAS_AGG_OR_WINDOW"),
        ("SELECT ROW_NUMBER() OVER (ORDER BY id) AS rn FROM emp", "HAS_AGG_OR_WINDOW"),
        ("SELECT * FROM emp", "SELECTS_STAR"),
        ("WITH c AS (SELECT name FROM emp) SELECT name FROM c", "UNSUPPORTED_SELECT_CLAUSE"),
        ("SELECT name FROM other_tbl", "DRIVER_TABLE_MISMATCH"),
    ]:
        res = inject_hidden_select_columns(
            unsafe_sql,
            available_columns=("name", "public_id", "org_code"),
            specs=specs,
            driver_table_names=("emp",),
        )
        if expected_reason is None:
            assert res.skipped_reason is None and "_hidden_uid" in res.injected_aliases
        else:
            assert res.sql == unsafe_sql
            assert res.injected_aliases == ()
            assert res.skipped_reason == expected_reason

    # 6. 防别名欺骗（'fake' AS _hidden_uid / 'fake' AS public_id）、防 JOIN 副表同名跳过、ORDER BY 聚合拦截
    res_spoof = inject_hidden_select_columns(
        "SELECT 'fake' AS _hidden_uid, 'fake2' AS public_id, name FROM emp",
        available_columns=("name", "public_id", "org_code"),
        specs=specs,
    )
    assert res_spoof.injected_aliases == ("_hidden_uid", "_hidden_org")

    res_join_sub = inject_hidden_select_columns(
        "SELECT e.name, d.public_id AS dept_pub, d.org_code FROM emp e JOIN dept d ON e.dept_id = d.id",
        available_columns=("name", "public_id", "org_code"),
        specs=specs,
        driver_table_names=("emp",),
    )
    assert res_join_sub.injected_aliases == ("_hidden_uid", "_hidden_org")
    assert "e.`public_id` AS _hidden_uid" in res_join_sub.sql

    res_order_agg = inject_hidden_select_columns(
        "SELECT name FROM emp ORDER BY COUNT(*)",
        available_columns=("name", "public_id"),
        specs=specs,
    )
    assert res_order_agg.skipped_reason == "HAS_AGG_OR_WINDOW"
    assert res_order_agg.sql == "SELECT name FROM emp ORDER BY COUNT(*)"

    # 7. DuckDB COLUMNS(...) 在外层投影触发 SELECTS_STAR 回退；子查询内 COLUMNS(...) 不穿透外层判定
    assert extract_select_physical_columns("SELECT u.COLUMNS('.*') FROM emp u", dialect="duckdb") == [""]
    res_dyn = inject_hidden_select_columns(
        "SELECT u.COLUMNS('.*') FROM emp u",
        available_columns=("name", "public_id"),
        specs=specs,
        dialect="duckdb",
    )
    assert res_dyn.skipped_reason == "SELECTS_STAR"
    assert res_dyn.sql == "SELECT u.COLUMNS('.*') FROM emp u"

    res_sub_dyn = inject_hidden_select_columns(
        "SELECT emp_name, (SELECT COLUMNS('.*') FROM dept LIMIT 1) AS x FROM emp",
        available_columns=("emp_name", "public_id", "org_code"),
        specs=specs,
        dialect="duckdb",
    )
    assert res_sub_dyn.skipped_reason is None
    assert res_sub_dyn.injected_aliases == ("_hidden_uid", "_hidden_org")
