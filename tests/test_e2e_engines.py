"""safe-sql 真实数据库引擎端到端验证（SQLite3 + DuckDB 内存实例）。"""

from __future__ import annotations

import sqlite3

import duckdb

from tidaltolabs.safe_sql import (
    AllowedTableSpec,
    check_query_static,
    render_template,
    strip_top_level_limit,
)


def test_e2e_sqlite3_real_execution_and_security_guards() -> None:
    """在真实 sqlite3 内存库中验证静态校验、字面量渲染、GLOB 零误杀、高危拦截与 LIMIT 剥离。"""
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, phone TEXT, score REAL, active INTEGER)"
        )
        conn.executemany(
            "INSERT INTO users (id, name, phone, score, active) VALUES (?, ?, ?, ?, ?)",
            [
                (1, "Alice", "13800000001", 95.5, 1),
                (2, "Bob", "13800000002", 80.0, 0),
                (3, "Aaron", "13800000003", 88.25, 1),
            ],
        )

        spec = AllowedTableSpec(
            schema=None,
            table="users",
            columns=frozenset({"id", "name", "score", "active"}),
            blocked_columns=frozenset({"phone"}),
        )
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["active", "min_score"],
            "properties": {
                "active": {"type": "boolean", "description": "是否启用", "example": True},
                "min_score": {"type": "number", "description": "最低分", "example": 85.0},
            },
        }
        sql_tpl = (
            "SELECT id, name, score FROM users "
            "WHERE active = #{active} AND score >= #{min_score} "
            "ORDER BY id LIMIT 1"
        )
        check = check_query_static(sql_tpl, schema, [spec], dialect="sqlite")
        assert check.ok, check.problems
        assert check.explain_sql is not None
        assert 'AS "users"' not in check.explain_sql

        rendered = render_template(sql_tpl, schema, {"active": True, "min_score": 85.0}, dialect="sqlite")
        limited_rows = conn.execute(rendered).fetchall()
        assert limited_rows == [(1, "Alice", 95.5)]

        unlimited_sql = strip_top_level_limit(rendered, dialect="sqlite")
        all_rows = conn.execute(unlimited_sql).fetchall()
        assert all_rows == [(1, "Alice", 95.5), (3, "Aaron", 88.25)]

        # SQLite GLOB 运算符零误杀并真实执行
        glob_tpl = "SELECT id, name FROM users WHERE name GLOB 'A*' ORDER BY id"
        empty_schema: dict[str, object] = {
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {},
        }
        glob_check = check_query_static(glob_tpl, empty_schema, [spec], dialect="sqlite")
        assert glob_check.ok, glob_check.problems
        assert conn.execute(glob_tpl).fetchall() == [(1, "Alice"), (3, "Aaron")]

        # 敏感列、星号与危险函数/管理语句全拦截
        phone_res = check_query_static("SELECT phone FROM users", empty_schema, [spec], dialect="sqlite")
        assert "BLOCKED_COLUMN" in phone_res.error_codes
        assert check_query_static("SELECT * FROM users", empty_schema, [spec], dialect="sqlite").error_codes == [
            "STAR_PROJECTION_FORBIDDEN"
        ]
        assert check_query_static(
            "SELECT load_extension('/tmp/evil.so') FROM users",
            empty_schema,
            [spec],
            dialect="sqlite",
        ).error_codes == ["FORBIDDEN_FUNCTION"]
        assert not check_query_static("PRAGMA table_info(users)", empty_schema, [spec], dialect="sqlite").ok
        assert not check_query_static("ATTACH DATABASE ':memory:' AS x", empty_schema, [spec], dialect="sqlite").ok
    finally:
        conn.close()


def test_e2e_duckdb_real_execution_and_security_guards() -> None:
    """在真实 DuckDB 内存库中验证 BOOLEAN TRUE/FALSE、COLUMNS/文件函数拦截与 FETCH/OFFSET LIMIT 剥离。"""
    conn = duckdb.connect(":memory:")
    try:
        conn.execute(
            "CREATE TABLE users (id INTEGER, name VARCHAR, email VARCHAR, active BOOLEAN, score DOUBLE)"
        )
        conn.execute(
            "INSERT INTO users VALUES "
            "(1, 'Alice', 'a@example.com', TRUE, 95.5), "
            "(2, 'Bob', 'b@example.com', FALSE, 80.0), "
            "(3, 'Carol', 'c@example.com', TRUE, 91.0)"
        )

        spec = AllowedTableSpec(
            schema="main",
            table="users",
            columns=frozenset({"id", "name", "active", "score"}),
            blocked_columns=frozenset({"email"}),
        )
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["active"],
            "properties": {
                "active": {"type": "boolean", "description": "启用状态", "example": True},
            },
        }
        empty_schema: dict[str, object] = {
            "type": "object",
            "additionalProperties": False,
            "required": [],
            "properties": {},
        }

        sql_tpl = (
            "SELECT id, name, score FROM main.users "
            "WHERE active = #{active} ORDER BY id OFFSET 1 ROW LIMIT 1"
        )
        check = check_query_static(sql_tpl, schema, [spec], dialect="duckdb")
        assert check.ok, check.problems
        assert check.example_sql is not None and "TRUE" in check.example_sql

        rendered = render_template(sql_tpl, schema, {"active": True}, dialect="duckdb")
        assert conn.execute(rendered).fetchall() == [(3, "Carol", 91.0)]
        assert conn.execute(strip_top_level_limit(rendered, dialect="duckdb")).fetchall() == [
            (1, "Alice", 95.5),
            (3, "Carol", 91.0),
        ]

        # DuckDB FETCH FIRST 2 ROWS ONLY 剥离验证
        fetch_sql = "SELECT id, name FROM main.users ORDER BY id FETCH FIRST 2 ROWS ONLY"
        assert conn.execute(fetch_sql).fetchall() == [(1, "Alice"), (2, "Bob")]
        assert conn.execute(strip_top_level_limit(fetch_sql, dialect="duckdb")).fetchall() == [
            (1, "Alice"),
            (2, "Bob"),
            (3, "Carol"),
        ]

        # 确认绕过攻击全被静态沙箱阻断
        for attack_sql, expected_code in (
            ("SELECT COLUMNS('.*') FROM main.users", "DYNAMIC_COLUMN_PROJECTION"),
            ("SELECT u.COLUMNS('.*') FROM main.users u", "DYNAMIC_COLUMN_PROJECTION"),
            ("SELECT main.users.COLUMNS('.*') FROM main.users", "DYNAMIC_COLUMN_PROJECTION"),
            ("SELECT id FROM read_csv('/etc/passwd')", "FORBIDDEN_FUNCTION"),
            ("SELECT id FROM read_parquet('/tmp/x.parquet')", "FORBIDDEN_FUNCTION"),
            ("SELECT read_text('/etc/passwd') FROM main.users", "FORBIDDEN_FUNCTION"),
            ("SELECT id FROM glob('*')", "FORBIDDEN_FUNCTION"),
            ("SELECT id FROM duckdb_secrets()", "FORBIDDEN_FUNCTION"),
            ("SELECT u FROM main.users u", "WHOLE_ROW_REFERENCE_FORBIDDEN"),
            ("SELECT main.users FROM main.users u", "WHOLE_ROW_REFERENCE_FORBIDDEN"),
        ):
            res = check_query_static(attack_sql, empty_schema, [spec], dialect="duckdb")
            assert expected_code in res.error_codes, (attack_sql, res.error_codes)
    finally:
        conn.close()
