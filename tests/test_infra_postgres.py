"""safe-sql 真实 PostgreSQL 16 集成测试（`pytest -m infra` 按需运行）。"""

from __future__ import annotations

import asyncio
import importlib
import os
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from tidaltolabs.safe_sql import (
    AllowedTableSpec,
    check_query_static,
    render_literal,
    render_template,
    scan_top_level_order_and_limit,
    strip_top_level_limit,
    summarize_db_error,
)

pytestmark = pytest.mark.infra

EMPTY_SCHEMA: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "required": [],
    "properties": {},
}


def _normalize_pg_url(raw_url: str) -> str:
    """将 postgresql+asyncpg:// 或 postgres+asyncpg:// 归一化为 asyncpg 连接串。"""
    if raw_url.startswith("postgresql+asyncpg://"):
        return "postgresql://" + raw_url[len("postgresql+asyncpg://") :]
    if raw_url.startswith("postgres+asyncpg://"):
        return "postgres://" + raw_url[len("postgres+asyncpg://") :]
    return raw_url


def _get_pg_url_and_asyncpg() -> tuple[str, Any]:
    """读取 TEST_POSTGRES_URL 并延迟加载 asyncpg；未配置或缺依赖时跳过测试。"""
    raw_url = os.environ.get("TEST_POSTGRES_URL", "").strip()
    if not raw_url:
        pytest.skip("未设置 TEST_POSTGRES_URL，跳过 PostgreSQL 16 集成测试")
    try:
        asyncpg = importlib.import_module("asyncpg")
    except ImportError:
        pytest.skip("当前虚拟环境未安装 asyncpg，跳过 PostgreSQL 16 集成测试")
    return _normalize_pg_url(raw_url), asyncpg


def _run_with_temp_schema(fn: Callable[[Any, str], Awaitable[None]]) -> None:
    """在独立临时 schema 中执行异步测试，结束时无论成败均彻底清理。"""
    dsn, asyncpg = _get_pg_url_and_asyncpg()
    schema_name = f"safe_sql_infra_{uuid.uuid4().hex[:12]}"

    async def _runner() -> None:
        conn = await asyncpg.connect(dsn)
        try:
            await conn.execute(f'CREATE SCHEMA "{schema_name}"')
            await conn.execute(
                f"""
                CREATE TABLE "{schema_name}".users (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    ssn TEXT NOT NULL,
                    active BOOLEAN NOT NULL,
                    created_on DATE NOT NULL
                )
                """
            )
            await conn.execute(
                f"""
                CREATE TABLE "{schema_name}".org (
                    id INTEGER PRIMARY KEY,
                    title TEXT NOT NULL
                )
                """
            )
            await conn.executemany(
                f'INSERT INTO "{schema_name}".users (id, name, ssn, active, created_on) VALUES ($1, $2, $3, $4, $5)',
                [
                    (1, "Alice", "SSN-001", True, _make_date(2026, 1, 1)),
                    (2, "O'Brien", "SSN-002", False, _make_date(2026, 2, 2)),
                    (3, "Carol", "SSN-003", True, _make_date(2026, 3, 3)),
                    (4, "Dave", "SSN-004", True, _make_date(2026, 4, 4)),
                    (5, "Eve", "SSN-005", False, _make_date(2026, 5, 5)),
                    (6, "Frank", "SSN-006", True, _make_date(2026, 6, 6)),
                ],
            )
            await conn.executemany(
                f'INSERT INTO "{schema_name}".org (id, title) VALUES ($1, $2)',
                [(1, "Alpha"), (2, "Beta")],
            )
            await fn(conn, schema_name)
        finally:
            await conn.execute(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
            await conn.close()

    asyncio.run(_runner())


def _make_date(year: int, month: int, day: int) -> Any:
    """构造标准库 date 对象供 asyncpg 参数绑定。"""
    import datetime

    return datetime.date(year, month, day)


def test_pg_infra_ast_sandbox_blocks_bypasses_on_real_tables() -> None:
    """验证别名绕过、危险文件/XML 函数与 COPY 在静态层拦截，且真实 PG 表确实包含敏感列。"""

    async def _body(conn: Any, schema: str) -> None:
        # 确认真实 PG 中存在对应测试表及敏感列（直查可取到 SSN-001）
        real_ssn = await conn.fetchval(f'SELECT ssn FROM "{schema}".users WHERE id = 1')
        assert real_ssn == "SSN-001"
        org_count = await conn.fetchval(f'SELECT count(*) FROM "{schema}".org')
        assert org_count == 2

        users_spec = AllowedTableSpec(
            schema=schema,
            table="users",
            columns=frozenset({"id", "name", "active", "created_on"}),
            blocked_columns=frozenset({"ssn"}),
        )
        org_spec = AllowedTableSpec(
            schema=schema,
            table="org",
            columns=frozenset({"id", "title"}),
        )
        public_users = AllowedTableSpec(
            schema="public",
            table="users",
            columns=frozenset({"id", "name"}),
            blocked_columns=frozenset({"ssn"}),
        )
        public_org = AllowedTableSpec(schema="public", table="org", columns=frozenset({"id", "title"}))

        # 1) JOIN org AS public 与 JOIN <schema>.org AS <schema> 别名碰撞企图绕过整行拦截
        res_public_alias = check_query_static(
            "SELECT row_to_json(public.users) FROM public.users u JOIN public.org AS public ON u.id = public.id",
            EMPTY_SCHEMA,
            [public_users, public_org],
            dialect="postgres",
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_public_alias.error_codes

        res_schema_alias = check_query_static(
            f"SELECT row_to_json({schema}.users) FROM {schema}.users u "
            f"JOIN {schema}.org AS {schema} ON u.id = {schema}.id",
            EMPTY_SCHEMA,
            [users_spec, org_spec],
            dialect="postgres",
        )
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res_schema_alias.error_codes

        # 2) pg_read_file、query_to_xml 与 COPY 全部在静态层阻断
        res_read_file = check_query_static(
            f"SELECT pg_read_file('/etc/passwd') FROM {schema}.users",
            EMPTY_SCHEMA,
            [users_spec],
            dialect="postgres",
        )
        assert "FORBIDDEN_FUNCTION" in res_read_file.error_codes

        res_xml = check_query_static(
            f"SELECT query_to_xml('SELECT 1', true, true, '') FROM {schema}.users",
            EMPTY_SCHEMA,
            [users_spec],
            dialect="postgres",
        )
        assert "FORBIDDEN_FUNCTION" in res_xml.error_codes

        res_copy = check_query_static(
            f"COPY {schema}.users TO STDOUT",
            EMPTY_SCHEMA,
            [users_spec],
            dialect="postgres",
        )
        assert res_copy.error_codes == ["NON_QUERY_STATEMENT"]

        # 3) 合法查询通过静态检查并在真实 PG 16 执行结果正确
        valid_sql = (
            f"SELECT u.id, u.name, o.title FROM {schema}.users u "
            f"JOIN {schema}.org o ON u.id = o.id ORDER BY u.id"
        )
        ok_res = check_query_static(valid_sql, EMPTY_SCHEMA, [users_spec, org_spec], dialect="postgres")
        assert ok_res.ok, ok_res.problems
        rows = await conn.fetch(valid_sql)
        assert [(r["id"], r["name"], r["title"]) for r in rows] == [
            (1, "Alice", "Alpha"),
            (2, "O'Brien", "Beta"),
        ]

    _run_with_temp_schema(_body)


def test_pg_infra_render_literal_types_and_injection_defense() -> None:
    """验证 render_literal 布尔、单引号/反斜杠字符串、整数、日期在真实 PG 上的表现与注入拦截。"""

    async def _body(conn: Any, schema: str) -> None:
        # 布尔字面量 TRUE / FALSE
        assert render_literal(True, "boolean", dialect="postgres") == "TRUE"
        assert render_literal(False, "boolean", dialect="postgres") == "FALSE"
        active_ids = [
            r["id"]
            for r in await conn.fetch(
                f"SELECT id FROM {schema}.users "
                f"WHERE active = {render_literal(True, 'boolean', dialect='postgres')} ORDER BY id"
            )
        ]
        inactive_ids = [
            r["id"]
            for r in await conn.fetch(
                f"SELECT id FROM {schema}.users "
                f"WHERE active = {render_literal(False, 'boolean', dialect='postgres')} ORDER BY id"
            )
        ]
        assert active_ids == [1, 3, 4, 6]
        assert inactive_ids == [2, 5]

        # 含单引号的合法字符串渲染后在 PG 等值匹配准确，且注入payload被当成纯文本或拒收
        quote_lit = render_literal("O'Brien", "string", dialect="postgres")
        assert quote_lit == "'O''Brien'"
        found_name = await conn.fetchval(f"SELECT name FROM {schema}.users WHERE name = {quote_lit}")
        assert found_name == "O'Brien"

        sqli_lit = render_literal("' OR '1'='1", "string", dialect="postgres")
        sqli_rows = await conn.fetch(f"SELECT id FROM {schema}.users WHERE name = {sqli_lit}")
        assert sqli_rows == []

        # 含反斜杠、分号、注释标记或 NUL 的字符串必须被 render_literal 拒收
        for bad_val in (r"C:\tmp", "foo\\bar", "a; SELECT 1", "a--comment", "a/*c*/", "a\x00b"):
            with pytest.raises(ValueError):
                render_literal(bad_val, "string", dialect="postgres")

        # 整数（含负数外包括号）与日期字面量
        pos_lit = render_literal(3, "integer", dialect="postgres")
        neg_lit = render_literal(-5, "integer", dialect="postgres")
        assert pos_lit == "3" and neg_lit == "(-5)"
        assert await conn.fetchval(f"SELECT {pos_lit} + {neg_lit}") == -2

        date_lit = render_literal("2026-03-03", "string", dialect="postgres")
        date_id = await conn.fetchval(f"SELECT id FROM {schema}.users WHERE created_on = {date_lit}::date")
        assert date_id == 3

        # 完整模板渲染并在真实 PG 执行
        params_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "active", "min_id"],
            "properties": {
                "name": {"type": "string", "description": "姓名", "example": "O'Brien"},
                "active": {"type": "boolean", "description": "启用状态", "example": False},
                "min_id": {"type": "integer", "description": "最小 ID", "example": 1},
            },
        }
        sql_tpl = (
            f"SELECT id, name FROM {schema}.users "
            "WHERE name = #{name} AND active = #{active} AND id >= #{min_id}"
        )
        rendered = render_template(
            sql_tpl,
            params_schema,
            {"name": "O'Brien", "active": False, "min_id": 1},
            dialect="postgres",
        )
        rows = await conn.fetch(rendered)
        assert [(r["id"], r["name"]) for r in rows] == [(2, "O'Brien")]

    _run_with_temp_schema(_body)


def test_pg_infra_limit_strip_offset_limit_and_fetch() -> None:
    """验证 OFFSET 2 ROWS LIMIT 3 与 FETCH FIRST 3 ROWS ONLY 在真实 PG 16 剥离前后对比。"""

    async def _body(conn: Any, schema: str) -> None:
        all_expected = [1, 2, 3, 4, 5, 6]

        # 1) PG 前置 OFFSET 2 ROWS LIMIT 3：剥离前返回 [3,4,5]，剥离后全量 [1..6] 不丢前 2 行
        offset_limit_sql = f"SELECT id FROM {schema}.users ORDER BY id OFFSET 2 ROWS LIMIT 3"
        scan_ol = scan_top_level_order_and_limit(offset_limit_sql, dialect="postgres")
        assert scan_ol.has_order_by is True
        assert scan_ol.limit_count == 3
        assert scan_ol.offset == 2

        limited_ol = [r["id"] for r in await conn.fetch(offset_limit_sql)]
        assert limited_ol == [3, 4, 5]

        stripped_ol = strip_top_level_limit(offset_limit_sql, dialect="postgres")
        full_ol = [r["id"] for r in await conn.fetch(stripped_ol)]
        assert full_ol == all_expected

        # 2) FETCH FIRST 3 ROWS ONLY：剥离前返回 [1,2,3]，剥离后全量 [1..6]
        fetch_sql = f"SELECT id FROM {schema}.users ORDER BY id FETCH FIRST 3 ROWS ONLY"
        scan_f = scan_top_level_order_and_limit(fetch_sql, dialect="postgres")
        assert scan_f.clause_kind == "fetch"
        assert scan_f.limit_count == 3
        assert scan_f.offset == 0

        limited_f = [r["id"] for r in await conn.fetch(fetch_sql)]
        assert limited_f == [1, 2, 3]

        stripped_f = strip_top_level_limit(fetch_sql, dialect="postgres")
        full_f = [r["id"] for r in await conn.fetch(stripped_f)]
        assert full_f == all_expected

        # 3) OFFSET 2 ROWS FETCH NEXT 3 ROWS ONLY：剥离后同样保留前 2 行
        offset_fetch_sql = f"SELECT id FROM {schema}.users ORDER BY id OFFSET 2 ROWS FETCH NEXT 3 ROWS ONLY"
        limited_of = [r["id"] for r in await conn.fetch(offset_fetch_sql)]
        assert limited_of == [3, 4, 5]

        stripped_of = strip_top_level_limit(offset_fetch_sql, dialect="postgres")
        full_of = [r["id"] for r in await conn.fetch(stripped_of)]
        assert full_of == all_expected

    _run_with_temp_schema(_body)


def test_pg_infra_ansi_trailing_backslash_literal() -> None:
    """验证标准字符串 'C:\\'（末尾反斜杠）在真实 PG 16 执行结果与 ANSI/PG 词法分析一致。"""

    async def _body(conn: Any, schema: str) -> None:
        assert await conn.fetchval("SHOW standard_conforming_strings") == "on"

        sql = f"SELECT id, 'C:\\' AS win_path FROM {schema}.users ORDER BY id LIMIT 1"
        limited_rows = await conn.fetch(sql)
        assert len(limited_rows) == 1
        assert limited_rows[0]["id"] == 1
        assert limited_rows[0]["win_path"] == "C:\\"

        # ANSI 与 postgres 方言均不把单引号内反斜杠当作转义符，能精准识别并剥离尾部 LIMIT 1
        for dialect in ("ansi", "postgres"):
            scan = scan_top_level_order_and_limit(sql, dialect=dialect)
            assert scan.has_order_by is True, dialect
            assert scan.limit_count == 1, dialect
            stripped = strip_top_level_limit(sql, dialect=dialect)
            assert stripped == f"SELECT id, 'C:\\' AS win_path FROM {schema}.users ORDER BY id"
            all_rows = await conn.fetch(stripped)
            assert len(all_rows) == 6
            assert all(r["win_path"] == "C:\\" for r in all_rows)

        # 对照：MySQL 方言默认将 \' 视作转义引号，不匹配尾部 LIMIT
        mysql_scan = scan_top_level_order_and_limit(sql, dialect="mysql")
        assert mysql_scan.limit_start is None

    _run_with_temp_schema(_body)


def test_pg_infra_m29_p2_duplicate_alias_rejected() -> None:
    """复核 M29 P2（ast_guard.py:611-613, 733-734）：物理表与派生表撞别名 u 时真实 PG 报错拒收。"""

    async def _body(conn: Any, schema: str) -> None:
        users_wl_only = AllowedTableSpec(
            schema=schema,
            table="users",
            columns=frozenset({"id", "name"}),
        )
        dup_alias_sql = f"SELECT u.ssn FROM {schema}.users u JOIN (SELECT 1 AS ssn) u ON true"

        # M34c 加固后：仅声明 columns 白名单时，静态层对重复别名与多源混桶双重 fail-closed 拦截
        static_wl = check_query_static(dup_alias_sql, EMPTY_SCHEMA, [users_wl_only], dialect="postgres")
        assert static_wl.error_codes == ["DUPLICATE_TABLE_ALIAS", "COLUMN_NOT_ALLOWED"]

        # 真实 PG 16 执行时同样以 SQLSTATE 42712（DuplicateAliasError）拒收，纵深防御一致
        with pytest.raises(Exception) as exc_info:
            await conn.fetch(dup_alias_sql)
        exc = exc_info.value
        assert getattr(exc, "sqlstate", None) == "42712"
        assert "specified more than once" in str(exc)
        summary = summarize_db_error(exc)
        assert "u" in summary

        # 加固对照：显式声明 blocked_columns 或使用不冲突别名时，静态层均直接拦截
        users_with_blocked = AllowedTableSpec(
            schema=schema,
            table="users",
            columns=frozenset({"id", "name"}),
            blocked_columns=frozenset({"ssn"}),
        )
        blocked_codes = check_query_static(
            dup_alias_sql,
            EMPTY_SCHEMA,
            [users_with_blocked],
            dialect="postgres",
        ).error_codes
        assert "BLOCKED_COLUMN" in blocked_codes
        assert "DUPLICATE_TABLE_ALIAS" in blocked_codes

        distinct_alias_sql = f"SELECT u.ssn FROM {schema}.users u JOIN (SELECT 1 AS id) d ON u.id = d.id"
        assert check_query_static(
            distinct_alias_sql,
            EMPTY_SCHEMA,
            [users_wl_only],
            dialect="postgres",
        ).error_codes == ["COLUMN_NOT_ALLOWED"]

    _run_with_temp_schema(_body)
