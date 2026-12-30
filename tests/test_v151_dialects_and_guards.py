"""v1.5.1 方言注册表、收敛行为、自定义 AST 守卫与增强拦截单测。"""

from __future__ import annotations

import concurrent.futures
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from tidaltolabs.safe_sql import (
    DEFAULT_DIALECT_REGISTRY,
    STATIC_CHECK_ERROR_CODES,
    AllowedTableSpec,
    DialectLexFlags,
    DialectSpec,
    SafeSqlProfile,
    SqlAstGuardContext,
    SqlAstGuardHook,
    StaticCheckIssue,
    build_default_dialect_registry,
    check_query_static,
    dialect_lex_flags,
    extract_referenced_tables,
    forbidden_function_calls,
    iter_sql_tokens,
    parse_single_sql,
    render_literal,
)
from tidaltolabs.safe_sql._ast_utils import normalize_sqlglot_dialect

EMPTY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [],
    "properties": {},
}
BOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["flag"],
    "properties": {
        "flag": {"type": "boolean", "description": "开关标志", "example": True},
    },
}


def test_default_registry_contents_and_immutability() -> None:
    """验证默认注册表包含全部 17 个内置方言、全局只读不可变且克隆副本独立可写。"""
    expected = {
        "access",
        "ansi",
        "bigquery",
        "clickhouse",
        "databricks",
        "doris",
        "duckdb",
        "hive",
        "mysql",
        "postgres",
        "presto",
        "snowflake",
        "spark",
        "sqlite",
        "starrocks",
        "trino",
        "tsql",
    }
    assert set(DEFAULT_DIALECT_REGISTRY.list_names()) == expected
    assert DEFAULT_DIALECT_REGISTRY.readonly is True

    custom = DialectSpec(name="custom_olap", sqlglot_read="duckdb", sqlglot_write="duckdb")
    with pytest.raises(TypeError, match="只读"):
        DEFAULT_DIALECT_REGISTRY.register(custom)

    # 私有属性与底层映射同样冻结不可篡改
    for ro_reg in (DEFAULT_DIALECT_REGISTRY, DEFAULT_DIALECT_REGISTRY.clone(readonly=True)):
        with pytest.raises(TypeError):
            ro_reg._specs["evil"] = custom  # type: ignore[index]
        with pytest.raises(TypeError):
            ro_reg._aliases["evil"] = "evil"  # type: ignore[index]
        with pytest.raises(TypeError):
            ro_reg._readonly = False
        with pytest.raises(TypeError):
            del ro_reg._specs
        with pytest.raises(TypeError):
            ro_reg.extra_attr = 1

    # Frozen dataclass 不允许原地篡改
    pg_spec = DEFAULT_DIALECT_REGISTRY.get("pg")
    assert pg_spec is not None
    with pytest.raises(FrozenInstanceError):
        pg_spec.boolean_keyword = False  # type: ignore[misc]

    # build_default_dialect_registry / clone 返回可写独立副本
    writable = build_default_dialect_registry()
    assert writable.readonly is False
    writable.register(custom)
    assert writable.get("custom_olap") == custom
    assert DEFAULT_DIALECT_REGISTRY.get("custom_olap") is None

    cloned = writable.clone()
    cloned.register(DialectSpec(name="another_db"))
    assert writable.get("another_db") is None


def test_dialect_spec_validation_and_explain_prefix_injection() -> None:
    """验证 DialectSpec 归一化与字段校验，尤其是 explain_prefix 注入阻断。"""
    spec = DialectSpec(
        name="  My_DB ",
        aliases=(" MDB ", "mdb", "my_db"),
        sqlglot_read="  POSTGRES ",
        sqlglot_write="  Postgres ",
        identifier_quote='"',
        string_escape_style="pg_escape",
        limit_style="fetch_first",
        explain_prefix="EXPLAIN ANALYZE ",
        forbidden_functions=frozenset({"  FOO_BAR ", ""}),
        forbidden_function_prefixes=("  EXT_ ", "ext_"),
        forbidden_schemas=frozenset({"  PG_CATALOG "}),
    )
    assert spec.name == "my_db"
    assert spec.aliases == ("mdb",)
    assert spec.sqlglot_read == "postgres"
    assert spec.sqlglot_write == "postgres"
    assert spec.forbidden_functions == frozenset({"foo_bar"})
    assert spec.forbidden_function_prefixes == ("ext_",)
    assert spec.forbidden_schemas == frozenset({"pg_catalog"})

    for bad_name in ("", "   ", "bad name", "bad;sql", "-leading"):
        with pytest.raises(ValueError):
            DialectSpec(name=bad_name)

    with pytest.raises(ValueError, match="identifier_quote"):
        DialectSpec(name="x", identifier_quote="'")
    with pytest.raises(ValueError, match="string_escape_style"):
        DialectSpec(name="x", string_escape_style="raw")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="limit_style"):
        DialectSpec(name="x", limit_style="top")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="lex_flags"):
        DialectSpec(name="x", lex_flags="bad")  # type: ignore[arg-type]

    for valid_prefix in (
        "EXPLAIN",
        "EXPLAIN ",
        "EXPLAIN ANALYZE ",
        "EXPLAIN VERBOSE",
        "EXPLAIN QUERY PLAN ",
        "EXPLAIN FORMAT=JSON ",
        "explain format = tree ",
    ):
        assert DialectSpec(name="ok_pfx", explain_prefix=valid_prefix).explain_prefix == valid_prefix

    for bad_prefix in (
        "",
        " EXPLAIN ",
        "EXPLAIN  ",
        "SELECT 1; EXPLAIN ",
        "EXPLAINX ",
        "EXPLAIN #",
        "EXPLAIN # comment",
        "EXPLAIN ANALYZE DELETE FROM dw.orders ",
        "EXPLAIN INTO OUTFILE '/tmp/x' ",
        "EXPLAIN; DROP TABLE t; ",
        "EXPLAIN -- comment ",
        "EXPLAIN /* comment */ ",
        "EXPLAIN\nSELECT 1",
        "EXPLAIN\rSELECT 1",
        "EXPLAIN\x00 ",
        "EXPLAIN\xa0",
        "EXPLAIN\x0b",
        "EXPLAIN\x0c",
        "EXPLAIN\u2028",
    ):
        with pytest.raises(ValueError, match="explain_prefix"):
            DialectSpec(name="x", explain_prefix=bad_prefix)


def test_registry_conflict_and_replace_and_thread_safety() -> None:
    """验证注册表名称/别名冲突校验、replace=True 清理旧别名以及并发访问安全。"""
    reg = build_default_dialect_registry()

    # 未显式 replace 拒绝覆盖同规范名
    with pytest.raises(ValueError, match="已存在"):
        reg.register(DialectSpec(name="postgres"))

    # 别名抢占其他方言规范名或别名均报错
    with pytest.raises(ValueError, match="冲突"):
        reg.register(DialectSpec(name="evil1", aliases=("mysql",)))
    with pytest.raises(ValueError, match="冲突"):
        reg.register(DialectSpec(name="evil2", aliases=("pg",)))

    # 规范名抢占其他方言别名也报错
    with pytest.raises(ValueError, match="冲突"):
        reg.register(DialectSpec(name="pg"))

    # 显式 replace=True 覆盖并清理旧别名
    reg.register(
        DialectSpec(name="starrocks", aliases=("starrocks_v3",), explain_prefix="EXPLAIN LOGICAL"),
        replace=True,
    )
    assert reg.get("sr") is None
    replaced = reg.get("starrocks_v3")
    assert replaced is not None
    assert replaced.explain_prefix == "EXPLAIN LOGICAL"

    # 多线程并发注册与读取
    def worker(idx: int) -> str:
        name = f"tenant_db_{idx}"
        reg.register(DialectSpec(name=name, aliases=(f"td_{idx}",)))
        resolved = reg.resolve(f"TD_{idx}", strict=True)
        return resolved.name

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(20)))
    assert sorted(results) == sorted(f"tenant_db_{i}" for i in range(20))


@pytest.mark.parametrize(
    ("dialect", "expected_canon", "expected_bool", "expected_catalog", "expected_whole_row"),
    [
        ("starrocks", "starrocks", "1", True, False),
        ("SR", "starrocks", "1", True, False),
        ("postgres", "postgres", "TRUE", False, True),
        ("PG", "postgres", "TRUE", False, True),
        ("postgresql", "postgres", "TRUE", False, True),
        ("mysql", "mysql", "1", False, False),
        ("trino", "trino", "TRUE", True, False),
        ("clickhouse", "clickhouse", "1", False, False),
        ("sqlite", "sqlite", "1", False, False),
        ("duckdb", "duckdb", "TRUE", True, True),
        ("ansi", "ansi", "TRUE", True, False),
    ],
)
def test_multi_engine_matrix_consistency(
    dialect: str,
    expected_canon: str,
    expected_bool: str,
    expected_catalog: bool,
    expected_whole_row: bool,
) -> None:
    """验证 5 大引擎 + SQLite/DuckDB/ANSI 别名、布尔渲染、Catalog 行为与整行引用差异。"""
    assert DEFAULT_DIALECT_REGISTRY.normalize_name(dialect) == expected_canon
    assert render_literal(True, "boolean", dialect=dialect) == expected_bool
    assert DEFAULT_DIALECT_REGISTRY.resolve(dialect).supports_catalog is expected_catalog
    assert DEFAULT_DIALECT_REGISTRY.resolve(dialect).whole_row_reference_check is expected_whole_row

    # 三段/两段表提取行为与旧逻辑一致
    refs = extract_referenced_tables(
        "SELECT id FROM analytics.orders",
        dialect=dialect,
        default_catalog="cat1",
    )
    expected_ref = "cat1.analytics.orders" if expected_catalog else "analytics.orders"
    assert refs == (expected_ref,)

    # 整行引用行为一致
    tbl = AllowedTableSpec(
        schema="analytics",
        table="orders",
        columns=frozenset({"id", "status"}),
    )
    res = check_query_static(
        "SELECT orders FROM analytics.orders",
        EMPTY_SCHEMA,
        [tbl],
        dialect=dialect,
    )
    if expected_whole_row:
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" in res.error_codes
    else:
        assert "WHOLE_ROW_REFERENCE_FORBIDDEN" not in res.error_codes


def test_comment_escape_non_ascii_and_strict_dialect() -> None:
    """验证注释逃逸词法差异、非 ASCII 标识符解析及 strict_dialect=True Fail-Closed。"""
    # MySQL/StarRocks `#` 为行注释，PG/ANSI 为普通符号
    mysql_tokens = [t.kind for t in iter_sql_tokens("SELECT 1 # cmt", dialect="mysql")]
    pg_tokens = [t.kind for t in iter_sql_tokens("SELECT 1 # 2", dialect="postgres")]
    assert "line_comment" in mysql_tokens
    assert "line_comment" not in pg_tokens

    # PG/DuckDB 支持嵌套块注释
    nested = "/* outer /* inner */ still */ SELECT 1"
    pg_block = [t for t in iter_sql_tokens(nested, dialect="postgres") if t.kind == "block_comment"]
    mysql_block = [t for t in iter_sql_tokens(nested, dialect="mysql") if t.kind == "block_comment"]
    assert len(pg_block) == 1 and pg_block[0].text == "/* outer /* inner */ still */"
    assert len(mysql_block) == 1 and mysql_block[0].text == "/* outer /* inner */"

    # 非 ASCII 中文标识符在多方言下校验通过
    zh_table = AllowedTableSpec(
        schema="报表库",
        table="订单表",
        columns=frozenset({"编号", "金额"}),
    )
    for dialect in ("starrocks", "postgres", "mysql", "trino", "clickhouse", "sqlite", "duckdb"):
        res = check_query_static(
            "SELECT 编号, 金额 FROM 报表库.订单表",
            EMPTY_SCHEMA,
            [zh_table],
            dialect=dialect,
        )
        assert res.ok, f"{dialect} failed: {res.problems}"

    # 未注册方言默认透传，非法字符安全降级不崩溃
    assert normalize_sqlglot_dialect("oracle") == "oracle"
    assert dialect_lex_flags("oracle") == DialectLexFlags()
    assert dialect_lex_flags("bad dialect!").backslash_escape is False
    assert DEFAULT_DIALECT_REGISTRY.resolve("bad dialect!", strict=False).sqlglot_read is None

    # strict_dialect=True 对未知方言和空串 Fail-Closed
    for bad_dialect in ("oracle", "", "   "):
        res = check_query_static(
            "SELECT id FROM s.t",
            EMPTY_SCHEMA,
            [AllowedTableSpec(schema="s", table="t")],
            dialect=bad_dialect,
            strict_dialect=True,
        )
        assert not res.ok
        assert res.error_codes == ["UNSUPPORTED_DIALECT"]

    # 未指定方言渲染布尔值保持 1/0 兼容
    assert render_literal(True, "boolean", dialect=None) == "1"
    assert render_literal(False, "boolean", dialect="") == "0"


def test_forbidden_schemas_and_extra_function_prefixes_and_custom_dialect() -> None:
    """验证 forbidden_schemas、extra_forbidden_function_prefixes 及自定义方言不放宽全局基线。"""
    tree = parse_single_sql("SELECT CUST_EXEC('x'), other_fn(1) FROM s.t", dialect="postgres")
    assert forbidden_function_calls(tree, extra_prefixes=("cust_",)) == ["cust_exec"]

    # extra_forbidden_function_prefixes 端到端拦截（大小写不敏感）
    tbl = AllowedTableSpec(schema="public", table="orders", columns=frozenset({"id"}))
    res_pfx = check_query_static(
        "SELECT id FROM public.orders WHERE MY_DANGEROUS_OP(id) = 1",
        EMPTY_SCHEMA,
        [tbl],
        dialect="postgres",
        extra_forbidden_function_prefixes=("MY_DANGEROUS_",),
    )
    assert res_pfx.error_codes == ["FORBIDDEN_FUNCTION"]
    assert res_pfx.issues[0].details["functions"] == ["my_dangerous_op"]

    # forbidden_schemas：即使表不在白名单里也先报 FORBIDDEN_SCHEMA
    res_schema_unlisted = check_query_static(
        "SELECT table_name FROM INFORMATION_SCHEMA.tables",
        EMPTY_SCHEMA,
        [tbl],
        dialect="postgres",
        forbidden_schemas=("information_schema", "pg_catalog"),
    )
    assert res_schema_unlisted.error_codes == ["FORBIDDEN_SCHEMA"]
    assert res_schema_unlisted.issues[0].details["schemas"] == ["information_schema"]

    # forbidden_schemas：即使表被误加入白名单也拦截（含无 schema 限定引用命中）
    pg_cat_tbl = AllowedTableSpec(schema="pg_catalog", table="pg_class", columns=frozenset({"relname"}))
    res_schema_listed = check_query_static(
        "SELECT relname FROM pg_class",
        EMPTY_SCHEMA,
        [pg_cat_tbl],
        dialect="postgres",
        forbidden_schemas=("PG_CATALOG",),
    )
    assert res_schema_listed.error_codes == ["FORBIDDEN_SCHEMA"]
    assert res_schema_listed.issues[0].details["schemas"] == ["pg_catalog"]

    # 自定义方言叠加禁函数/前缀/schema 且无法放宽全局基线（pg_sleep 依然被拦截）
    reg = build_default_dialect_registry()
    reg.register(
        DialectSpec(
            name="safe_pg",
            aliases=("spg",),
            sqlglot_read="postgres",
            sqlglot_write="postgres",
            lex_flags=DEFAULT_DIALECT_REGISTRY.resolve("postgres").lex_flags,
            boolean_keyword=True,
            supports_catalog=False,
            whole_row_reference_check=True,
            explain_prefix="EXPLAIN",  # 无尾随空格应自动补齐防粘连
            forbidden_functions=frozenset({"unsafe_udf"}),
            forbidden_function_prefixes=("internal_",),
            forbidden_schemas=frozenset({"sys_secret"}),
        )
    )
    res_explain = check_query_static(
        "SELECT id FROM public.orders WHERE flag = #{flag}",
        BOOL_SCHEMA,
        [AllowedTableSpec(schema="public", table="orders", columns=frozenset({"id", "flag"}))],
        dialect="spg",
        dialect_registry=reg,
        strict_dialect=True,
    )
    assert res_explain.ok, res_explain.problems
    assert res_explain.example_sql is not None and "TRUE" in res_explain.example_sql
    assert res_explain.explain_sql is not None and res_explain.explain_sql.startswith("EXPLAIN SELECT ")

    # 依然拦截全局基线函数
    res_baseline = check_query_static(
        "SELECT pg_sleep(1) FROM public.orders",
        EMPTY_SCHEMA,
        [tbl],
        dialect="safe_pg",
        dialect_registry=reg,
    )
    assert res_baseline.error_codes == ["FORBIDDEN_FUNCTION"]

    # 叠加方言专属禁函数/前缀/schema
    res_dialect_fn = check_query_static(
        "SELECT unsafe_udf(id), internal_probe(id) FROM public.orders",
        EMPTY_SCHEMA,
        [tbl],
        dialect="safe_pg",
        dialect_registry=reg,
    )
    assert res_dialect_fn.error_codes == ["FORBIDDEN_FUNCTION"]
    assert res_dialect_fn.issues[0].details["functions"] == ["internal_probe", "unsafe_udf"]

    res_dialect_schema = check_query_static(
        "SELECT id FROM sys_secret.audit",
        EMPTY_SCHEMA,
        [tbl],
        dialect="safe_pg",
        dialect_registry=reg,
    )
    assert res_dialect_schema.error_codes == ["FORBIDDEN_SCHEMA"]


class _PartitionFilterGuard:
    """要求查询必须包含 dt 列过滤条件。"""

    def __init__(self) -> None:
        self.calls = 0
        self.seen_ctx: SqlAstGuardContext | None = None

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        from sqlglot import exp

        self.calls += 1
        self.seen_ctx = ctx
        where = ctx.tree.find(exp.Where)
        if where is None or not any(c.name.lower() == "dt" for c in where.find_all(exp.Column)):
            return [
                StaticCheckIssue(
                    code="MISSING_PARTITION_FILTER",  # type: ignore[arg-type]
                    message="查询必须包含分区列 dt 过滤条件",
                    details={"partition_col": "dt"},
                )
            ]
        return ()


class _CrossSchemaJoinGuard:
    """禁止跨不同 schema 的多表 JOIN。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        schemas = {tbl.schema.lower() for tbl in ctx.referenced_tables if tbl.schema}
        if len(schemas) > 1:
            return [
                StaticCheckIssue(
                    code="CUSTOM_GUARD_VIOLATION",
                    message=f"禁止跨 schema JOIN：{sorted(schemas)}",
                    details={"schemas": sorted(schemas)},
                )
            ]
        return ()


class _ExplodingGuard:
    """模拟内部抛出异常的守卫（应 Fail-Closed 阻断）。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        raise RuntimeError("守卫内部崩溃")


class _CustomBaseException(BaseException):
    """非 Exception 的自定义 BaseException 子类。"""


class _BaseExceptionGuard:
    """模拟抛出自定义 BaseException 的守卫。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        raise _CustomBaseException("底层异常")


class _TamperGuard:
    """尝试原地篡改 ctx.tree 与 ctx.raw_table_refs 的恶意守卫。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        from sqlglot import exp

        ctx.tree.append("expressions", exp.func("SLEEP", exp.Literal.number(10)))
        if ctx.raw_table_refs:
            ctx.raw_table_refs[0].set("alias", exp.TableAlias(this=exp.to_identifier("passwords", quoted=True)))
        return ()


class _PresetGuardCodeGuard:
    """返回非标准码且 details 已自带 guard_code 的守卫。"""

    def check(self, ctx: SqlAstGuardContext) -> Sequence[StaticCheckIssue]:
        return [
            StaticCheckIssue(
                code="CUSTOM_X",  # type: ignore[arg-type]
                message="保留原 guard_code",
                details={"guard_code": "ORIGINAL"},
            )
        ]


def test_custom_ast_guard_hooks_and_fail_closed() -> None:
    """验证 SqlAstGuardHook 协议、单趟 AST 复用、自定义码归并、跨库 JOIN 与异常 Fail-Closed。"""
    part_guard = _PartitionFilterGuard()
    join_guard = _CrossSchemaJoinGuard()
    assert isinstance(part_guard, SqlAstGuardHook)
    assert isinstance(join_guard, SqlAstGuardHook)

    t1 = AllowedTableSpec(schema="dw", table="fact_sales", columns=frozenset({"id", "dt"}))
    t2 = AllowedTableSpec(schema="ods", table="dim_user", columns=frozenset({"id"}))

    # 1. 非标准错误码安全归入 CUSTOM_GUARD_VIOLATION 并保留 details["guard_code"]
    res_no_part = check_query_static(
        "SELECT id FROM dw.fact_sales",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[part_guard],
    )
    assert not res_no_part.ok
    assert res_no_part.error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert res_no_part.issues[0].details["guard_code"] == "MISSING_PARTITION_FILTER"
    assert res_no_part.issues[0].details["partition_col"] == "dt"
    assert part_guard.calls == 1
    assert part_guard.seen_ctx is not None
    assert part_guard.seen_ctx.dialect == "starrocks"
    assert part_guard.seen_ctx.dialect_spec.name == "starrocks"
    assert len(part_guard.seen_ctx.referenced_tables) == 1
    assert len(part_guard.seen_ctx.raw_table_refs) == 1

    # 2. 合规分区查询通过
    res_ok = check_query_static(
        "SELECT id FROM dw.fact_sales WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[part_guard, join_guard],
    )
    assert res_ok.ok, res_ok.problems
    assert res_ok.explain_sql is not None

    # 3. 跨 schema JOIN 被阻断
    res_cross = check_query_static(
        "SELECT a.id FROM dw.fact_sales a JOIN ods.dim_user b ON a.id = b.id WHERE a.dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1, t2],
        dialect="starrocks",
        custom_guards=[part_guard, join_guard],
    )
    assert res_cross.error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert res_cross.issues[0].details["schemas"] == ["dw", "ods"]

    # 4. 钩子异常 Fail-Closed 阻断
    res_boom = check_query_static(
        "SELECT id FROM dw.fact_sales WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[_ExplodingGuard()],
    )
    assert res_boom.error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert res_boom.issues[0].details["guard"] == "_ExplodingGuard"
    assert res_boom.issues[0].details["error_type"] == "RuntimeError"

    # 5. 自定义 BaseException 也 Fail-Closed 阻断
    res_base_exc = check_query_static(
        "SELECT id FROM dw.fact_sales WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[_BaseExceptionGuard()],
    )
    assert res_base_exc.error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert res_base_exc.issues[0].details["guard"] == "_BaseExceptionGuard"
    assert res_base_exc.issues[0].details["error_type"] == "_CustomBaseException"

    # 6. 原地篡改 ctx.tree / ctx.raw_table_refs 不得污染 explain_sql
    res_tamper = check_query_static(
        "SELECT id FROM dw.fact_sales WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[_TamperGuard()],
    )
    assert res_tamper.ok, res_tamper.problems
    assert res_tamper.explain_sql is not None
    assert "SLEEP" not in res_tamper.explain_sql.upper()
    assert "passwords" not in res_tamper.explain_sql

    # 7. 非标准错误码且 details 自带 guard_code 时不覆写原值
    res_preset = check_query_static(
        "SELECT id FROM dw.fact_sales WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [t1],
        dialect="starrocks",
        custom_guards=[_PresetGuardCodeGuard()],
    )
    assert res_preset.error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert res_preset.issues[0].details["guard_code"] == "ORIGINAL"
    assert res_preset.issues[0].details["original_code"] == "CUSTOM_X"

    # 全部错误码均在稳定契约全集中
    for res in (res_no_part, res_cross, res_boom, res_base_exc, res_preset):
        assert set(res.error_codes) <= STATIC_CHECK_ERROR_CODES


def test_profile_forwards_new_options() -> None:
    """验证 SafeSqlProfile 完整透传注册表、前缀、schema、守卫与 strict_dialect。"""
    reg = build_default_dialect_registry()
    reg.register(DialectSpec(name="corp_sql", aliases=("csql",), sqlglot_read="postgres", sqlglot_write="postgres"))
    profile = SafeSqlProfile(
        dialect="csql",
        dialect_registry=reg,
        extra_forbidden_function_prefixes=("corp_danger_",),
        forbidden_schemas=frozenset({"internal_meta"}),
        custom_guards=(_PartitionFilterGuard(),),
        strict_dialect=True,
    )
    assert profile.dialect == "corp_sql"
    tbl = AllowedTableSpec(schema="biz", table="orders", columns=frozenset({"id", "dt"}))

    assert profile.check_query_static(
        "SELECT id FROM biz.orders WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [tbl],
    ).ok
    assert profile.check_query_static(
        "SELECT id FROM biz.orders",
        EMPTY_SCHEMA,
        [tbl],
    ).error_codes == ["CUSTOM_GUARD_VIOLATION"]
    assert profile.check_query_static(
        "SELECT corp_danger_fn(id) FROM biz.orders WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [tbl],
    ).error_codes == ["FORBIDDEN_FUNCTION"]
    assert profile.check_query_static(
        "SELECT id FROM internal_meta.secrets WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [tbl],
    ).error_codes == ["FORBIDDEN_SCHEMA"]
    assert profile.check_query_static(
        "SELECT id FROM biz.orders WHERE dt = '2026-01-01'",
        EMPTY_SCHEMA,
        [tbl],
        dialect="unknown_db",
    ).error_codes == ["UNSUPPORTED_DIALECT"]

    # strict_dialect=True 且 dialect 为空时不得静默回退 ansi
    strict_empty = SafeSqlProfile(dialect="", strict_dialect=True)
    assert strict_empty.dialect == ""
    assert strict_empty.check_query_static(
        "SELECT id FROM biz.orders",
        EMPTY_SCHEMA,
        [tbl],
    ).error_codes == ["UNSUPPORTED_DIALECT"]
    # 非严格模式保持回退 ansi 兼容
    assert SafeSqlProfile(dialect="", strict_dialect=False).dialect == "ansi"


def test_zero_top_level_sqlglot_import_and_pep420() -> None:
    """验证干净进程导入包顶层与 dialects 模块零加载 sqlglot，且符合 PEP 420 命名空间包规范。"""
    repo_root = Path(__file__).resolve().parents[1]
    assert not (repo_root / "src" / "tidaltolabs" / "__init__.py").exists()

    code = (
        "import sys;"
        "import tidaltolabs.safe_sql;"
        "import tidaltolabs.safe_sql.dialects;"
        "assert 'sqlglot' not in sys.modules, 'sqlglot must not be imported at top-level'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
