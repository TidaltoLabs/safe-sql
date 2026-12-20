"""M34c 统一词法扫描器 `lexer.py`、MySQL 系统变量拦截、重复别名 fail-closed 与对抗属性测试。"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tidaltolabs.safe_sql import (
    AllowedTableSpec,
    DialectLexFlags,
    SqlToken,
    check_query_static,
    dialect_lex_flags,
    forbidden_system_variables,
    iter_sql_tokens,
    parse_single_sql,
)

EMPTY_SCHEMA: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "required": [],
    "properties": {},
}


def _assert_lossless(sql: str, dialect: str) -> list[SqlToken]:
    """断言 token 流无损拼接等于原串，且字符偏移 `[start, end)` 严格连续。"""
    tokens = list(iter_sql_tokens(sql, dialect=dialect))
    assert "".join(tok.text for tok in tokens) == sql
    cursor = 0
    for tok in tokens:
        assert isinstance(tok, SqlToken)
        assert tok.start == cursor
        assert tok.end == cursor + len(tok.text)
        assert tok.end > tok.start
        cursor = tok.end
    assert cursor == len(sql)
    return tokens


def test_lexer_multidialect_quotes_comments_and_delimiters() -> None:
    """覆盖单/双/反引号、方括号标识符、美元引号、嵌套块注释、行注释与未闭合边界。"""
    # 1. 基础结构 token：括号、逗号、分号、数字、单词、空白
    tokens = _assert_lossless("SELECT a, 3.14 FROM (t1); -- tail\r\nSELECT 1", "ansi")
    kinds = [t.kind for t in tokens if t.kind != "whitespace"]
    assert kinds == [
        "word",
        "word",
        "comma",
        "number",
        "word",
        "lparen",
        "word",
        "rparen",
        "semicolon",
        "line_comment",
        "word",
        "number",
    ]

    # 2. PostgreSQL 美元引号（含 Unicode 标签），排除数字位置参数 $1；方括号不吞数组下标
    pg_sql = "SELECT $$a; -- /* b */$$, $中$inner$中$, arr[1], $1 FROM t /* outer /* inner */ end */"
    pg_toks = _assert_lossless(pg_sql, "postgres")
    assert [t.text for t in pg_toks if t.kind == "dollar_string"] == [
        "$$a; -- /* b */$$",
        "$中$inner$中$",
    ]
    assert [t.text for t in pg_toks if t.kind == "block_comment"] == ["/* outer /* inner */ end */"]
    assert not any(t.kind == "ident" for t in pg_toks)

    # 3. ANSI 与 PG 对反斜杠和 E'...' 的精确区分
    ansi_toks = _assert_lossless(r"SELECT 'C:\', LIKE'C:\', E'it\'s ok' FROM t", "ansi")
    ansi_strings = [t.text for t in ansi_toks if t.kind == "string"]
    assert ansi_strings == [r"'C:\'", r"'C:\'", r"'it\'s ok'"]

    # 4. MySQL：默认反斜杠转义、`#` 行注释、反引号标识符，不启用美元引号
    mysql_toks = _assert_lossless(
        r"""SELECT 'it\'s ok', `col``name`, $$ FROM t # hash comment""" + "\rLIMIT 1",
        "mysql",
    )
    assert [t.text for t in mysql_toks if t.kind == "string"] == [r"'it\'s ok'"]
    assert [t.text for t in mysql_toks if t.kind == "ident"] == ["`col``name`"]
    assert [t.text for t in mysql_toks if t.kind == "line_comment"] == ["# hash comment"]
    assert not any(t.kind == "dollar_string" for t in mysql_toks)

    # 5. SQLite / T-SQL：方括号标识符 `[col]]name]`，支持 `]]` 转义
    sqlite_toks = _assert_lossless("SELECT [col]] name] FROM [my tbl]", "sqlite")
    assert [t.text for t in sqlite_toks if t.kind == "ident"] == ["[col]] name]", "[my tbl]"]

    # 6. `double_quote_backslash=True` 显式覆写
    dq_toks = list(
        iter_sql_tokens(
            r'SELECT "a\"b" FROM t',
            dialect="ansi",
            double_quote_backslash=True,
        )
    )
    assert [t.text for t in dq_toks if t.kind == "ident"] == [r'"a\"b"']

    # 7. 未闭合字符串 / 美元引号 / 嵌套块注释 / 空串不越界不死循环
    assert _assert_lossless("", "ansi") == []
    for unclosed, dialect in (
        ("'unclosed", "ansi"),
        ("$$unclosed", "postgres"),
        ("/* outer /* inner */", "postgres"),
        ("[unclosed", "sqlite"),
        ('`unclosed', "mysql"),
        ('"unclosed', "ansi"),
    ):
        toks = _assert_lossless(unclosed, dialect)
        assert len(toks) == 1
        assert toks[0].closed is False

    # 8. 单独 `\r` 换行正确终结行注释
    cr_toks = _assert_lossless("SELECT 1 -- c\rLIMIT 2", "ansi")
    assert [t.text for t in cr_toks if t.kind == "line_comment"] == ["-- c"]
    assert any(t.kind == "word" and t.text == "LIMIT" for t in cr_toks)

    # 9. ANSI 默认不启用美元引号，避免将 `$a + $b$ FROM t` 误吞为 dollar_string；PG 正常识别
    ansi_dollar_sql = "SELECT $a + $b$ FROM t"
    ansi_dollar_toks = _assert_lossless(ansi_dollar_sql, "ansi")
    assert not any(t.kind == "dollar_string" for t in ansi_dollar_toks)
    assert [t.text for t in ansi_dollar_toks if t.kind == "word"] == ["SELECT", "a", "b", "FROM", "t"]

    pg_dollar_sql = "SELECT $b$ FROM t $b$ AS x FROM t"
    pg_dollar_toks = _assert_lossless(pg_dollar_sql, "postgres")
    assert [t.text for t in pg_dollar_toks if t.kind == "dollar_string"] == ["$b$ FROM t $b$"]
    pg_unclosed_toks = _assert_lossless(ansi_dollar_sql, "postgres")
    assert [t.text for t in pg_unclosed_toks if t.kind == "dollar_string"] == ["$b$ FROM t"]


def test_mysql_system_variables_blocked_without_false_positives() -> None:
    """拦截 MySQL / StarRocks / Doris 系统变量读写，且对 PG 全文操作符与字面量零误杀。"""
    users = AllowedTableSpec(schema="app", table="users", columns=frozenset({"id", "name"}))
    attacks = [
        ("mysql", "SELECT @@datadir FROM app.users", "@@datadir"),
        ("mysql", "SELECT @@version FROM app.users", "@@version"),
        ("mysql", "SELECT @@global.secure_file_priv FROM app.users", "@@global.secure_file_priv"),
        ("mysql", "SELECT @@session.sql_mode FROM app.users", "@@session.sql_mode"),
        ("mysql", "SELECT @@local.autocommit FROM app.users", "@@local.autocommit"),
        ("mysql", "SELECT @@persist.max_connections FROM app.users", "@@persist.max_connections"),
        ("mysql", "SELECT id FROM app.users WHERE @@version LIKE '8%'", "@@version"),
        ("starrocks", "SELECT @@global.time_zone FROM app.users", "@@global.time_zone"),
        ("doris", "SELECT @@hostname FROM app.users", "@@hostname"),
        ("mysql", "SELECT @@version", "@@version"),
    ]
    for dialect, sql, expected_var in attacks:
        tree = parse_single_sql(sql, dialect=dialect)
        assert expected_var in forbidden_system_variables(tree), (dialect, sql)
        res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect=dialect)
        assert res.error_codes == ["SYSTEM_VARIABLE_FORBIDDEN"], (dialect, sql, res.error_codes)

    # SET 系统变量语句被 NON_QUERY_STATEMENT 阻断
    set_res = check_query_static("SET @@global.max_connections = 1", EMPTY_SCHEMA, [users], dialect="mysql")
    assert set_res.error_codes == ["NON_QUERY_STATEMENT"]

    # 正常查询零误杀：字符串字面量、引号别名与 PG 全文检索 `@@` 运算符
    assert check_query_static(
        "SELECT id, '@@datadir' AS `@@version` FROM app.users",
        EMPTY_SCHEMA,
        [users],
        dialect="mysql",
    ).ok
    pg_users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "name"}))
    pg_fts = check_query_static(
        "SELECT id FROM public.users WHERE to_tsvector(name) @@ to_tsquery('alice')",
        EMPTY_SCHEMA,
        [pg_users],
        dialect="postgres",
    )
    assert pg_fts.ok, pg_fts.problems


def test_duplicate_table_alias_fail_closed_and_valid_shadowing_allowed() -> None:
    """重复/模糊表别名静态 fail-closed，且不误杀正当子查询遮蔽、不同别名自连接与跨 catalog 全限定。"""
    users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "name"}))
    orders = AllowedTableSpec(schema="public", table="orders", columns=frozenset({"id", "user_id"}))
    users_open = AllowedTableSpec(schema="public", table="users")
    orders_open = AllowedTableSpec(schema="public", table="orders")
    other_users = AllowedTableSpec(schema="archive", table="users", columns=frozenset({"id", "name"}))

    blocked_cases = [
        # 1. 仅声明 columns 白名单时物理表与派生表撞名（M29 P2）
        ("SELECT u.ssn FROM public.users u JOIN (SELECT 1 AS ssn) u ON true", [users]),
        # 2. 即使未声明任何列限制，显式重复别名同样 fail-closed
        ("SELECT u.id FROM public.users u JOIN public.orders u ON u.id = u.user_id", [users_open, orders_open]),
        # 3. 物理表裸名撞上派生表显式别名
        ("SELECT users.id FROM public.users JOIN (SELECT 1 AS ssn) users ON true", [users]),
        # 4. 同一物理表无别名重复引用
        ("SELECT users.id FROM public.users JOIN public.users ON true", [users]),
        # 5. CTE 与物理表撞名
        (
            "WITH dup AS (SELECT 1 AS ssn) SELECT dup.ssn FROM public.users dup JOIN dup ON true",
            [users],
        ),
        # 6. 不同 schema 同名表均无别名且使用单段裸 `users.id` 歧义引用
        (
            "SELECT users.id FROM public.users JOIN archive.users ON public.users.id = archive.users.id",
            [users, other_users],
        ),
    ]
    for sql, specs in blocked_cases:
        res = check_query_static(sql, EMPTY_SCHEMA, specs, dialect="postgres")
        assert "DUPLICATE_TABLE_ALIAS" in res.error_codes, (sql, res.error_codes, res.problems)

    # 正当查询零误杀
    allowed_cases = [
        # 不同别名的自连接
        ("SELECT e.id, m.name FROM public.users e JOIN public.users m ON e.id = m.id", [users]),
        # 关联子查询内层遮蔽外层别名（不同 SELECT 层级）
        (
            "SELECT u.id FROM public.users u WHERE EXISTS "
            "(SELECT 1 FROM public.orders u WHERE u.user_id = 1)",
            [users, orders],
        ),
        # 不同 schema 同名表全部使用 schema 限定引用
        (
            "SELECT public.users.id, archive.users.name FROM public.users "
            "JOIN archive.users ON public.users.id = archive.users.id",
            [users, other_users],
        ),
    ]
    for sql, specs in allowed_cases:
        res = check_query_static(sql, EMPTY_SCHEMA, specs, dialect="postgres")
        assert res.ok, (sql, res.problems)


@settings(max_examples=120, deadline=None)
@given(
    sql=st.text(
        alphabet="abcABC0123_'\"`[]$/*-#;\r\n\t ()=,\\中",
        max_size=80,
    ),
    dialect=st.sampled_from(["ansi", "postgres", "duckdb", "sqlite", "mysql", "starrocks", "doris"]),
)
def test_property_lexer_lossless_and_contiguous(sql: str, dialect: str) -> None:
    """属性测试：任意对抗文本在全部方言下均保持无损切分、连续偏移且不抛异常。"""
    _assert_lossless(sql, dialect)


@settings(max_examples=50, deadline=None)
@given(
    alias=st.from_regex(r"[a-z][a-z0-9_]{0,8}", fullmatch=True).filter(
        lambda s: s not in {"on", "as", "in", "is", "or", "by", "to", "no", "of", "at", "do"}
    ),
    col=st.sampled_from(["ssn", "secret", "email", "token"]),
)
def test_property_duplicate_alias_always_rejected(alias: str, col: str) -> None:
    """属性测试：任意合法重复别名企图混用物理表与派生表，均必须被静态层 fail-closed 拦截。"""
    users = AllowedTableSpec(schema="public", table="users", columns=frozenset({"id", "name"}))
    sql = f"SELECT {alias}.{col} FROM public.users {alias} JOIN (SELECT 1 AS {col}) {alias} ON true"
    res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect="postgres")
    assert not res.ok, (sql, res.problems)
    assert "DUPLICATE_TABLE_ALIAS" in res.error_codes, (sql, res.error_codes)


@pytest.mark.parametrize(
    "var_expr",
    ["@@datadir", "@@version", "@@secure_file_priv", "@@global.datadir", "@@session.wait_timeout"],
)
def test_property_mysql_sysvar_embedded_in_expressions(var_expr: str) -> None:
    """系统变量嵌入子查询、函数参数或 CASE 表达式时均不得逃逸静态拦截。"""
    users = AllowedTableSpec(schema="app", table="users", columns=frozenset({"id", "name"}))
    sql = f"SELECT id FROM app.users WHERE CASE WHEN LENGTH({var_expr}) > 0 THEN 1 ELSE 0 END = 1"
    res = check_query_static(sql, EMPTY_SCHEMA, [users], dialect="mysql")
    assert res.error_codes == ["SYSTEM_VARIABLE_FORBIDDEN"]


@pytest.mark.parametrize(
    ("sql", "dialect", "expected_kind"),
    [
        ("'", "ansi", "string"),
        ("'unclosed", "ansi", "string"),
        ("'escaped''", "ansi", "string"),
        (r"'escaped\'", "mysql", "string"),
        (r"E'escaped\'", "postgres", "string"),
        ('"', "ansi", "ident"),
        ('"unclosed', "ansi", "ident"),
        ('"doubled""', "ansi", "ident"),
        ("`", "mysql", "ident"),
        ("`unclosed", "mysql", "ident"),
        ("`doubled``", "mysql", "ident"),
        ("[", "sqlite", "ident"),
        ("[unclosed", "sqlite", "ident"),
        ("[doubled]]", "sqlite", "ident"),
        ("$$unclosed", "postgres", "dollar_string"),
        ("$$$", "postgres", "dollar_string"),
        ("$tag$unclosed", "snowflake", "dollar_string"),
        ("/*", "ansi", "block_comment"),
        ("/* unclosed", "ansi", "block_comment"),
        ("/* outer /* inner */", "postgres", "block_comment"),
        ("/* outer /* inner */", "duckdb", "block_comment"),
    ],
)
def test_sql_token_closed_false_cases(sql: str, dialect: str, expected_kind: str) -> None:
    """精确覆盖全部 6 类未闭合 token（含单字符、转义结尾、双写结尾与嵌套块注释边界）。"""
    toks = _assert_lossless(sql, dialect)
    if sql.startswith("E'"):
        assert len(toks) == 2
        assert toks[0].kind == "word" and toks[0].text == "E" and toks[0].closed is True
    else:
        assert len(toks) == 1
    assert toks[-1].kind == expected_kind
    assert toks[-1].closed is False


@pytest.mark.parametrize(
    ("sql", "dialect", "expected_kind"),
    [
        ("''", "ansi", "string"),
        ("'ok'", "ansi", "string"),
        (r"'C:\'", "ansi", "string"),
        (r"'it\'s'", "mysql", "string"),
        ('""', "ansi", "ident"),
        ('"col""name"', "ansi", "ident"),
        ("``", "mysql", "ident"),
        ("`col``name`", "mysql", "ident"),
        ("[]", "sqlite", "ident"),
        ("[col]]name]", "sqlite", "ident"),
        ("$$$$", "postgres", "dollar_string"),
        ("$$ok$$", "postgres", "dollar_string"),
        ("$tag$ok$tag$", "duckdb", "dollar_string"),
        ("/**/", "ansi", "block_comment"),
        ("/* ok */", "ansi", "block_comment"),
        ("/* /* inner */", "mysql", "block_comment"),
        ("/* outer /* inner */ end */", "postgres", "block_comment"),
    ],
)
def test_sql_token_closed_true_cases(sql: str, dialect: str, expected_kind: str) -> None:
    """已闭合引号、美元引号与块注释必须保持 `closed=True`。"""
    toks = _assert_lossless(sql, dialect)
    assert len(toks) == 1
    assert toks[0].kind == expected_kind
    assert toks[0].closed is True


def test_sql_token_mixed_stream_and_default_closed() -> None:
    """混合 SQL 流中仅末尾未闭合 token 为 `closed=False`，其余与手动构造 token 默认为 `True`。"""
    default_tok = SqlToken("word", "SELECT", 0, 6)
    assert default_tok.closed is True

    toks = _assert_lossless("SELECT 'ok', \"id\" FROM [t] -- note\nWHERE a = 'oops", "sqlite")
    assert all(tok.closed for tok in toks[:-1])
    assert toks[-1].kind == "string"
    assert toks[-1].text == "'oops"
    assert toks[-1].closed is False

    dq_bs_toks = _assert_lossless(r'"escaped\"', "ansi")
    assert len(dq_bs_toks) == 1  # 默认 double_quote_backslash=False，\" 处即闭合
    assert dq_bs_toks[0].closed is True
    dq_bs_unclosed = list(iter_sql_tokens(r'"escaped\"', dialect="ansi", double_quote_backslash=True))
    assert len(dq_bs_unclosed) == 1
    assert dq_bs_unclosed[0].closed is False


def test_dialect_lex_flags_public_api_and_readonly() -> None:
    """验证公开 `DialectLexFlags` / `dialect_lex_flags` 多方言配置、归一化、显式覆写与只读约束。"""
    ansi = dialect_lex_flags()
    assert isinstance(ansi, DialectLexFlags)
    assert ansi == DialectLexFlags(
        backslash_escape=False,
        hash_comment=False,
        pg_escape_string=True,
        backtick_quote=False,
        bracket_ident=False,
        dollar_quote=False,
        nested_block_comment=False,
    )
    assert dialect_lex_flags("") == ansi
    assert dialect_lex_flags("  ANSI ") == ansi

    for name in ("mysql", "starrocks", "doris", " MySQL "):
        f = dialect_lex_flags(name)
        assert f.backslash_escape is True
        assert f.hash_comment is True
        assert f.pg_escape_string is False
        assert f.backtick_quote is True
        assert f.bracket_ident is False
        assert f.dollar_quote is False
        assert f.nested_block_comment is False

    for name in ("postgres", "postgresql", "duckdb"):
        f = dialect_lex_flags(name)
        assert f.backslash_escape is False
        assert f.hash_comment is False
        assert f.pg_escape_string is True
        assert f.dollar_quote is True
        assert f.nested_block_comment is True
        assert f.bracket_ident is False
        assert f.backtick_quote is (name == "duckdb")

    assert dialect_lex_flags("snowflake").dollar_quote is True
    assert dialect_lex_flags("snowflake").nested_block_comment is False

    for name in ("sqlite", "tsql", "mssql", "sqlserver", "access"):
        f = dialect_lex_flags(name)
        assert f.bracket_ident is True
        assert f.backtick_quote is (name == "sqlite")
        assert f.backslash_escape is False

    for name in ("bigquery", "spark", "hive", "databricks"):
        f = dialect_lex_flags(name)
        assert f.backtick_quote is True
        assert f.backslash_escape is False
        assert f.dollar_quote is False

    # 未知方言回退到安全默认值（关闭反斜杠、# 注释、反引号、方括号、美元引号与嵌套块注释）
    unknown = dialect_lex_flags("oracle")
    assert unknown == DialectLexFlags(
        backslash_escape=False,
        hash_comment=False,
        pg_escape_string=False,
        backtick_quote=False,
        bracket_ident=False,
        dollar_quote=False,
        nested_block_comment=False,
    )

    # 显式关键字覆写优先级高于方言默认
    overridden = dialect_lex_flags(
        "ansi",
        backslash_escape=True,
        backtick_quote=True,
        bracket_ident=True,
        dollar_quote=True,
        hash_comment=True,
        nested_block_comment=True,
    )
    assert overridden.backslash_escape is True
    assert overridden.backtick_quote is True
    assert overridden.bracket_ident is True
    assert overridden.dollar_quote is True
    assert overridden.hash_comment is True
    assert overridden.nested_block_comment is True

    # frozen dataclass 禁止原地篡改
    with pytest.raises(FrozenInstanceError):
        ansi.backslash_escape = True  # type: ignore[misc]


def test_dialect_lex_flags_aliases() -> None:
    """验证 `pg`/`sr` 等方言简称别名（大小写不敏感）与全称词法开关及 token 流完全一致。"""
    # 方言简称开关归一化断言
    assert dialect_lex_flags("pg") == dialect_lex_flags("postgres")
    assert dialect_lex_flags("PG") == dialect_lex_flags("postgres")
    assert dialect_lex_flags("sr") == dialect_lex_flags("starrocks")
    assert dialect_lex_flags("SR") == dialect_lex_flags("starrocks")

    # 词法切分结果与全称完全一致
    pg_sql = "SELECT $$a;b$$"
    assert list(iter_sql_tokens(pg_sql, dialect="pg")) == list(
        iter_sql_tokens(pg_sql, dialect="postgres")
    )
    sr_sql = "SELECT 'a\\';b'"
    assert list(iter_sql_tokens(sr_sql, dialect="sr")) == list(
        iter_sql_tokens(sr_sql, dialect="starrocks")
    )


def test_pyproject_keeps_zero_runtime_dependencies() -> None:
    """守卫 `safe-sql` 保持 `1.2.0rc2` 版本号与零硬运行时依赖。"""
    pyproject_text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.2.0rc2"' in pyproject_text
    assert "\ndependencies = []\n" in pyproject_text
