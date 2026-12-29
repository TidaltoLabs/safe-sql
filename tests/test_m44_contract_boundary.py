"""M44c 只读契约边界测试：验证零 sqlglot 顶层导入、D32 纯净边界与严格公开面。

覆盖场景（对应 `agent-core` `SurfaceValidator` 与 `agent-evolve` 只读校验消费契约）：
1. 顶层导入与非 AST 方法调用零 `sqlglot` 导入、零 `tidaltolabs.agent_*` 依赖；
2. PEP 420 原生命名空间包（`src/tidaltolabs/` 无 `__init__.py`）、`py.typed` 存在与零运行时硬依赖；
3. 严格公开面（`__all__` 62 项无重复且全部可达）及 M44 关键导出符号完整齐备；
4. `AllowedTableSpec` / `SafeSqlProfile` / `StaticCheckIssue` 不可变与零业务字段契约；
5. 只读校验 API 对写操作/DDL 阻断与泛型/非泛型 `AllowedTableSpec` 的 `mypy --strict` 消费兼容性。
"""

from __future__ import annotations

import dataclasses
import re
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType
from typing import Any, get_args

import pytest

import tidaltolabs.safe_sql as safe_sql
from tidaltolabs.safe_sql import (
    HIDDEN_COLUMN_SKIP_REASONS,
    STATIC_CHECK_ERROR_CODES,
    AllowedTableSpec,
    HiddenColumnInjectionResult,
    HiddenColumnSkipReason,
    HiddenColumnSpec,
    QueryStaticResult,
    SafeSqlProfile,
    StaticCheckErrorCode,
    StaticCheckIssue,
    check_query_static,
    extract_referenced_tables,
    extract_select_physical_columns,
    forbidden_function_calls,
    forbidden_system_variables,
    inject_hidden_select_columns,
    load_golden_cases,
    parse_single_sql,
    render_literal,
    render_template,
    selects_star,
    summarize_db_error,
    table_references,
    used_columns,
    validate_params_schema,
    validate_template,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

EMPTY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [],
    "properties": {},
}

# M44c 重点核验的核心导出符号（供 SurfaceValidator / agent-evolve 只读校验使用）
REQUIRED_M44_EXPORTS: frozenset[str] = frozenset(
    {
        "SafeSqlProfile",
        "AllowedTableSpec",
        "StaticCheckErrorCode",
        "STATIC_CHECK_ERROR_CODES",
        "HiddenColumnSkipReason",
        "HIDDEN_COLUMN_SKIP_REASONS",
        "HiddenColumnSpec",
        "HiddenColumnInjectionResult",
        "QueryStaticResult",
        "StaticCheckIssue",
        "check_query_static",
        "parse_single_sql",
        "extract_referenced_tables",
        "table_references",
        "used_columns",
        "selects_star",
        "forbidden_function_calls",
        "forbidden_system_variables",
        "extract_select_physical_columns",
        "inject_hidden_select_columns",
        "validate_params_schema",
        "validate_template",
        "render_literal",
        "render_template",
        "summarize_db_error",
        "load_golden_cases",
    }
)


def test_top_level_import_and_pure_api_zero_sqlglot_and_zero_agent_deps() -> None:
    """独立子进程验证顶层导入及全部纯 Python API 不触发 `sqlglot` 与 `agent_*` 导入。"""
    probe = (
        "import sys; "
        "import tidaltolabs.safe_sql as s; "
        "p = s.SafeSqlProfile(dialect='pg'); "
        "schema = {'type': 'object', 'additionalProperties': False, 'required': [], 'properties': {}}; "
        "assert s.validate_params_schema(schema) == []; "
        "assert s.validate_template('SELECT 1', schema) == []; "
        "assert p.render_literal(True, 'boolean') == 'TRUE'; "
        "assert p.render_template('SELECT 1', schema, {}) == 'SELECT 1'; "
        "assert p.dialect_lex_flags().dollar_quote is True; "
        "assert list(p.iter_sql_tokens('SELECT 1')); "
        "assert p.strip_trailing_sql_comments('SELECT 1 -- note') == 'SELECT 1'; "
        "assert p.scan_top_level_order_and_limit('SELECT 1 LIMIT 2').limit_count == 2; "
        "assert p.strip_top_level_limit('SELECT 1 LIMIT 2') == 'SELECT 1'; "
        "assert s.summarize_db_error(RuntimeError('connect to 10.0.0.1:5432')) == 'connect to <内部地址>'; "
        "assert len(s.load_golden_cases()) >= 26; "
        "assert 'sqlglot' not in sys.modules, '意外在顶层或纯 API 中导入了 sqlglot'; "
        "bad = [m for m in sys.modules if m.startswith('tidaltolabs.agent')]; "
        "assert not bad, f'意外耦合了上层模块: {bad}'"
    )
    proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stderr={proc.stderr!r}, stdout={proc.stdout!r}"


def test_pep420_namespace_py_typed_and_zero_runtime_deps() -> None:
    """校验 PEP 420 原生命名空间包、PEP 561 `py.typed` 标记与零运行时硬依赖。"""
    assert not (REPO_ROOT / "src" / "tidaltolabs" / "__init__.py").exists()
    assert (REPO_ROOT / "src" / "tidaltolabs" / "safe_sql" / "py.typed").is_file()

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    deps_match = re.search(r"^dependencies\s*=\s*\[(.*?)\]", pyproject_text, flags=re.MULTILINE | re.DOTALL)
    assert deps_match is not None, "pyproject.toml 缺少 dependencies 声明"
    assert deps_match.group(1).strip() == "", f"safe-sql 必须保持零运行时硬依赖，当前: {deps_match.group(1)!r}"

    # 确认 sqlglot 仅出现在 optional-dependencies 中
    ast_match = re.search(r"^ast\s*=\s*\[(.*?)\]", pyproject_text, flags=re.MULTILINE | re.DOTALL)
    assert ast_match is not None and "sqlglot" in ast_match.group(1)


def test_strict_public_surface_and_m44_exports() -> None:
    """校验 `__all__` 无重复、全部可达，且覆盖全部 M44 核心只读校验符号。"""
    all_names = list(safe_sql.__all__)
    assert len(all_names) == len(set(all_names)), "__all__ 存在重复导出项"
    assert len(all_names) == 62

    all_set = set(all_names)
    missing = REQUIRED_M44_EXPORTS - all_set
    assert not missing, f"__all__ 缺少 M44 核心符号: {sorted(missing)}"

    for name in all_names:
        assert hasattr(safe_sql, name), f"__all__ 声明了不可达属性: {name}"

    # 显式引用各核心导出，确保 mypy --strict 对消费者导入路径完成全量检查
    _ = (
        check_query_static,
        parse_single_sql,
        extract_referenced_tables,
        table_references,
        used_columns,
        selects_star,
        forbidden_function_calls,
        forbidden_system_variables,
        extract_select_physical_columns,
        inject_hidden_select_columns,
        validate_params_schema,
        validate_template,
        render_literal,
        render_template,
        summarize_db_error,
        load_golden_cases,
    )

    assert STATIC_CHECK_ERROR_CODES == frozenset(get_args(StaticCheckErrorCode))
    assert len(STATIC_CHECK_ERROR_CODES) == 22
    assert HIDDEN_COLUMN_SKIP_REASONS == frozenset(get_args(HiddenColumnSkipReason))
    assert len(HIDDEN_COLUMN_SKIP_REASONS) == 14


def test_d32_purity_and_immutability_contracts() -> None:
    """校验 `AllowedTableSpec`、`SafeSqlProfile`、`StaticCheckIssue` 纯净边界与不可变性。"""
    table_fields = {f.name for f in dataclasses.fields(AllowedTableSpec)}
    assert table_fields == {"schema", "table", "columns", "blocked_columns", "catalog", "meta"}

    spec = AllowedTableSpec(schema="public", table="items", columns=frozenset({"id", "name"}))
    assert spec.qualified_name == "public.items"
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.table = "other"  # type: ignore[misc]

    profile = SafeSqlProfile(dialect="pg")
    with pytest.raises(dataclasses.FrozenInstanceError):
        profile.dialect = "mysql"  # type: ignore[misc]

    issue = StaticCheckIssue(code="NON_QUERY_STATEMENT", message="非只读语句", details={"statement": "DELETE"})
    assert isinstance(issue.details, MappingProxyType)
    with pytest.raises(dataclasses.FrozenInstanceError):
        issue.message = "mutated"  # type: ignore[misc]
    with pytest.raises(TypeError):
        issue.details["extra"] = "blocked"  # type: ignore[index]


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO public.items (id) VALUES (1)",
        "UPDATE public.items SET name = 'x' WHERE id = 1",
        "DELETE FROM public.items WHERE id = 1",
        "DROP TABLE public.items",
        "ALTER TABLE public.items ADD COLUMN extra TEXT",
        "CREATE TABLE public.evil (id INT)",
    ],
)
def test_readonly_validation_rejects_write_and_ddl_statements(sql: str) -> None:
    """验证 `SafeSqlProfile.check_query_static` 对写操作与 DDL 严格 fail-closed。"""
    profile = SafeSqlProfile(dialect="postgres")
    # 不显式标注 TMeta，校验 mypy --strict 默认类型参数向后兼容性
    allowlist = [AllowedTableSpec(schema="public", table="items", columns=frozenset({"id", "name"}))]
    result: QueryStaticResult[Any] = profile.check_query_static(sql, EMPTY_SCHEMA, allowlist)

    assert not result.ok
    assert result.error_codes == ["NON_QUERY_STATEMENT"]
    assert all(code in STATIC_CHECK_ERROR_CODES for code in result.error_codes)

    # 校验隐藏列注入只读结果及 skipped_reason 收敛在稳定枚举内
    inj: HiddenColumnInjectionResult = profile.inject_hidden_select_columns(
        sql,
        available_columns={"id", "tenant_id"},
        specs=[HiddenColumnSpec(alias="_tenant", candidate_columns=("tenant_id",))],
    )
    assert inj.sql == sql
    assert inj.skipped_reason is not None
    assert inj.skipped_reason in HIDDEN_COLUMN_SKIP_REASONS
