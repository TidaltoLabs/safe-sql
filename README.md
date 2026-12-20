# tidaltolabs-safe-sql

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`TidaltoLabs/agent-kit` 的 **L0 纯静态 SQL 安全校验、参数 Schema 强转与 AST 防护库**（PEP 420 原生命名空间包 `tidaltolabs.safe_sql`，当前基准版本 `1.0.0`）。

专注在**“零数据库真实连接”**的前提下拦截 SQL 模板或查询语句中的越权表访问、禁用/非授权列泄露、动态列投影（`COLUMNS(...)`）、高危函数调用、引号拼接注入、`SELECT *`、多语句堆叠与异常堆栈脱敏。

> **重要破坏性变更（`[Unreleased]`）**：已移除宿主耦合型 `SpaceTable`（含跨数据源检查）、`ExportLimitResult` 与 `strip_or_preserve_export_limit()`；全面重构为纯 SQL 语义的 `AllowedTableSpec`、`StaticCheckIssue`、`forbidden_function_calls()` 与 `strip_top_level_limit()`。详见 [CHANGELOG.md](CHANGELOG.md)。

## 三道静态防护防线

```mermaid
flowchart LR
    Input["SQL 模板 + params_schema + 运行时参数"] --> S1["1. 参数 Schema 与占位符校验 (validate_params_schema / validate_template)"]
    S1 --> S2["2. 方言感知例值安全渲染 (build_example_values -> render_template)"]
    S2 --> S3["3. sqlglot AST 静态沙箱 (check_query_static)"]
    S3 --> Out["QueryStaticResult: ok / problems / issues / error_codes / example_sql / explain_sql / referenced_tables"]
    Out --> Opt["4. 可选隐式物理列提取与注入 (extract_select_physical_columns / inject_hidden_select_columns)"]
```

## 安装

```bash
# uv（推荐，含 sqlglot AST 静态分析扩展，生产必装 [ast]）
uv add "tidaltolabs-safe-sql[ast]==1.0.0"

# pip
pip install "tidaltolabs-safe-sql[ast]==1.0.0"
```

仅使用 Schema 与模板渲染时可安装基础包（零第三方依赖）；调用 AST 模块函数需安装 `[ast]`（`sqlglot>=25.0`）。要求 Python `>=3.10`。

## 快速上手

```python
from tidaltolabs.safe_sql import (
    AllowedTableSpec,
    HiddenColumnSpec,
    check_query_static,
    coerce_params,
    inject_hidden_select_columns,
    render_template,
    strip_top_level_limit,
)

# 1. 定义允许访问的物理表、列白名单与禁用列
tables = [
    AllowedTableSpec(
        schema="mart",
        table="dwd_sales_order",
        catalog="analytics",
        columns=frozenset({"order_id", "org_code", "amount", "dt"}),
        blocked_columns=frozenset({"customer_phone", "id_card"}),
    )
]

params_schema = {
    "type": "object",
    "additionalProperties": False,
    "required": ["start_date"],
    "properties": {
        "start_date": {
            "type": "string",
            "format": "date",
            "description": "起始日期",
            "example": "2026-01-01",
        },
        "min_amount": {
            "type": "number",
            "description": "最小订单金额",
            "default": 0,
            "example": 100.5,
        },
    },
}

sql_tpl = """
SELECT order_id, org_code, amount
FROM analytics.mart.dwd_sales_order
WHERE dt >= #{start_date} AND amount >= #{min_amount}
LIMIT 100
"""

# 2. 三道防线全量静态校验（显式传递宿主 default_catalog 与目标 dialect）
res = check_query_static(
    sql_tpl,
    params_schema,
    tables,
    dialect="starrocks",
    default_catalog="analytics",
)
assert res.ok, (res.error_codes, res.problems)

# 3. 运行时强转入参并渲染可安全执行的 SQL（可按方言控制布尔字面量）
clean_params = coerce_params(params_schema, {"start_date": "2026-12-01", "min_amount": 500})
exec_sql = render_template(sql_tpl, params_schema, clean_params, dialect="starrocks")

# 4. 需要导出全量结果时安全剥离顶层 LIMIT / FETCH（支持前置与后置 OFFSET）
export_sql = strip_top_level_limit(exec_sql, dialect="starrocks")

# 5. 需要时无感注入脱敏或分片所需的隐藏物理列（如 org_id）
inj = inject_hidden_select_columns(
    exec_sql,
    available_columns={"order_id", "org_code", "amount", "org_id"},
    specs=[HiddenColumnSpec(alias="_hidden_org_id", candidate_columns=("org_id",))],
)
```

## 稳定错误码与原因码契约

- **稳定机器契约**：`QueryStaticResult.error_codes`、`StaticCheckIssue.code`（全集见 `STATIC_CHECK_ERROR_CODES` / `StaticCheckErrorCode`，共 22 项）以及 `HiddenColumnInjectionResult.skipped_reason`（全集见 `HIDDEN_COLUMN_SKIP_REASONS` / `HiddenColumnSkipReason`，共 14 项）构成稳定契约；
- **非契约人类可读文案**：`StaticCheckIssue.message` 与 `QueryStaticResult.problems` 仅用于面向开发者/用户的中文诊断提示，不构成稳定契约，后续版本可能调整措辞；
- **结构化诊断实体**：`StaticCheckIssue.details` 在涉及表/列/函数/系统变量/别名拦截时提供结构化映射（如 `{"tables": [...]}`、`{"columns": [...]}`、`{"functions": [...]}`），保持 `StaticCheckIssue(code, message)` 两参构造向后兼容。

推荐断言范式（不要匹配中文 `message` 文案）：

```python
from tidaltolabs.safe_sql import STATIC_CHECK_ERROR_CODES

assert not res.ok
assert "TABLE_NOT_ALLOWED" in res.error_codes
assert set(res.error_codes) <= STATIC_CHECK_ERROR_CODES
table_issue = next(it for it in res.issues if it.code == "TABLE_NOT_ALLOWED")
assert "secret_db.ghost_tbl" in table_issue.details["tables"]
```

## 文档导航

| 文档 | 内容摘要 | 适用读者 |
|---|---|---|
| [完整 API 与常量参考](docs/api-reference.md) | 全部 51 个导出符号签名、安全常量精确阈值、`AllowedTableSpec`/`StaticCheckIssue`、`FORBIDDEN_FUNCTIONS` 与异常汇总 | SQL 沙箱与导出链路开发者 |
| [业务集成指南](docs/integration.md) | `default_catalog` 注入、作用域列白名单、高危函数与整行绕过防护、方言词法 `LIMIT/FETCH` 剥离最佳实践 | 数据网关 / BI / Agent 业务宿主 |

## 已知限制

- 在 PostgreSQL / DuckDB 方言下，当受限表（声明了非空 `blocked_columns` 或 `columns`）的表名与列名完全相同时（如 `SELECT status FROM public.status`），保守防御策略会触发 `WHOLE_ROW_REFERENCE_FORBIDDEN`；请通过显式表别名限定列名（如 `SELECT s.status FROM public.status s`）规避。

## 本地验证

```bash
uv run --extra dev --extra ast ruff check .
uv run --extra dev --extra ast mypy src tests
uv run --extra dev --extra ast pytest --cov=tidaltolabs.safe_sql --cov-fail-under=85 -q
```

## 开源协议

[Apache-2.0](LICENSE)
