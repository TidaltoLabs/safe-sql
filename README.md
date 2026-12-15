# tidaltolabs-safe-sql

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`TidaltoLabs/agent-kit` 的 **L0 纯静态 SQL 安全校验、参数 Schema 强转与 AST 防护库**（PEP 420 原生命名空间包 `tidaltolabs.safe_sql`，当前基准版本 `1.0.0b8`）。

专注在**“零数据库真实连接”**的前提下拦截 AI 生成 SQL 或固定参数化模板中的越权表访问、敏感列泄露、引号拼接注入、`SELECT *`、多语句堆叠与异常堆栈脱敏。

> **重要破坏性说明（自 `1.0.0b7` 起）**：已移除硬编码 `DEFAULT_CATALOG` 与 `"lakehouse"` 默认 catalog 回退，`check_query_static(..., default_catalog=None)` 必须由业务宿主显式注入。

## 三道静态防护防线

```mermaid
flowchart LR
    Input["SQL 模板 + params_schema + 运行时参数"] --> S1["1. 参数 Schema 与占位符校验 (validate_params_schema / validate_template)"]
    S1 --> S2["2. 例值安全渲染 (build_example_values -> render_template)"]
    S2 --> S3["3. sqlglot AST 静态沙箱 (check_query_static)"]
    S3 --> Out["QueryStaticResult: ok / problems / example_sql / explain_sql / asset_ids"]
    Out --> Opt["4. 可选大表导出前隐式物理列提取与注入 (extract_select_physical_columns / inject_hidden_select_columns)"]
```

## 安装

```bash
# uv（推荐，含 sqlglot AST 静态分析扩展，生产必装 [ast]）
uv add --prerelease=allow "tidaltolabs-safe-sql[ast]==1.0.0b8"

# pip
pip install "tidaltolabs-safe-sql[ast]==1.0.0b8"
```

仅使用 Schema 与模板渲染时可安装基础包（无第三方依赖）；调用 AST 模块函数需安装 `[ast]`（`sqlglot>=25.0`）。要求 Python `>=3.11`。

## 快速上手

```python
from tidaltolabs.safe_sql import (
    SpaceTable,
    check_query_static,
    coerce_params,
    inject_hidden_select_columns,
    HiddenColumnSpec,
    render_template,
)

# 1. 定义授权工作空间内的物理表与敏感列清单
tables = [
    SpaceTable(
        asset_id=101,
        asset_code="sales_dwd",
        table_name="dwd_sales_order",
        schema="mart",
        catalog="analytics",
        datasource_code="starrocks_prod",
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
"""

# 2. 三道防线全量静态校验（显式传递宿主 default_catalog）
res = check_query_static(
    sql_tpl,
    params_schema,
    tables,
    dialect="starrocks",
    default_catalog="analytics",
)
assert res.ok, res.problems

# 3. 运行时强转入参并渲染可安全执行的 SQL
clean_params = coerce_params(params_schema, {"start_date": "2026-12-01", "min_amount": 500})
exec_sql = render_template(sql_tpl, params_schema, clean_params)

# 4. 需要时无感注入脱敏或分片所需的隐藏物理列（如 org_id）
inj = inject_hidden_select_columns(
    exec_sql,
    available_columns={"order_id", "org_code", "amount", "org_id"},
    specs=[HiddenColumnSpec(alias="_hidden_org_id", candidate_columns=("org_id",))],
)
```

## 文档导航

| 文档 | 内容摘要 | 适用读者 |
|---|---|---|
| [完整 API 与常量参考](docs/api-reference.md) | 全部 43 个导出符号签名、19 个安全常量精确阈值、`HiddenColumnSpec` 与异常汇总 | SQL 沙箱与导出链路开发者 |
| [业务集成指南](docs/integration.md) | `default_catalog` 注入、CTE 作用域验证、引号占位符踩坑与导出隐式列注入最佳实践 | 数仓 / BI Agent 业务宿主 |

## 本地验证

```bash
uv run --extra dev --extra ast ruff check .
uv run --extra dev --extra ast mypy src tests
uv run --extra dev --extra ast pytest --cov=tidaltolabs.safe_sql --cov-fail-under=85 -q
```

## 开源协议

[Apache-2.0](LICENSE)
