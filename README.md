# tidaltolabs-safe-sql

轻量、零强依赖的参数化 SQL 固定查询安全渲染与静态校验工具包（PEP 420 原生命名空间包 `tidaltolabs.safe_sql`），适用于 MCP 数据空间、AI 固定查询工具及多语言后端之间的参数化 SQL 安全契约统一。

## 版本定位与安装

稳定基线为 **`0.1.0`**，`v1.0.0-beta.2`（PEP 440 `1.0.0b2`）已并入 `agent-kit` 全仓统一预发布频道：

```bash
# 仅需参数 Schema 校验、模板渲染、报错脱敏与黄金契约（零外部运行时依赖）
pip install tidaltolabs-safe-sql
# 或使用 uv
uv add tidaltolabs-safe-sql

# 如需基于 sqlglot 的 SQL AST 静态表/列校验与三段全限定改写
pip install "tidaltolabs-safe-sql[ast]"
# 或使用 uv
uv add "tidaltolabs-safe-sql[ast]"
```

## 快速上手

```python
from tidaltolabs.safe_sql import (
    SpaceTable,
    check_query_static,
    render_template,
    validate_params_schema,
    validate_template,
)

schema = {
    "type": "object",
    "additionalProperties": False,
    "required": ["org_name"],
    "properties": {
        "org_name": {"type": "string", "description": "组织名称", "example": "一厂"},
        "limit": {"type": "integer", "description": "返回条数", "default": 50, "minimum": 1, "maximum": 500},
    },
}
sql_tpl = "SELECT dept, cnt FROM dws_org_stats WHERE org_name = #{org_name} LIMIT #{limit}"

assert not validate_params_schema(schema)
assert not validate_template(sql_tpl, schema)

rendered = render_template(sql_tpl, schema, {"org_name": "二厂"})
# -> "SELECT dept, cnt FROM dws_org_stats WHERE org_name = '二厂' LIMIT 50"

# 可选 AST 静态检查（需安装 extra `ast`，默认方言 starrocks、默认 catalog=lakehouse）
res = check_query_static(
    sql_tpl,
    schema,
    tables=[
        SpaceTable(
            asset_id=1,
            asset_code="dws_org_stats",
            table_name="dws_org_stats",
            schema="dws",
            catalog="lakehouse",
            datasource_code="sr-prod",
            blocked_columns=frozenset({"id_card"}),
        )
    ],
)
assert res.ok
```

## 核心能力与公开 API

- **受限 JSON Schema 校验（`schema.py`）**：`validate_params_schema`、`coerce_params`、`check_scalar_param`、`check_string_chars`、`build_example_values`、`pick_example_value`。强制 `additionalProperties=false`、`default` 约束、`int64` 边界及 `boolean`/`float` 严格区分。
- **确定性 SQL 模板校验与字面量渲染（`template.py`）**：`validate_template`、`render_template`、`render_literal`、`PLACEHOLDER_RE`、`FORBIDDEN_TEMPLATE_TOKENS`。禁止引号内占位符、禁止 `#{name?}`、屏蔽 `#`/`;`/`--`/`/*`/`\`/`NUL`、负数加括号 `(-5)`、小数禁止科学计数法、字符串单引号加倍并严防二次占位符注入。
- **跨语言黄金契约与报错脱敏（`contracts.py` + `golden_cases.json`）**：`load_golden_cases`、`summarize_db_error`、`CONNECTION_ERROR_CODES`、`ACCESS_ERROR_CODES`。内置 26 条可跨语言（Python / Kotlin / TypeScript）复用的渲染与安全拒绝用例。
- **`sqlglot` AST 静态沙箱（`ast_guard.py`，可选 `[ast]`）**：`check_query_static`、`QueryStaticResult`、`SpaceTable`、`parse_single_sql`、`table_references`、`used_columns`、`selects_star`、`DEFAULT_CATALOG`（`"lakehouse"`，默认方言 `dialect="starrocks"`）。验证单条只读 `SELECT / WITH`、排除匿名 CTE 同名表与表函数、拦截敏感列与 `SELECT *`，并自动改写三段反引号全限定名生成 `EXPLAIN` 语句。

## 与 `agent-kit` 生态接缝契约

- 属于 `TidaltoLabs/agent-kit` **L0 零业务依赖底座**，本身不依赖 `agent-protocol`、`agent-llm` 或 `agent-core`。
- 业务宿主或插件（如数据库固定查询工具、MCP Data Space Server）将其挂载为参数验证、SQL 安全渲染与只读静态审计器，避免业务方重造 SQL 注入/CTE 逃逸防护逻辑。

## 开发与验证

```bash
uv run --extra dev ruff check .
uv run --extra dev mypy src tests
uv run --extra dev pytest --cov=tidaltolabs.safe_sql --cov-fail-under=85 -q
```

## 开源协议

基于 Apache License 2.0 发布，详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。