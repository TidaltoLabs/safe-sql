# safe-sql 业务集成指南

本文档面向基于 `safe-sql` 构建 AI Text-to-SQL、数据门户查询、大表分片导出与 MCP 数据源网关的业务宿主系统。

---

## 1. 宿主显式注入 `default_catalog` 规范

自 `1.0.0` 正式契约起，`safe-sql` **不再内置任何 `"lakehouse"` 默认 catalog**：
- `check_query_static(..., default_catalog=None)` 默认不假定三段式表名的默认 catalog。
- 业务宿主应在自己的服务层显式声明配置或常量：

```python
from tidaltolabs.safe_sql import check_query_static as _check_query_static

HOST_DEFAULT_CATALOG = "lakehouse"

def check_host_query(sql_template, params_schema, tables, *, default_catalog=HOST_DEFAULT_CATALOG):
    return _check_query_static(
        sql_template,
        params_schema,
        tables,
        dialect="starrocks",
        default_catalog=default_catalog,
    )
```

- **同源校验**：`check_query_static` 会验证查询引用的全部物理表必须属于同一个 `datasource_code`（若跨数据源混查或表未授权会直接写入 `problems` 并置 `res.ok == False`）。

---

## 2. AI 生成模板与占位符常见陷阱

1. **禁止给 `#{param}` 加引号**：
   - 错：`"WHERE dt >= '#{start_date}'"`（`render_template` 本身会为 `string`/`date` 产出带单引号的转义字面量 `'2026-01-01'`，加引号会导致 SQL 语法破坏或注入绕过）。
   - 对：`"WHERE dt >= #{start_date}"`。
2. **禁止在模板中使用 `--` / `/*` / `;` / `\` / 独立 `#`**：`validate_template` 会立即阻断，防止注释截断与多语句堆叠。
3. **只读强门禁**：AST 根节点仅允许 `Select` 或 `With` 包裹的单条 `Select`，自动拒绝 `INSERT`/`UPDATE`/`DELETE`/`DROP`/`TRUNCATE`/`ALTER`/`GRANT` 等写与 DDL 操作。

---

## 3. 行级脱敏与导出前置：隐式列提取与自动注入

当业务需要在展示结果或导出 Excel 后做“行级组织脱敏”，但用户或 AI 生成的 `SELECT` 语句只选出了展示列而未选出权限判定列（如 `org_id`）时：

```python
from tidaltolabs.safe_sql import (
    HiddenColumnSpec,
    extract_select_physical_columns,
    inject_hidden_select_columns,
)

# 1. 识别用户查询里原本已经包含了哪些物理列，供脱敏或映射显示名
phys_cols = extract_select_physical_columns(sql, dialect="starrocks")

# 2. 按需安全注入隐藏权限列（自动避开 blocked_columns 与复杂 JOIN 歧义）
inj = inject_hidden_select_columns(
    sql,
    available_columns=table_columns_set,
    specs=[
        HiddenColumnSpec(
            alias="__mask_org_id",
            candidate_columns=("org_id", "dept_id"),
            satisfied_by_names=frozenset({"org_id", "dept_id", "org_code"}),
        )
    ],
    blocked_columns=blocked_cols,
)
if inj.skipped_reason is None and inj.injected_aliases:
    # 执行 inj.sql，并将 __mask_org_id 列交给行级权限脱敏后从导出表头隐藏
    ...
```

**安全跳过机制（`inj.skipped_reason != None`）**：遇到顶层聚合（`GROUP BY`/聚合函数）、顶层 `DISTINCT`、`UNION`、多表 `JOIN` 且无法确定唯一驱动表限定符、`SELECT *` 等情况时，`inject_hidden_select_columns` 会原样保留原 SQL 并给出明确 `skipped_reason`，不会破坏原查询语义。

---

## 4. 数据库异常堆栈安全回显

任何连接失败（`CONNECTION_ERROR_CODES`）或权限失败（`ACCESS_ERROR_CODES`）或带内网 IP/端口/主机路径的驱动异常，在透传给 LLM 或 SSE 前端前务必经过 `summarize_db_error(exc)` 清洗，防止内网拓扑与账号信息泄漏给终端用户或上下文窗口。
