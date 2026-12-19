# safe-sql 集成指南

本文档面向基于 `tidaltolabs-safe-sql` 构建 Text-to-SQL、数据门户查询、导出网关与 MCP 数据源服务的宿主系统。

---

## 1. 纯 SQL 语义表白名单与 `default_catalog` 注入

自 `[Unreleased]` 加固基线起，`safe-sql` 已移除业务耦合的 `SpaceTable`（`asset_id` / `asset_code` / `datasource_code`）与跨数据源判定：
- 宿主应在自己的服务层完成多数据源归属检查，然后把同一查询域的表转换为 `AllowedTableSpec`；
- `check_query_static(..., default_catalog=None)` 默认不假定任何三段式 catalog；
- SQLite 等无需 schema 的场景可在 `require_schema=False`（默认）且 `schema=None`、无 `eff_cat` 时免补 `AS "table"` 别名；若宿主需要强制全限定名，传 `require_schema=True`。

```python
from tidaltolabs.safe_sql import AllowedTableSpec, check_query_static

tables = [
    AllowedTableSpec(
        schema="public",
        table="users",
        columns=frozenset({"id", "name", "dept_id"}),
        blocked_columns=frozenset({"phone", "id_card"}),
    )
]

res = check_query_static(
    "SELECT id, name FROM public.users WHERE id = #{uid}",
    params_schema,
    tables,
    dialect="postgres",
)
if not res.ok:
    # 使用稳定的 res.error_codes 做策略分支，res.problems 做中文提示
    raise PermissionError(f"{res.error_codes}: {res.problems}")
```

---

## 2. 模板占位符与方言布尔字面量

1. **禁止给 `#{param}` 加引号**：`render_template` 会按类型自动转义并加单引号，错写 `'#{name}'` 会被 `validate_template` 拦截。
2. **禁止在模板中使用 `--` / `/*` / `;` / `\` / 独立 `#` / 美元引号**：防止注释截断、反斜杠逃逸与多语句堆叠。
3. **透传 `dialect` 控制布尔字面量**：
   - `postgres` / `postgresql` / `ansi` / `duckdb` / `trino` / `presto` / `snowflake` / `bigquery` 输出 `TRUE` / `FALSE`；
   - `mysql` / `starrocks` / `sqlite` 或未传 `dialect` 输出 `1` / `0`。

---

## 3. 安全加固防线说明

- **PG/DuckDB 整行复合值拦截**：对声明了非空 `blocked_columns` 或非空 `columns` 的表，严格拦截 1/2/3 段整行引用（如 `SELECT u`、`row_to_json(public.users)`、`main.public.users`），**不再豁免表别名碰撞或 `EXISTS` 子查询内部**。
- **DuckDB `COLUMNS(...)` 无条件封堵**：覆盖 `COLUMNS('.*')`、`u.COLUMNS('.*')` 与 `schema.table.COLUMNS('.*')`，触发 `DYNAMIC_COLUMN_PROJECTION`。
- **全 AST 高危函数封堵**：覆盖 `exp.Anonymous` 与 `ReadCSV`/`ReadParquet`/`ToFile` 等具名节点，可通过 `extra_forbidden_functions` 附加宿主自定义禁用函数；SQLite `GLOB` 运算符（`exp.Glob`）零误杀。
- **作用域感知列白名单**：支持 CTE、派生子查询、关联子查询外层列引用、`GROUP BY`/`HAVING`/`ORDER BY` 引用投影别名、`UNION ... ORDER BY` 与 `JOIN ... USING (...)`。

---

## 4. 顶层 `LIMIT` / `FETCH` 剥离与隐式列注入

当宿主需要在导出全量结果时移除预览限流子句：

```python
from tidaltolabs.safe_sql import strip_top_level_limit

# 自动识别 LIMIT / LIMIT a, b / LIMIT M OFFSET N ROW[S] / OFFSET N ROW[S] LIMIT M / FETCH FIRST ...
export_sql = strip_top_level_limit(exec_sql, dialect="postgres", preserve_semicolon=True)
```

需要无感注入隐藏权限判定列时，继续使用 `extract_select_physical_columns()` 与 `inject_hidden_select_columns()`；遇到外层聚合、`DISTINCT`、`UNION`、不安全 `JOIN`、`SELECT *` 或 `COLUMNS(...)` 时会无损回退原 SQL 并给出 `skipped_reason`。

---

## 5. 数据库异常堆栈安全回显

任何连接失败（`CONNECTION_ERROR_CODES`）、权限失败（`ACCESS_ERROR_CODES`）、PG `sqlstate`/`pgcode` 或包含内网 IP/端口/主机路径/Socket 路径的异常，透传前端或日志前务必经过 `summarize_db_error(exc)` 脱敏。
