# safe-sql 完整 API 与常量参考

本文档列出 `tidaltolabs-safe-sql`（含 `[Unreleased]` 加固基线）的全部 **51 个** `__all__` 公开导出符号、常量阈值、数据类与函数签名。

---

## 1. 安全常量与规则阈值 (`schema.py`, `template.py`, `contracts.py`, `ast_guard.py`)

| 常量名 | 精确值 / 规则 | 说明 |
|---|---|---|
| `PARAM_TYPES` | `('string', 'integer', 'number', 'boolean')` | 参数 Schema 允许的标量类型 |
| `TOP_KEYS` | `frozenset({'properties', 'type', 'additionalProperties', 'required'})` | `params_schema` 允许的顶层键 |
| `PROP_KEYS` | `frozenset({'type', 'description', 'format', 'enum', 'default', 'example', 'minimum', 'maximum', 'maxLength'})` | 单参数允许的属性键 |
| `NAME_RE` | `re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')` | 合法参数名正则（1~64 位） |
| `PLACEHOLDER_RE` | `re.compile(r'#\{([^{}]*)\}')` | 模板占位符匹配正则 |
| `MAX_PARAMS` | `20` | 单模板最多允许定义的参数个数 |
| `MAX_ENUM_VALUES` | `50` | 单参数枚举最大候选数 |
| `DEFAULT_MAX_LENGTH` | `200` | 字符串参数未指定 `maxLength` 时的默认长度上限 |
| `MAX_LENGTH_LIMIT` | `1000` | 字符串参数 `maxLength` 允许设置的最大上限 |
| `MAX_DESCRIPTION_LENGTH` | `300` | 参数 `description` 最大长度 |
| `MAX_TEMPLATE_LENGTH` | `8000` | SQL 模板最大字符长度 |
| `INT64_MIN` / `INT64_MAX` | `-2**63` / `2**63 - 1` | `integer` 类型有效范围 |
| `FLOAT_ABS_MIN` / `FLOAT_ABS_MAX` | `1e-18` / `1e+18` | `number` 非零绝对值有效区间（排除 `NaN`/`Inf`） |
| `FORBIDDEN_TEMPLATE_TOKENS` | `#`（`#{name}` 占位符外）、`;`、`--`、`/*`、`\`、`\x00` | SQL 模板本身禁止出现的高危词法字符 |
| `FORBIDDEN_VALUE_TOKENS` | `('/*', '*/', '--', ';')` | 字符串参数运行时取值禁止包含的子串 |
| `FORBIDDEN_FUNCTION_PREFIXES` | `dblink`、`pg_read_`、`pg_ls_`、`pg_file_`、`pg_sleep`、`pg_advisory_`、`pg_try_advisory_`、`pg_logical_slot_`、`lo_`、`read_csv`、`read_parquet`、`read_json`、`read_ndjson`、`parquet_`、`pragma_`、`duckdb_` | 全 AST 禁用高危函数前缀元组 |
| `FORBIDDEN_FUNCTIONS` | `frozenset[str]`（涵盖 PG/MySQL/StarRocks/DuckDB/SQLite 文件读写、外联、XML/JSON 导出、复制槽、锁、环境变量与元数据探测函数） | 全 AST 禁用精确函数集合 |
| `ACCESS_ERROR_CODES` | `frozenset({1044, 1045, 1142, 1143, 1227})` | 数据库鉴权/权限拒绝错误码集合 |
| `CONNECTION_ERROR_CODES` | `frozenset({2002, 2003, 2006, 2055, 2013})` | 数据库连接异常错误码集合 |

---

## 2. Schema 校验与参数强转 (`schema.py`)

| 函数签名 | 返回值 | 说明 |
|---|---|---|
| `validate_params_schema(schema: Any, *, require_example: bool = True) -> list[str]` | 问题列表 | 校验 JSON Schema 结构、`TOP_KEYS`/`PROP_KEYS`、`MAX_PARAMS` 与 `example` |
| `check_string_chars(name: str, value: str) -> None` | `None` | 校验字符串参数不含 `\`、控制/行段分隔符与 `FORBIDDEN_VALUE_TOKENS` |
| `check_scalar_param(name: str, prop: dict[str, Any], value: Any, *, check_enum: bool = True) -> Any` | 规范化值 | 单参数类型/格式（如 `date`、`YYYY-MM-DD`）/上下界与枚举强校验（`ValueError`） |
| `coerce_params(params_schema: dict[str, Any], values: Any) -> dict[str, Any]` | 参数字典 | 补齐默认值、校验必填项并逐一调用 `check_scalar_param` 强转 |
| `pick_example_value(prop: dict[str, Any]) -> Any` | 例值 | 提取参数的静态例值（`example` > `default` > `enum[0]` > 数值 `minimum`） |
| `build_example_values(params_schema: dict[str, Any]) -> dict[str, Any]` | 例值字典 | 为 Schema 内所有参数构造一组静态例值供 `check_query_static` 试渲染 |

---

## 3. 模板校验与字面量渲染 (`template.py`)

| 函数签名 | 说明 |
|---|---|
| `find_quoted_placeholders(template: str) -> list[str]` | 检测是否误将占位符放在引号内（例如 `'#{name}'`、``"`#{name}`"``），直接返回违规占位符列表 |
| `validate_template(sql_template: Any, params_schema: Any) -> list[str]` | 检查长度上限 `MAX_TEMPLATE_LENGTH`、未闭合美元引号、`FORBIDDEN_TEMPLATE_TOKENS`、占位符引用完整性及禁止给占位符加引号 |
| `render_literal(value: Any, ptype: str, *, dialect: str | None = None) -> str` | 强校验类型、范围与字符串字符安全后渲染为 SQL 字面量；`postgres`/`postgresql`/`ansi`/`duckdb`/`trino`/`presto`/`snowflake`/`bigquery` 下布尔渲染为 `TRUE`/`FALSE`，其余（含 `None`/`mysql`/`starrocks`/`sqlite`）渲染为 `1`/`0`；负数外包括号，`-0.0` 归一为 `0.0` |
| `render_template(sql_template: str, params_schema: dict[str, Any], values: dict[str, Any], *, dialect: str | None = None) -> str` | 先执行 `coerce_params` 再按 `dialect` 将 `#{name}` 安全替换为 SQL 字面量 |

---

## 4. `sqlglot` AST 静态沙箱与隐式列工具 (`ast_guard.py`)

*(调用以下符号需安装 `tidaltolabs-safe-sql[ast]`。)*

### 4.1 数据结构

- **`AllowedTableSpec` (`@dataclass(frozen=True, slots=True)`)**：
  - `schema: str | None`、`table: str`、`columns: frozenset[str] = frozenset()`、`blocked_columns: frozenset[str] = frozenset()`、`catalog: str | None = None`
  - `@property qualified_name -> str`：按存在性以 `.` 拼接 `catalog`、`schema`、`table`。
- **`StaticCheckIssue` (`@dataclass(frozen=True, slots=True)`)**：
  - `code: str`：稳定错误码（如 `EMPTY_ALLOWLIST`、`BLOCKED_COLUMN`、`COLUMN_NOT_ALLOWED`、`DYNAMIC_COLUMN_PROJECTION`、`STAR_PROJECTION_FORBIDDEN`、`WHOLE_ROW_REFERENCE_FORBIDDEN`、`NATURAL_JOIN_FORBIDDEN`、`FORBIDDEN_FUNCTION`、`FORBIDDEN_SQL_CLAUSE`、`MISSING_TABLE_SCHEMA` 等）；
  - `message: str`：中性简体中文说明。
- **`QueryStaticResult` (`@dataclass`)**：
  - `problems: list[str] = []`
  - `issues: list[StaticCheckIssue] = []`
  - `example_sql: str | None = None`
  - `explain_sql: str | None = None`
  - `referenced_tables: list[AllowedTableSpec] = []`
  - `@property ok -> bool`：`not self.problems and not self.issues` 时为 `True`；
  - `@property error_codes -> list[str]`：按顺序返回全部 `StaticCheckIssue.code`。
- **`HiddenColumnSpec` (`@dataclass(frozen=True)`)**：
  - `alias: str`、`candidate_columns: tuple[str, ...]`、`satisfied_by_names: frozenset[str] = frozenset()`、`satisfied_by_all_groups: tuple[tuple[frozenset[str], ...], ...] = ()`
- **`HiddenColumnInjectionResult` (`@dataclass(frozen=True)`)**：
  - `sql: str`、`injected_aliases: tuple[str, ...] = ()`、`injected_mapping: dict[str, str] = {}`、`skipped_reason: str | None = None`

### 4.2 AST 函数全表

| 函数签名 | 说明 |
|---|---|
| `parse_single_sql(sql: str, *, dialect: str | None = 'starrocks') -> Any` | 强制单条语句解析并返回 `sqlglot` AST 根节点（复用 `_normalize_sqlglot_dialect`） |
| `forbidden_function_calls(tree: Any, *, extra_forbidden: Collection[str] = ()) -> list[str]` | 扫描全 AST 中命中的高危函数名（覆盖 `exp.Anonymous` 与 `ReadCSV`/`ReadParquet`/`ToFile` 等具名节点，零误杀 SQLite `GLOB` 运算符） |
| `table_references(tree: Any) -> list[Any]` | 提取真实物理表引用，严格按 `WITH` 与 `WITH RECURSIVE` 词法作用域过滤本地 CTE，fail-closed 拒绝表函数与 `LATERAL` 非子查询 |
| `used_columns(tree: Any) -> set[str]` | 提取查询中引用到的所有小写物理列名（含 `JOIN ... USING`） |
| `selects_star(tree: Any) -> bool` | 检测是否存在裸 `*` / `t.*` 展开或 DuckDB `COLUMNS(...)` 动态列投影（放行 `COUNT(*)` 及 `EXISTS(SELECT * ...)` 顶层投影） |
| `check_query_static(sql_template: Any, params_schema: Any, tables: Sequence[AllowedTableSpec], *, dialect: str = 'starrocks', default_catalog: str | None = None, require_schema: bool = False, extra_forbidden_functions: Collection[str] = ()) -> QueryStaticResult` | 全流程静态校验：Schema -> 模板 -> 方言感知示例渲染 -> 只读 SELECT/WITH 判定 -> 扩展 DML/管理语句拦截 -> 无条件拦截 `COLUMNS(...)` -> 高危函数封堵 -> 表白名单归属与歧义 -> 禁用列 / `SELECT *` / PG&DuckDB 1~3 段整行引用（不豁免别名碰撞与 `EXISTS`）/ `NATURAL JOIN` / 作用域感知 `columns` 白名单 -> 输出 `example_sql` 与 `explain_sql` |
| `extract_select_physical_columns(sql: str, *, dialect: str = 'starrocks', expected_count: int | None = None, allow_cte: bool = True) -> list[str]` | 从外层 `SELECT` 投影安全提取对应顺序的裸物理列名（遇 `*`、`COLUMNS(...)`、聚合或窗口函数返回 `""` 占位） |
| `inject_hidden_select_columns(sql: str, *, available_columns: Collection[str], specs: Sequence[HiddenColumnSpec], dialect: str = 'starrocks', driver_table_names: Collection[str] | None = None, blocked_columns: Collection[str] = ()) -> HiddenColumnInjectionResult` | 在最外层单查询上安全追加隐式物理列，禁止注入 `blocked_columns`，遇外层 `COLUMNS(...)` 按 `SELECTS_STAR` 安全回退（不穿透子查询） |

---

## 5. 顶层 `LIMIT` / `FETCH` 词法扫描与剥离 (`limit_strip.py`)

| 符号 / 签名 | 说明 |
|---|---|
| `TopLevelLimitScan` (`@dataclass(frozen=True, slots=True)`) | 字段：`has_order_by`、`limit_start`、`limit_end`、`limit_count`、`offset`、`trailing_semicolon`、`clause_kind: Literal['limit', 'fetch'] | None = None` |
| `strip_trailing_sql_comments(text: str, *, dialect: str = 'ansi') -> str` | 方言与引号感知剥离尾部 `--` / `/* */`（及 `mysql`/`starrocks`/`doris` 下的 `#`）注释 |
| `scan_top_level_order_and_limit(sql: str, *, dialect: str = 'ansi') -> TopLevelLimitScan` | 支持 `LIMIT`、`LIMIT a, b`、`LIMIT ALL`、`LIMIT M OFFSET N ROW[S]`、`OFFSET N ROW[S] LIMIT M` 与 `FETCH FIRST/NEXT [(N)|N] ROW[S] ONLY|WITH TIES`；行注释识别独立 `\r`/`\n`；按方言控制反引号、美元引号与 PG/DuckDB 嵌套块注释 |
| `strip_top_level_limit(sql: str, *, dialect: str = 'ansi', preserve_semicolon: bool = True, scan: TopLevelLimitScan | None = None) -> str` | 基于未 `.strip()` 原串精准切片剥离顶层 `LIMIT`/`FETCH` 子句并清理残留尾部注释 |

---

## 6. 异常脱敏与黄金夹具 (`contracts.py`)

- `summarize_db_error(exc: BaseException, *, connection_msg: str = '数据源连接失败，请联系管理员检查数据源状态', access_msg: str = '数据源账号没有权限执行该查询，请联系管理员', redacted_placeholder: str = '<内部地址>') -> str`：识别 MySQL/StarRocks 错误码 `ACCESS_ERROR_CODES` / `CONNECTION_ERROR_CODES` 及 PostgreSQL `sqlstate`/`pgcode`，并清除主机名、IPv4/IPv6、端口、Unix Socket 与连接串等内网拓扑敏感信息。
- `load_golden_cases() -> list[dict[str, Any]]`：加载随包分发的 26 条跨语言黄金契约测试集。
