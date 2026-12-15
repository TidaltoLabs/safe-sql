# safe-sql 完整 API 与常量参考

本文档列出 `tidaltolabs-safe-sql==1.0.0b8` 的全部 43 个 `__all__` 公开导出符号、常量阈值、数据类与函数参数细节。

---

## 1. 安全常量与规则阈值 (`schema.py`, `template.py`, `contracts.py`)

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
| `ACCESS_ERROR_CODES` | `frozenset({1044, 1045, 1142, 1143, 1227})` | 数据库鉴权/权限拒绝错误码集合 |
| `CONNECTION_ERROR_CODES` | `frozenset({2002, 2003, 2006, 2055, 2013})` | 数据库连接异常错误码集合 |

---

## 2. Schema 校验与参数强转 (`schema.py`)

| 函数签名 | 返回值 | 说明 |
|---|---|---|
| `validate_params_schema(schema: Any, *, require_example: bool = True) -> list[str]` | 问题列表 | 校验 JSON Schema 结构、`TOP_KEYS`/`PROP_KEYS`、`MAX_PARAMS` 与 `example` |
| `check_string_chars(name: str, value: str) -> None` | `None` | 校验字符串参数不含 `\x00` 与 `FORBIDDEN_VALUE_TOKENS` |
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
| `render_literal(value: Any, ptype: str) -> str` | 按参数类型安全转义为 SQL 字面量（`boolean` 转 `1` / `0`，字符串按 `''` 转义单引号且外包 `'...'`） |
| `render_template(sql_template: str, params_schema: dict[str, Any], values: dict[str, Any]) -> str` | 先执行 `coerce_params` 再将 `#{name}` 安全替换为 SQL 字面量（不依赖 DB 驱动预编译也可防注入） |

---

## 4. `sqlglot` AST 静态沙箱与隐式列工具 (`ast_guard.py`)

*(调用以下符号需安装 `tidaltolabs-safe-sql[ast]`。)*

### 4.1 数据结构

- **`SpaceTable` (`@dataclass(frozen=True)`)**：
  - `asset_id: int`、`asset_code: str`、`table_name: str`、`schema: str | None`、`catalog: str | None`、`datasource_code: str | None`、`blocked_columns: frozenset[str] = frozenset()`
- **`QueryStaticResult` (`@dataclass`)**：
  - `problems: list[str] = []`
  - `example_sql: str | None = None`
  - `explain_sql: str | None = None`
  - `datasource_code: str | None = None`
  - `asset_ids: list[int] = []`
  - `@property ok -> bool`：`not self.problems` 时为 `True`。
- **`HiddenColumnSpec` (`@dataclass(frozen=True)`)**：
  - `alias: str`：注入到最外层 `SELECT` 中的安全列别名；
  - `candidate_columns: tuple[str, ...]`：按优先级尝试匹配的物理列名；
  - `satisfied_by_names: frozenset[str] = frozenset()`：若外层已包含这些别名或物理列，则跳过重复注入；
  - `satisfied_by_all_groups: tuple[tuple[frozenset[str], ...], ...] = ()`：组合满足条件组（例如已选出某组组合字段即无需再注入）。
- **`HiddenColumnInjectionResult` (`@dataclass`)**：
  - `sql: str`、`injected_aliases: tuple[str, ...] = ()`、`injected_mapping: dict[str, str] = {}`、`skipped_reason: str | None = None`

### 4.2 AST 函数全表

| 函数签名 | 说明 |
|---|---|
| `parse_single_sql(sql: str, *, dialect: str = 'starrocks') -> Any` | 强制单条语句解析并返回 `sqlglot` AST 根节点 |
| `table_references(tree: Any) -> list[Any]` | 提取真实物理表引用，严格按 `WITH` 与 `WITH RECURSIVE` 词法作用域过滤本地 CTE |
| `used_columns(tree: Any) -> set[str]` | 提取查询中引用到的所有小写物理列名（用于匹配 `blocked_columns`） |
| `selects_star(tree: Any) -> bool` | 检测是否存在裸 `*` / `t.*` 展开（安全放行 `COUNT(*)` 及 `EXISTS(SELECT * ...)` 顶层投影） |
| `check_query_static(sql_template: Any, params_schema: Any, tables: Sequence[SpaceTable], *, dialect: str = 'starrocks', default_catalog: str | None = None) -> QueryStaticResult` | 全流程静态校验：Schema -> 模板 -> 示例渲染 -> 只读 SELECT/WITH 判定 -> 禁 `SELECT *` -> 物理表归属授权（强约束同数据源） -> 敏感列拦截 -> 输出 `example_sql` 与 `"EXPLAIN <rendered_sql>"` (`explain_sql`) |
| `extract_select_physical_columns(sql: str, *, dialect: str = 'starrocks', expected_count: int | None = None, allow_cte: bool = True) -> list[str]` | 从外层 `SELECT` 投影安全提取对应顺序的裸物理列名（带聚合/窗口/`*` 的表达式返回 `""` 占位） |
| `inject_hidden_select_columns(sql: str, *, available_columns: Collection[str], specs: Sequence[HiddenColumnSpec], dialect: str = 'starrocks', driver_table_names: Collection[str] | None = None, blocked_columns: Collection[str] = ()) -> HiddenColumnInjectionResult` | 在最外层单查询（非 `UNION`、非顶层聚合/`DISTINCT`/`GROUP BY`、`JOIN` 驱动表唯一可解析）上安全追加隐式物理列，禁止注入 `blocked_columns` |

---

## 5. 异常脱敏与黄金夹具 (`contracts.py`)

- `summarize_db_error(exc: BaseException, *, connection_msg: str = '数据源连接失败，请联系管理员检查数据源状态', access_msg: str = '数据源账号没有权限执行该查询，请联系管理员') -> str`：识别 MySQL/StarRocks 错误码 `ACCESS_ERROR_CODES` / `CONNECTION_ERROR_CODES`，并清除主机名、IPv4/IPv6、端口与连接串等内网拓扑敏感信息。
- `load_golden_cases() -> list[dict[str, Any]]`：加载随包分发的跨场景静态规则黄金测试集。
