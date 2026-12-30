# Changelog

All notable changes to this project will be documented in this file.

## [1.5.1] - 2026-12-30

### 新增与改进
- **零依赖方言注册表 `DialectSpec` / `DialectRegistry`**：新增 `dialects.py`（不可变 `DialectSpec` / `DialectLexFlags` 与线程安全 `DialectRegistry`，内置 17 个方言）；导出只读冻结的 `DEFAULT_DIALECT_REGISTRY`（`MappingProxyType` + `__setattr__` / `__delattr__` 写删保护）与可写工厂 `build_default_dialect_registry()`。
- **收敛 4 处分散方言表**：统一将 `lexer.py`、`template.py`、`_ast_utils.py` 与 `ast_guard.py` 中的方言映射收敛委托至 `DialectRegistry`，保留既有默认透传与 `golden_cases` 兼容。
- **自定义单趟 AST 守卫协议 `SqlAstGuardHook` / `SqlAstGuardContext`**：支持 `custom_guards` 挂接并保持 `tree.copy()` 与重提取 `raw_table_refs` 拷贝隔离，防止原地篡改绕过静态校验；守卫异常采用 Fail-Closed（捕获 `BaseException`，放行 `KeyboardInterrupt` / `SystemExit`），非标准错误码自动归并并保留 `details["guard_code"]` 与 `original_code`。
- **新增 3 个稳定错误码与策略参数**：`STATIC_CHECK_ERROR_CODES` 新增 `CUSTOM_GUARD_VIOLATION`、`FORBIDDEN_SCHEMA`、`UNSUPPORTED_DIALECT`（共 25 个）；`forbidden_function_calls` 支持 `extra_prefixes`，`check_query_static` 与 `SafeSqlProfile` 透传方言注册表、`extra_forbidden_function_prefixes`、`forbidden_schemas`、`custom_guards`、`strict_dialect`（公开导出 `__all__` 共 70 项）。

### 安全加固
- **`R15` `explain_prefix` 严格 ASCII 白名单加固**：收紧为 ASCII 白名单正则，封堵 `#` 注释符、控制空白与任意 SQL 载荷注入。
- **`strict_dialect` 空方言 Fail-Closed**：`SafeSqlProfile` 在 `strict_dialect=True` 且 `dialect` 为空时不再静默回退 `ansi`，直接返回 `UNSUPPORTED_DIALECT`。
- **只读全局注册表彻底冻结**：`DialectRegistry(readonly=True)` 将内部 `_specs` / `_aliases` 冻结为 `MappingProxyType`，并拦截受保护属性及只读实例写删抛出 `TypeError`。

## [1.5.0] - 2026-12-30

### 变更
- 全生态锁步对齐 `agent-kit v1.5.0` 发版（本仓无破坏变更，零功能代码改动；`DialectSpec` 顺延至 `v1.5.1`）。

## [1.4.1] - 2026-12-30

### 变更
- 全生态锁步对齐 `v1.4.1`（无功能代码改动、零破坏兼容）。

## [1.4.0] - 2026-12-30

### 变更
- 锁步统一升版至 `v1.4.0`（本仓功能无改动、零破坏兼容）。

## [1.3.2] - 2026-12-30

### 变更
- 全 9 仓锁步升版至 `1.3.2`（无功能代码改动）。

## [1.3.1] - 2026-12-30

### 版本同步
- 依 `TidaltoLabs/agent-kit` 全 9 仓锁步纪律，锁步对齐发布 `v1.3.1`（PEP 440 `1.3.1`），本仓无功能代码变更。

## [1.3.0] - 2026-12-29

### 正式版切正说明（GA）
- 依 `TidaltoLabs/agent-kit` 全 9 仓锁步纪律，由 `v1.3.0-rc.2` 锁步切正发布正式版 `v1.3.0` GA（PEP 440 `1.3.0`）。
- 纯净兼容基线确认，与 `v1.3.0-rc.2` 无功能代码变更。

## [1.3.0-rc.2] - 2026-12-29

### 版本同步
- 依 `TidaltoLabs/agent-kit` 全 9 仓锁步纪律，预发布对齐 `v1.3.0-rc.2`（PEP 440 `1.3.0rc2`），本仓无功能代码变更。

## [1.3.0-rc.1] - 2026-12-29

### 测试与版本同步
- 补充只读契约边界测试（`test_m44_contract_boundary.py`），验证零 `sqlglot` 顶层导入与严格公开面。
- 依 `TidaltoLabs/agent-kit` 全 9 仓 / 13 包严格锁步纪律，预发布对齐 `v1.3.0-rc.1`（PEP 440 `1.3.0rc1`）。

## [1.2.0] - 2026-12-21

### 正式版切正说明（GA）
- 经两大生产业务宿主（`huanxi-menagement` 与 `big-data-project`）基于 `v1.2.0-rc.3` 联合复验并签字 **`Go for v1.2.0 GA`**，且通过 `agent-kit` `R07` 终局深度自审与三轮双路红队复审（**`PASS · 0 P0 / 0 P1`**），与 `v1.2.0-rc.3` **零业务逻辑差异**锁步切正发布正式版 `1.2.0`。
- 汇总 `v1.2.0-rc.1 ~ rc.3` 核心演进：`AllowedTableSpec[TMeta]` / `QueryStaticResult[TMeta]` 泛型元信息透传、`SafeSqlProfile`（零 `sqlglot` 顶层导入与 `pg`/`sr` 别名归一化）、`StaticCheckErrorCode` / `HiddenColumnSkipReason` `Literal` 类型别名说明、封堵 2/3/4 段结构体点号列及 `EXISTS / COUNT (<struct>.*)` 绕过（零误杀）、`StaticCheckIssue.details` 只读 `MappingProxyType` 封装、发布脚本精确边界与 `__version__` 断言。

## [1.2.0-rc.3] - 2026-12-21

### 问题修复与发布加固
- **修复结构体/嵌套列点号访问绕过 `blocked_columns` 与 `columns` 白名单（P1）**：`column_scope.py` 新增 `analyze_column_scope_detailed()`（保留 `analyze_column_scope()` 原二元组返回签名兼容），对 4 段/3 段/2 段列引用在未命中物理表限定时按结构体嵌套路径回退解析至物理根列名（如 `u.ssn_struct.val`、`ssn_struct.val`、`public.users.ssn_struct.val`、`u.ssn_struct.nested.val`），未命中任何祖先别名时按无限定列走白名单 Fail-Closed；`ast_guard.py` 同步将解析出的根列名并入 `blocked_columns` 求交拦截（不误杀合法 `allowed_struct.val` / `u.allowed_struct.val`，也不将表别名误当列名）。
- **`StaticCheckIssue.details` 只读封装**：在 `__post_init__` 中将 `details` 包装为 `MappingProxyType(dict(self.details))`，防止诊断对象被就地篡改。
- **发布脚本加固**：`.github/scripts/release_check.py` 收紧 CHANGELOG 节标题正则为精确版本边界，并校验 `src/tidaltolabs/safe_sql/__init__.py` 中 `__version__` 与 Tag 映射 PEP 440 版本一致。
- 依 `TidaltoLabs/agent-kit` 全生态锁步发版纪律升版至 `1.2.0rc3`（`v1.2.0-rc.3`）。

## [1.2.0-rc.2] - 2026-12-21

### 文档与说明
- 在 `ast_guard.py` 与 `projection_rewrite.py` 中明确注明 `StaticCheckErrorCode` 与 `HiddenColumnSkipReason` 为 `typing.Literal` 类型别名，可通过 `typing.get_args(...)` 反射全部合法值（勿当作 `Enum` 迭代），配套运行时 `frozenset[str]` 常量分别为 `STATIC_CHECK_ERROR_CODES` 与 `HIDDEN_COLUMN_SKIP_REASONS`。
- 依 `TidaltoLabs/agent-kit` 全生态锁步发版纪律升版至 `1.2.0rc2`（`v1.2.0-rc.2`）。

## [1.2.0-rc.1] - 2026-12-20

### 新增与改进
- **`AllowedTableSpec[TMeta]` 与 `QueryStaticResult[TMeta]` 泛型元信息透传**：`_ast_utils.AllowedTableSpec` 改为 `Generic[TMeta]`（移除 `slots=True` 以规避 Python 3.10 bpo-46404 `Generic + slots` 崩溃），新增 `meta: TMeta | None = field(default=None, compare=False, hash=False)`（`dict` 等不可哈希元信息可安全放入 `set`/`dict` 键且不参与 SQL 语义比较与校验）；`match_tables()`、`check_query_static()` 与 `QueryStaticResult.referenced_tables` 全链路保留 `TMeta` 泛型穿透与对象原样返回（`res.referenced_tables[0] is spec`）；`column_scope.py` 等内部模块标注为 `AllowedTableSpec[Any]` 以通过 `mypy --strict`。
- **新增不可变策略配置对象 `SafeSqlProfile`（顶层导出）**：新增 `profile.py`（严禁顶层 `import sqlglot`，无 `[ast]` 扩展环境零报错导入），构造时复用零依赖 `lexer.normalize_dialect_alias()` 归一化方言简称（`pg -> postgres`、`sr -> starrocks`），并绑定转发全部 12 个接收 `dialect`/`default_catalog` 的顶层函数（均支持当次调用显式参数覆盖 Profile 默认值，含显式传入 `default_catalog=None`）。
- **稳定错误码/原因码契约与结构化 `StaticCheckIssue.details`**：
  - 公开导出 `StaticCheckErrorCode`（`Literal[...]` 覆盖全部 22 个稳定错误码）、`STATIC_CHECK_ERROR_CODES: frozenset[str]`、`HiddenColumnSkipReason`（`Literal[...]` 覆盖全部 14 个原因码）与 `HIDDEN_COLUMN_SKIP_REASONS: frozenset[str]`（`__all__` 更新为 62 项）；
  - `StaticCheckIssue` 新增可选默认字段 `details: Mapping[str, Any] = field(default_factory=dict)`（保持两参构造 100% 向后兼容），在非查询语句、禁用函数、系统变量、表越权/歧义、整行引用、禁用列、重复别名、非授权列与缺 schema 拦截处填入结构化诊断实体；
  - 在 `ast_guard.py` 与 `README.md` 明确契约边界：`error_codes` / `StaticCheckIssue.code` 为稳定契约，`message` / `problems` 为非契约人类可读文案。
- **测试增强**：在 `tests/test_property_fuzz.py` 新增 `iter_sql_tokens` 6 方言无损拼接属性测试；新增 `tests/test_v12_features.py` 覆盖泛型元信息透传、`SafeSqlProfile` 零 `sqlglot` 导入与全部 12 绑定方法覆盖优先级、`pg` 布尔渲染归一化以及错误码/原因码契约与 `details` 断言。

### 修复
- **修复 P1（`pg` 方言布尔字面量渲染分裂）**：从 `lexer.py` 抽出零 `sqlglot` 依赖公共函数 `normalize_dialect_alias()`，在 `template.py` 的 `render_literal()` / `render_template()`、`_ast_utils.py` 与 `profile.py` 中统一复用，修复 `dialect="pg"` 时 `check_query_static` 输出 `TRUE`/`FALSE` 而运行期 `render_template` 输出 `1`/`0` 的不一致缺陷。

## [1.1.0] - 2026-12-20

### 正式版发布（GA）
- 经两大真实业务宿主（`huanxi-menagement` 与 `big-data-project`）基于 `v1.1.0-rc.3` 联合验收并签字确认 **`Go for v1.1.0 GA`**，正式由 `1.1.0rc3` 切正发布稳定版 `1.1.0`（PyPI `1.1.0`）。
- 完整能力与破坏性变更汇总见下方 `1.1.0-rc.1`、`1.1.0-rc.2` 与 `1.1.0-rc.3` 条目；本切正提交零业务逻辑改动。

## [1.1.0-rc.3] - 2026-12-20

### 变更
- **锁步升版**：对齐 `TidaltoLabs/agent-kit` 全生态锁步升版至 `1.1.0rc3`（`v1.1.0-rc.3`），本仓当轮无功能代码变更。

## [1.1.0-rc.2] - 2026-12-20

### 新增与改进
- **`QueryStaticResult.unresolved_tables` 未命中表诊断字段**：在 `check_query_static()` 触发 `TABLE_NOT_ALLOWED` 或 `AMBIGUOUS_TABLE_REFERENCE` 时，不再提前丢弃已匹配信息；先回填已唯一命中的 `referenced_tables`（按 `qualified_name.lower()` 去重排序），并将未命中白名单的表限定名按小写去重排序写入 `unresolved_tables`。
- **新增并顶层导出 `extract_referenced_tables()`**：支持参数化 SQL 模板（传入 `params_schema` 时自动经 `build_example_values()` + `render_template()` 渲染）或纯 SQL（`params_schema=None`），基于 `parse_single_sql()` + `table_references()` 提取真实物理表限定名（自动剔除合法 CTE），按小写去重排序返回 `tuple[str, ...]`；非两段式方言下支持自动补全 `default_catalog`（`__all__` 更新为 57 项）。
- **AST 方言简称归一化**：`_ast_utils` 复用 `lexer._DIALECT_ALIASES`，新增 `normalize_dialect_name()` 并在 `normalize_sqlglot_dialect()`、`check_query_static()` 与 `extract_referenced_tables()` 中统一支持 `pg` -> `postgres`、`sr` -> `starrocks` 简称。
- **锁步升版**：对齐 `TidaltoLabs/agent-kit` 全生态锁步升版至 `1.1.0rc2`（`v1.1.0-rc.2`）。

## [1.1.0-rc.1] - 2026-12-19

### 破坏性变更
- **AST 表模型去宿主化**：移除 `SpaceTable` 与跨数据源校验（`asset_id`、`asset_code`、`datasource_code`），重构为纯 SQL 语义的 `AllowedTableSpec`（`schema`、`table`、`columns`、`blocked_columns`、`catalog` 与 `qualified_name`）；`QueryStaticResult` 移除 `datasource_code`/`asset_ids`，新增 `issues: list[StaticCheckIssue]`、`referenced_tables: list[AllowedTableSpec]` 与 `error_codes` 属性。
- **剥离 BI 中文意图正则**：移除 `ExportLimitResult` 与 `strip_or_preserve_export_limit()`，替换为通用词法工具 `strip_top_level_limit(sql, *, dialect="ansi", preserve_semicolon=True, scan=None)`；`TopLevelLimitScan` 新增 `clause_kind: Literal["limit", "fetch"] | None = None`。
- **`limit_strip` 默认方言切换为 `ansi`**：默认关闭单引号 `\` 转义与 `#` 行注释（修复 `'C:\'` 失步并避免误吞 PostgreSQL `#>>`）；仅对独立 `E'...'`/`e'...'` 启用反斜杠转义，仅在 `mysql`/`starrocks`/`doris` 开启默认 `\` 转义与 `#` 行注释。
- **公开导出调整**：`__all__` 更新为 51 个符号（移除 `SpaceTable`、`ExportLimitResult`、`strip_or_preserve_export_limit`，新增 `AllowedTableSpec`、`FORBIDDEN_FUNCTIONS`、`FORBIDDEN_FUNCTION_PREFIXES`、`StaticCheckIssue`、`forbidden_function_calls`、`strip_top_level_limit`）。

### 安全加固与新增
- **封堵 3 处实证 AST 绕过**：
  1. PostgreSQL / DuckDB 下移除整行引用检查的 `explicit_aliases` 豁免条件，对声明非空 `blocked_columns` 或非空 `columns` 的表一律拦截 1/2/3 段整行引用（不加 `not col.db` 限制，`EXISTS` 子查询内同样不豁免）；
  2. 新增 `_has_dynamic_columns()` 全面封堵 DuckDB `COLUMNS(...)`（覆盖裸调用、`u.COLUMNS(...)` 与 `schema.table.COLUMNS(...)`），接入 `selects_star()`、`_is_star_projection()`（浅遍历不穿透子查询）及 `check_query_static()`（无条件阻断 `DYNAMIC_COLUMN_PROJECTION`）；
  3. 公开 `FORBIDDEN_FUNCTION_PREFIXES`、`FORBIDDEN_FUNCTIONS` 与 `forbidden_function_calls()`，全 AST 拦截 `exp.Anonymous` 与 `ReadCSV`/`ReadParquet`/`ToFile` 等具名高危函数（SQLite `GLOB` 运算符零误杀），并支持 `extra_forbidden_functions`。
- **作用域感知列白名单**：实现 `AllowedTableSpec.columns` 校验（覆盖 CTE 与派生表输出列名推导防混查绕过、4 段 `catalog.schema.table.col` 精确分桶防跨 catalog 碰撞、关联子查询外层列、`GROUP BY`/`HAVING`/`ORDER BY` 别名、`UNION ... ORDER BY` 与 `JOIN ... USING (...)`）。
- **方言规范化与管理语句拦截**：`_normalize_sqlglot_dialect` 映射 `postgresql` -> `postgres`、`ansi`/空串 -> `None`；扩展 `Copy`/`LoadData`/`Pragma`/`Attach`/`Detach`/`Grant`/`Revoke`/`TruncateTable` 节点拦截；兼容 SQLite `schema=None` 免插多余 `AS "table"` 别名并支持 `require_schema=True`；`summarize_db_error()` 新增可选 `redacted_placeholder` 参数。
- **字面量渲染与文案中性化**：`render_literal()` / `render_template()` 强化类型/范围/有限性与 `check_string_chars()` 校验，新增 `dialect` 关键字参数以支持 `TRUE`/`FALSE` 布尔渲染；`check_query_static()` 自动透传 `dialect`；中性化 `schema.py`、`template.py` 与 `ast_guard.py` 中全部业务耦合错误文案并绑定稳定错误码。
- **`limit_strip` 扫描器修复**：支持 `OFFSET N ROW[S] LIMIT M`、`LIMIT M OFFSET N ROW[S]` 与 `FETCH FIRST/NEXT [(N)|N] ROW[S] ONLY|WITH TIES`；行注释同时识别独立 `\r`/`\n`；按方言控制反引号引号、美元引号与 PG/DuckDB 嵌套块注释；修复列名 `limit` 遮挡后续 `OFFSET ... FETCH ...` 的状态机缺陷；`strip_top_level_limit()` 使用未 `.strip()` 原串按 `limit_start` 切片并清理残留尾部注释。
- **测试体系增强**：迁移既有测试，新增安全加固回归（`test_m29_security_hardening.py`）、`hypothesis` 属性模糊测试（`test_property_fuzz.py`）与真实 `sqlite3` / `duckdb` 引擎端到端测试（`test_e2e_engines.py`）。

### M34c 架构重构与纵深加固（同版本 `1.1.0rc1` 增量）
- **新增统一零依赖词法扫描器 `lexer.py`**：公开导出 `SqlToken` 与 `iter_sql_tokens(sql, *, dialect="ansi", ...)`，精确处理单/双/反引号、方括号标识符（SQLite/T-SQL 启用，避免误吞 PG 数组下标）、PostgreSQL 美元引号（`$$`/`$tag$`/`$中$`，仅在 `postgres`/`postgresql`/`duckdb`/`snowflake` 开启，`ansi` 默认关闭以免误吞 `$a + $b$`）、行注释（`--`/`#`，识别 `\r`/`\n`/`\r\n`）、嵌套块注释（`/* /* ... */ */`）、反斜杠/双写转义与无损偏移切分；使用 `iter_sql_tokens` 重写 `limit_strip.py`（消除 3 遍循环）与 `template.py`（消除 2 遍引号循环并移除死别名 `_quoted_placeholders`）。
- **拆解 `ast_guard.py`（1,512 LOC → 模块全量 `< 600 LOC`）**：拆分为 `_ast_utils.py`、`forbidden_functions.py`、`column_scope.py`、`projection_rewrite.py` 与门面 `ast_guard.py`（保持原有公开导出 100% 兼容，新增公开 `forbidden_system_variables`、`iter_sql_tokens`、`SqlToken`，`__all__` 更新为 54 项）。
- **MySQL 系统变量读写拦截**：`forbidden_functions.py` 新增 `forbidden_system_variables()` 并在 `check_query_static()` 中阻断 `exp.SessionParameter`（覆盖 `@@datadir`、`@@version`、`@@global.*`、`@@session.*`、`@@local.*`、`@@persist.*` 等，错误码 `SYSTEM_VARIABLE_FORBIDDEN`），且在 `dml_node_types()` 补充 `Set`；PG 全文检索操作符 `@@`、字符串字面量与引号别名零误杀。
- **重复表别名静态 fail-closed（封堵 M29 P2）**：`column_scope.py` 合并重复 CTE 查找与表源解析函数，在 `analyze_column_scope()` 中静态阻断同 `SELECT` 重复显式别名、物理表与 CTE/派生表撞名、同表无别名重复引用及模糊裸表名引用（错误码 `DUPLICATE_TABLE_ALIAS`），同时在 `_check_qualified_sources_allow()` 对多源混桶执行 fail-closed 防御；关联子查询外层遮蔽与不同别名自连接零误杀。
- **投影改写精简与保留**：`projection_rewrite.py` 合并重复浅 DFS 为 `_iter_shallow_nodes()`，保留仓外推荐契约 `extract_select_physical_columns` / `HiddenColumnSpec` / `HiddenColumnInjectionResult` / `inject_hidden_select_columns`。
- **增量测试**：新增 `tests/test_m34c_lexer_and_hardening.py`（多方言词法、MySQL 系统变量、重复别名 fail-closed 与 Hypothesis 对抗属性测试），并同步更新 `test_infra_postgres.py` 中的 M29 P2 断言。

### M37-Fix 词法增强与公开导出收口（同版本 `1.1.0rc1` 增量）
- **`SqlToken.closed` 闭合状态标记**：在 `lexer.py` 中为 `SqlToken` 新增布尔字段 `closed: bool = True`，对未闭合的单引号、双引号、反引号、方括号标识符、美元引号与块注释（含 PG/DuckDB 嵌套块注释）精确标记 `closed=False`，其余已闭合与普通 token 保持 `True`，供下游 `agent-plugins/excel` 消除重复闭合判定逻辑。
- **公开导出 `DialectLexFlags` 与 `dialect_lex_flags()`**：从 `tidaltolabs.safe_sql` 顶层 `__init__.py` 公开导出只读词法开关对象与解析函数（`__all__` 更新为 56 项），零新增运行时依赖（保持 `dependencies = []`）。
- **增量测试**：在 `tests/test_m34c_lexer_and_hardening.py` 补齐 `SqlToken.closed` 闭合/未闭合边界、`dialect_lex_flags()` 多方言与只读覆写断言及零依赖校验，同步更新 `tests/test_safe_sql.py` 的 `__all__` 计数。

## [1.0.0] - 2026-12-19

- **正式版 GA 发布**：基于 `v1.0.0-rc.3` 稳定基线正式升版至 `1.0.0`（PyPI `1.0.0`），全 8 仓锁步对齐。

## [1.0.0-rc.3] - 2026-12-19

- 全 8 仓锁步对齐 `v1.0.0-rc.3`（PyPI `1.0.0rc3`）。

## [1.0.0-rc.2] - 2026-12-19

- 锁步升版至 `1.0.0-rc.2`（PyPI `1.0.0rc2`），对齐全 8 仓 RC2 基线。

## [1.0.0-rc.1] - 2026-12-18

- 依 `TidaltoLabs/agent-kit` 全生态锁步冻结公开 API 并升级至 `1.0.0rc1`（`v1.0.0-rc.1`）。

## [1.0.0-beta.12] - 2026-12-18

### 版本同步
- 依 `TidaltoLabs/agent-kit` 全生态锁步统一升版至 `1.0.0b12`（`v1.0.0-beta.12`）。

## [1.0.0-beta.11] - 2026-12-17

### 版本同步
- 依 `TidaltoLabs/agent-kit` 全生态锁步统一升版至 `1.0.0b11`（`v1.0.0-beta.11`）。

## [1.0.0-beta.10] - 2026-12-17

### 新增（导出 SQL 词法 `LIMIT` 治理）
- 新增 `limit_strip` 模块并公开导出 `TopLevelLimitScan`、`ExportLimitResult`、`strip_trailing_sql_comments()`、`scan_top_level_order_and_limit()` 与 `strip_or_preserve_export_limit()`；
- 支持安全跳过引号/注释/美元符/括号子查询扫描顶层 `ORDER BY`、`LIMIT`、`OFFSET` 与 `LIMIT a, b`，精确区分通用采样分页与“前 N 名/Top-N”业务意图并同步剥离或改写；
- 依全生态锁步统一升版至 `1.0.0b10`（`v1.0.0-beta.10`）。

## [1.0.0-beta.9] - 2026-12-17

### 版本同步
- 依 `TidaltoLabs/agent-kit` 全生态严格锁步发版纪律，随 `v1.0.0-beta.9`（PEP 440 `1.0.0b9`）全仓统一升版对齐。

## [1.0.0-beta.8] - 2026-12-15

### 新增（公开 API 清理）
- 公开模板校验工具函数 `find_quoted_placeholders(template)`（用于词法级检出误放在单/双/反引号内的 `#{param}` 占位符，正确跳过反斜杠与双写引号转义），保持 `__all__` 零下划线私有导出并同步全仓锁步至 `1.0.0b8`。

## [1.0.0-beta.7] - 2026-12-14

### 新增（AST 投影原语）
- 新增 `extract_select_physical_columns()`：支持在 `starrocks` / `mysql` / `postgres` / `duckdb` 方言下对单句 `SELECT` 按位置安全提取底层小写物理列名（兼容 `Alias`/`Paren`/`Cast`/`TryCast`/`::type` 解包；遇 `*`、非 `SELECT` 或列数不匹配 fail-safe 回退空串列表）；
- 新增 `HiddenColumnSpec`、`HiddenColumnInjectionResult` 与 `inject_hidden_select_columns()`：在受限单句 `SELECT` 尾部条件追加隐藏物理列，强制扣除 `blocked_columns` 不突破 `C01` 防线，拦截 CTE/`DISTINCT`/`GROUP BY`/`HAVING`/`QUALIFY`/窗口/`SELECT *`/顶层聚合与自连接/派生表，保留多表 JOIN 驱动表原引号属性，并强制执行二次解析回环 fail-safe 校验。

## [1.0.0-beta.6] - 2026-12-14

### 破坏性变更与版本收口（RC 预冻结）
- **移除默认 `"lakehouse"` 目录耦合**：`check_query_static()` 的 `default_catalog` 默认值由 `DEFAULT_CATALOG`（`"lakehouse"`）收口为 `None`，不再向未指定目录的查询隐式注入特定业务湖仓名（保留 `DEFAULT_CATALOG` 常量导出以便调用方显式传入）；
- 对齐 `TidaltoLabs/agent-kit` 全生态统一版本号 `1.0.0b6` 并更新 [README.md](README.md)。

## [1.0.0-beta.4] - 2026-12-13

### 修复与加固
- **AST 与方言精准化**：将整行复合值拦截限定于 `postgres`/`postgresql`/`duckdb` 方言；放行合法 `EXISTS (SELECT * ...)` 子查询；`default_catalog` 允许 `None`；
- **词法与错误脱敏收敛**：`_has_unquoted_dollar_quote` 兼容 MySQL/StarRocks 反斜杠转义（`\'`/`\"`/`\\`）；收紧 `summarize_db_error()` 的 `_ADDR_RE` 正则避免误脱敏时间戳或库表名。

## [1.0.0-beta.3] - 2026-12-13

### 变更
- 随 `TidaltoLabs/agent-kit` 全生态统一发布 `v1.0.0-beta.3`（PEP 440 `1.0.0b3`），功能与 AST 校验实现与 `v1.0.0-beta.2` 保持一致；
- CI `release.yml` 显式开启 PyPI OIDC PEP 740 `attestations: true`，并为 wheel 隔离烟雾测试增加 `--refresh`。

## [1.0.0-beta.2] - 2026-12-13

### 变更
- **全仓版本对齐**：统一并入 `TidaltoLabs/agent-kit` `v1.0.0-beta.2`（PEP 440 `1.0.0b2`）预发布频道，与 `agent-protocol`、`agent-llm`、`agent-core`、`agent-runtime`、`agent-plugins` 保持同版协同。

### 修复与加固
- **模板与参数安全加固（`template.py` & `schema.py`）**：
  - `validate_template()` 拦截任意 Unicode 美元引号标签（如 `$$`、`$tag$`、`$中$`），防止在 PostgreSQL 等方言下通过美元引号标签包裹占位符实现字面量逃逸；
  - `validate_params_schema()` 与 `coerce_params()` 对浮点数值及 `minimum`/`maximum` 统一执行有限值与 `FLOAT_ABS_MIN`~`FLOAT_ABS_MAX` 数量级校验，阻止极端浮点触发渲染失败；
- **AST 静态沙箱增强（`ast_guard.py`）**：
  - 将 `blocked_columns` 自动小写归一化，扩展 `selects_star()` 捕获 `ROW(*)`、`ARRAY(*)` 等任意位置星号展开，禁止含敏感列查询使用 `NATURAL JOIN` 或 PostgreSQL 整行引用（如 `SELECT u`、`row_to_json(u)`）；
  - 修复 `WITH` 作用域遮蔽空间表未授权引用与单/多分支 `WITH RECURSIVE` 合法自引用边界，补齐 `exp.Lock`（`FOR UPDATE`）与外层写/DDL 子句拦截，并修复带 schema 限定列名改写冲突；
- **错误摘要脱敏（`contracts.py`）**：强化 `summarize_db_error()` 对压缩 IPv6（如 `::1`、`::ffff:10.0.0.5`、`fe80::`）、`user@host` 及 PostgreSQL `sqlstate`/`pgcode`（`08*`/`28*`/`42501`）的网络与权限错误收敛。

## [0.1.0] - 2026-12-11

### Added
- 初始独立开源版本发布 `tidaltolabs-safe-sql`（PEP 420 命名空间 `tidaltolabs.safe_sql`）。
- 零强依赖核心模块：`schema.py`（受限参数 Schema 校验与强类型参数解析）、`template.py`（`#{name}` 模板校验与确定性字面量渲染）、`contracts.py`（数据库错误摘要脱敏与 26 条跨语言黄金契约 `golden_cases.json`）。
- 可选 AST 静态沙箱模块：`ast_guard.py`（基于 `sqlglot` 实现只读查询判定、表函数拒绝、CTE 防绕过、敏感列拦截与三段全限定 `EXPLAIN` 改写）。
