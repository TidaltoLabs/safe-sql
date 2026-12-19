# Changelog

All notable changes to this project will be documented in this file.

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
