# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-11

### Added
- 初始独立开源版本发布 `tidaltolabs-safe-sql`（PEP 420 命名空间 `tidaltolabs.safe_sql`）。
- 零强依赖核心模块：`schema.py`（受限参数 Schema 校验与强类型参数解析）、`template.py`（`#{name}` 模板校验与确定性字面量渲染）、`contracts.py`（数据库错误摘要脱敏与 26 条跨语言黄金契约 `golden_cases.json`）。
- 可选 AST 静态沙箱模块：`ast_guard.py`（基于 `sqlglot` 实现只读查询判定、表函数拒绝、CTE 防绕过、敏感列拦截与三段全限定 `EXPLAIN` 改写）。
