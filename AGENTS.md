# AGENTS.md

本文件规定 `TidaltoLabs/safe-sql`（L0 参数化固定查询安全渲染与静态审计库）的开发与校验约定。

- 所有代码注释、文档与提交说明统一使用 **简体中文**。
- 采用 PEP 420 原生命名空间包（`src/tidaltolabs/` 下严禁放置 `__init__.py`）。
- **零业务耦合与可选 AST 边界**：基础能力（`schema`、`template`、`contracts`）严禁引入外部运行时强依赖；`sqlglot` 必须仅存在于 `[project.optional-dependencies].ast`，并在未安装时清晰提示或降级。
- **跨语言黄金契约锁定**：修改 `render_literal`、`render_template` 或 `validate_template` 语义时，必须同步校准 `golden_cases.json`（26 条黄金契约）并通过全量测试。
- 全量门禁：`uv run --extra dev ruff check . && uv run --extra dev mypy src tests && uv run --extra dev pytest --cov=tidaltolabs.safe_sql --cov-fail-under=85 -q`。