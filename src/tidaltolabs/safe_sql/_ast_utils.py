"""AST 子模块共享基础工具（sqlglot 延迟导入、方言归一化、单句解析与表规格定义）。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Generic

from .lexer import normalize_dialect_alias

if TYPE_CHECKING:
    from typing_extensions import TypeVar as _TypeVar

    # 兼容 Python 3.10~3.12：静态分析期赋予 PEP 696 默认类型 Any，保障未传 meta 的 1.x 调用方零 strict 破坏
    TMeta = _TypeVar("TMeta", default=Any)
else:
    from typing import TypeVar

    TMeta = TypeVar("TMeta")


def require_sqlglot() -> tuple[Any, Any]:
    """按需延迟导入 sqlglot 与表达式模块，缺失时返回清晰的引导错误。"""
    try:
        import sqlglot
        from sqlglot import exp
    except ImportError as exc:  # pragma: no cover - 可选依赖缺失提示
        raise RuntimeError(
            "使用 AST SQL 静态检查需要安装可选依赖：pip install 'tidaltolabs-safe-sql[ast]'"
        ) from exc
    return sqlglot, exp


def normalize_dialect_name(dialect: str | None) -> str:
    """将方言名（含 `pg`/`sr` 简称）归一化为小写标准名称。"""
    return normalize_dialect_alias(dialect)


def normalize_sqlglot_dialect(dialect: str | None) -> str | None:
    """将方言名归一化为 sqlglot `read`/`write` 参数。

    支持 `pg`/`postgresql` -> `postgres`、`sr` -> `starrocks`、`ansi`/空串 -> `None`。
    """
    eff = normalize_dialect_name(dialect)
    if eff in ("", "ansi"):
        return None
    if eff == "postgresql":
        return "postgres"
    return eff


def parse_single_sql(sql: str, *, dialect: str | None = "starrocks") -> Any:
    """解析并强制要求 SQL 文本恰好为一条语句。"""
    sqlglot, _ = require_sqlglot()
    stmts = [s for s in sqlglot.parse(sql, read=normalize_sqlglot_dialect(dialect)) if s is not None]
    if len(stmts) != 1:
        raise ValueError(f"必须是单条语句（解析出 {len(stmts)} 条）")
    return stmts[0]


# 注意：Python 3.10 下 Generic 与 slots=True 组合会触发 TypeError（bpo-46404），故不启用 slots。
@dataclass(frozen=True)
class AllowedTableSpec(Generic[TMeta]):
    """允许访问的物理表静态规格（纯 SQL 语义，不耦合业务宿主字段，支持 `meta` 透传元信息）。"""

    schema: str | None
    table: str
    columns: frozenset[str] = frozenset()
    blocked_columns: frozenset[str] = frozenset()
    catalog: str | None = None
    meta: TMeta | None = field(default=None, compare=False, hash=False)

    @property
    def qualified_name(self) -> str:
        """返回点分限定表名（按存在性依次拼接 catalog / schema / table）。"""
        return ".".join(part for part in (self.catalog, self.schema, self.table) if part)
