"""高危函数、动态列投影、写操作/管理语句及 MySQL 系统变量静态拦截规则。"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from ._ast_utils import require_sqlglot

# 全 AST 禁用的高危函数前缀（覆盖 PG / DuckDB / MySQL / SQLite 文件读写、外联、锁、元数据与延迟探测）
FORBIDDEN_FUNCTION_PREFIXES: tuple[str, ...] = (
    "dblink",
    "pg_read_",
    "pg_ls_",
    "pg_file_",
    "pg_sleep",
    "pg_advisory_",
    "pg_try_advisory_",
    "pg_logical_slot_",
    "lo_",
    "read_csv",
    "read_parquet",
    "read_json",
    "read_ndjson",
    "parquet_",
    "pragma_",
    "duckdb_",
)

# 全 AST 禁用的精确高危函数集合（均为小写规范名）
FORBIDDEN_FUNCTIONS: frozenset[str] = frozenset(
    {
        # PostgreSQL 文件、系统命令、大对象、通知/提权、XML/JSON 导出与配置函数
        "pg_stat_file",
        "pg_write_file",
        "pg_notify",
        "pg_promote",
        "pg_execute_server_program",
        "loread",
        "lowrite",
        "xpath",
        "xpath_exists",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "query_to_xmlschema",
        "table_to_xml",
        "table_to_xml_and_xmlschema",
        "table_to_xmlschema",
        "schema_to_xml",
        "schema_to_xml_and_xmlschema",
        "schema_to_xmlschema",
        "database_to_xml",
        "database_to_xml_and_xmlschema",
        "database_to_xmlschema",
        "cursor_to_xml",
        "cursor_to_xml_and_xmlschema",
        "cursor_to_xmlschema",
        "query_to_json",
        "query_to_json_and_jsonschema",
        "query_to_jsonschema",
        "set_config",
        "current_setting",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_switch_wal",
        "pg_export_snapshot",
        "pg_start_backup",
        "pg_stop_backup",
        "pg_backup_start",
        "pg_backup_stop",
        "pg_create_restore_point",
        "pg_stat_reset",
        "pg_create_physical_replication_slot",
        "pg_create_logical_replication_slot",
        "pg_drop_replication_slot",
        "pg_copy_physical_replication_slot",
        "pg_copy_logical_replication_slot",
        "pg_import_system_collations",
        "pg_log_backend_memory_contexts",
        # MySQL / StarRocks 文件读写、XML 注入、复制等待、时间侧信道、锁与系统执行函数
        "load_file",
        "sleep",
        "benchmark",
        "extractvalue",
        "updatexml",
        "unhex",
        "master_pos_wait",
        "source_pos_wait",
        "wait_for_executed_gtid_set",
        "get_lock",
        "release_lock",
        "release_all_locks",
        "is_free_lock",
        "is_used_lock",
        "sys_eval",
        "sys_exec",
        "files",
        # DuckDB 文件、环境变量、元数据与跨库/网络扫描函数
        "read_text",
        "read_blob",
        "read_xlsx",
        "sniff_csv",
        "glob",
        "getenv",
        "duckdb_secrets",
        "duckdb_settings",
        "iceberg_scan",
        "iceberg_metadata",
        "delta_scan",
        "sqlite_scan",
        "sqlite_attach",
        "postgres_scan",
        "postgres_query",
        "postgres_execute",
        "postgres_attach",
        "mysql_query",
        "mysql_execute",
        "mysql_attach",
        "http_get",
        "http_post",
        "http_put",
        "http_delete",
        "http_head",
        "http_patch",
        "to_file",
        # SQLite 扩展加载、文件读写、大内存构造与分词器注入函数
        "load_extension",
        "readfile",
        "writefile",
        "edit",
        "fts3_tokenizer",
        "zeroblob",
        "randomblob",
    }
)

_EXTRA_DML_NODE_NAMES: tuple[str, ...] = (
    "Copy",
    "LoadData",
    "Pragma",
    "Attach",
    "Detach",
    "Grant",
    "Revoke",
    "TruncateTable",
    "Set",
)


def dml_node_types(exp: Any) -> tuple[type[Any], ...]:
    """组装写操作/DDL/管理语句 AST 节点元组，动态探测高版本节点以兼容 `sqlglot>=25`。"""
    base: list[type[Any]] = [
        exp.Insert,
        exp.Update,
        exp.Delete,
        exp.Merge,
        exp.Create,
        exp.Drop,
        exp.Alter,
        exp.Command,
        exp.Into,
        exp.Lock,
    ]
    for name in _EXTRA_DML_NODE_NAMES:
        node_cls = getattr(exp, name, None)
        if node_cls is not None:
            base.append(node_cls)
    return tuple(base)


def _func_canonical_name(node: Any, exp: Any) -> str:
    """提取 SQL 函数节点的小写规范函数名（兼容 `exp.Anonymous` 与 `ReadCSV`/`ToFile` 等具名节点）。"""
    if isinstance(node, exp.Anonymous):
        raw = node.this
        if hasattr(raw, "name") and raw.name:
            return str(raw.name).strip().lower()
        if isinstance(raw, str) and raw.strip():
            return raw.strip().lower()
        return str(node.name or "").strip().lower()
    sql_name = getattr(node, "sql_name", None)
    if callable(sql_name):
        try:
            val = sql_name()
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        except Exception:
            pass
    return str(getattr(node, "key", "") or "").strip().lower()


def is_dynamic_column_node(node: Any, exp: Any) -> bool:
    """判断单个 AST 节点是否为 DuckDB `COLUMNS(...)` 动态列投影。"""
    columns_cls = getattr(exp, "Columns", None)
    if columns_cls is not None and isinstance(node, columns_cls):
        return True
    return isinstance(node, exp.Anonymous) and _func_canonical_name(node, exp) == "columns"


def has_dynamic_columns(tree: Any, exp: Any) -> bool:
    """检测 AST 中是否包含 DuckDB `COLUMNS(...)`（覆盖裸调用、`u.COLUMNS(...)`、`s.t.COLUMNS(...)`）。"""
    columns_cls = getattr(exp, "Columns", None)
    if columns_cls is not None and any(True for _ in tree.find_all(columns_cls)):
        return True
    return any(_func_canonical_name(node, exp) == "columns" for node in tree.find_all(exp.Anonymous))


def forbidden_function_calls(
    tree: Any,
    *,
    extra_forbidden: Collection[str] = (),
    extra_prefixes: Collection[str] = (),
) -> list[str]:
    """扫描 AST 中命中的禁用高危函数调用名（去重排序，支持扩展精确名与前缀集合）。"""
    _, exp = require_sqlglot()
    extra_low = {str(name).strip().lower() for name in extra_forbidden if str(name).strip()}
    extra_prefix_low = tuple(
        str(prefix).strip().lower() for prefix in extra_prefixes if str(prefix).strip()
    )
    all_prefixes = (
        FORBIDDEN_FUNCTION_PREFIXES + extra_prefix_low if extra_prefix_low else FORBIDDEN_FUNCTION_PREFIXES
    )
    hits: set[str] = set()
    # SQLite GLOB 为纯模式匹配无文件读取风险（在 AST 中为 exp.Glob 非 exp.Func），不会误杀
    for node in tree.find_all(exp.Func):
        fname = _func_canonical_name(node, exp)
        if not fname:
            continue
        if (
            fname in FORBIDDEN_FUNCTIONS
            or fname in extra_low
            or any(fname.startswith(prefix) for prefix in all_prefixes)
        ):
            hits.add(fname)
    return sorted(hits)


def _format_session_parameter(node: Any) -> str:
    """将 `exp.SessionParameter` 格式化为可读的小写名称（如 `@@datadir` 或 `@@global.secure_file_priv`）。"""
    kind = str(node.args.get("kind") or "").strip().lower()
    raw_name = getattr(node.this, "name", None) or getattr(node.this, "this", None) or ""
    name = str(raw_name).strip().lower()
    if kind and name:
        return f"@@{kind}.{name}"
    if name:
        return f"@@{name}"
    return "@@"


def forbidden_system_variables(tree: Any) -> list[str]:
    """扫描 AST 中引用的 MySQL / StarRocks / Doris 系统变量（`exp.SessionParameter`），去重排序返回。

    覆盖形态：`@@datadir`、`@@version`、`@@basedir`、`@@hostname`、`@@secure_file_priv`、
    `@@global.*`、`@@session.*`、`@@local.*`、`@@persist.*` 等。
    PostgreSQL 全文检索运算符 `a @@ b` 在 AST 中解析为 `exp.MatchAgainst`，
    字符串字面量 `'@@datadir'` 与引号别名 `` `@@version` `` 分别解析为 `exp.Literal`/`exp.Identifier`，
    均不会被误杀。
    """
    _, exp = require_sqlglot()
    session_param_cls = getattr(exp, "SessionParameter", None)
    if session_param_cls is None:
        return []
    hits = {_format_session_parameter(node) for node in tree.find_all(session_param_cls)}
    return sorted(hits)
