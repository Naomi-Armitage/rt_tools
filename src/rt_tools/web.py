from __future__ import annotations

import copy
import getpass
import json
import logging
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .rt_extractor import extract_rts_from_text
from .shared import (
    append_line,
    decode_jwt_payload,
    ensure_unique_path,
    extract_codex_claims,
    redact_secret,
    safe_relative_to,
    sanitize_filename,
    write_json_atomic,
    write_text_atomic,
)

import requests


# 使用介绍：
# 1. 从 rt_import 目录或 rt_input.txt 中提取 refresh token（RT）
# 2. 按页面“账号转换”的真实流程，直接调用 convertAccount
# 3. 默认使用 CLIProxyAPI 目标类型导出 Codex 可导入 JSON 文件
# 4. 同时把接口返回的新 RT 汇总到单独的 txt，便于下次继续批量处理
# 5. 将每条 RT 的处理结果持续原子写入 rt_output.json，便于中断后排查
# 6. 遇到失败时，会额外输出 failed_rts 文件，方便单独重试
# 7. 控制台输出尽量拟人，但日志文件仍保持偏工程化，便于事后审计

# ==================== 配置区域 ====================
# 从浏览器 F12 -> Network -> 任意请求的 Cookie 中获取以下两个值。
# 其中 CF_CLEARANCE 默认为运行时交互输入；ACG_SHOP 仍可在这里预填，也可留空后运行时输入。
CF_CLEARANCE = ""
ACG_SHOP = ""

# 默认 Client ID（页面默认值）
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"

# 输出模式:
# - codex: 直接导出 Codex 可导入 JSON 文件
# - convert: 调用 convertAccount 导出第三方站点格式
OUTPUT_MODE = "codex"

# convertAccount 目标类型: CLIProxyAPI / sub2api
# 仅在 OUTPUT_MODE = "convert" 时生效
TARGET_ACC_TYPE = "CLIProxyAPI"

# 请求间隔（秒），防止被限流
DELAY = 2

# 失败重试次数
MAX_RETRY = 3

# 重试基准间隔（秒），第 2 次尝试等待 1 倍，第 3 次尝试等待 2 倍
RETRY_DELAY = 3

# 导出文件写盘失败时的重试次数
# 这里只会重试“保存文件”本身，不会重新调用 convertAccount，避免重复消耗 RT。
EXPORT_WRITE_RETRY = 2

# 单次请求超时（秒）
REQUEST_TIMEOUT = 30

# 全部成功后是否自动清理导入源
AUTO_CLEANUP_ON_ALL_SUCCESS = True

# 导入源备份最多保留多少个批次目录
IMPORT_BACKUP_KEEP_BATCHES = 5

# 结果文件是否保留原始输入 RT
RESULTS_INCLUDE_INPUT_RT = True

# 结果文件是否保留接口原始响应
RESULTS_INCLUDE_RAW_RESPONSE = True

# 控制台输出是否默认脱敏
MASK_CONSOLE_OUTPUT = True

# 输入文件：每行一个 RT（兼容旧用法）
INPUT_FILE = "rt_input.txt"

# 输出文件
OUTPUT_FILE = "rt_output.json"

# 批量导入目录：脚本会递归扫描其中所有文件，并按 rt-collector 的规则提取 rt_*。
IMPORT_DIR_NAME = "rt_import"
# 手工导入文件：允许写入任意文本，脚本会从中提取所有 rt_*。
IMPORT_MANUAL_FILE_NAME = "manual_input.txt"

# 导入源备份目录：清理前会把本次实际用到的导入源备份到这里。
IMPORT_BACKUP_DIR_NAME = "rt_import_backup"

# Codex 导入文件输出子目录
CODEX_OUTPUT_DIR_NAME = "codex_output"

# convert 模式输出子目录
CONVERT_OUTPUT_DIR_NAME = "convert_output"

# 每次运行都会在刷新 RT 输出目录下生成一个新的刷新 RT 汇总文件。
REFRESHED_RT_DIR_NAME = "refreshed_rts"
REFRESHED_RT_FILE_PREFIX = "refreshed_rts"

# 失败 RT 输出目录
FAILED_RT_DIR_NAME = "failed_rts"
FAILED_RT_FILE_PREFIX = "failed_rts"

# 日志目录
LOG_DIR_NAME = "logs"
# ==================== 配置结束 ====================

BASE_URL = "https://fk.accgood.com/plugin/SoraTool/GptApi"
HEADERS = {
    "accept": "*/*",
    "accept-language": "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",
    "cache-control": "no-cache",
    "origin": "https://fk.accgood.com",
    "pragma": "no-cache",
    "referer": "https://fk.accgood.com/gpt",
    "sec-ch-ua": '"Microsoft Edge";v="143", "Chromium";v="143", "Not A(Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-origin",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
}
EXPORT_TZ = timezone(timedelta(hours=8))


@dataclass(frozen=True)
class AppConfig:
    cf_clearance: str = CF_CLEARANCE
    acg_shop: str = ACG_SHOP
    client_id: str = CLIENT_ID
    output_mode: str = OUTPUT_MODE
    target_acc_type: str = TARGET_ACC_TYPE
    delay_seconds: int = DELAY
    max_retry: int = MAX_RETRY
    retry_delay_seconds: int = RETRY_DELAY
    export_write_retry: int = EXPORT_WRITE_RETRY
    request_timeout: int = REQUEST_TIMEOUT
    auto_cleanup_on_all_success: bool = AUTO_CLEANUP_ON_ALL_SUCCESS
    import_backup_keep_batches: int = IMPORT_BACKUP_KEEP_BATCHES
    results_include_input_rt: bool = RESULTS_INCLUDE_INPUT_RT
    results_include_raw_response: bool = RESULTS_INCLUDE_RAW_RESPONSE
    mask_console_output: bool = MASK_CONSOLE_OUTPUT
    input_file_name: str = INPUT_FILE
    output_file_name: str = OUTPUT_FILE
    import_dir_name: str = IMPORT_DIR_NAME
    import_manual_file_name: str = IMPORT_MANUAL_FILE_NAME
    import_backup_dir_name: str = IMPORT_BACKUP_DIR_NAME
    codex_output_dir_name: str = CODEX_OUTPUT_DIR_NAME
    convert_output_dir_name: str = CONVERT_OUTPUT_DIR_NAME
    refreshed_rt_dir_name: str = REFRESHED_RT_DIR_NAME
    refreshed_rt_file_prefix: str = REFRESHED_RT_FILE_PREFIX
    failed_rt_dir_name: str = FAILED_RT_DIR_NAME
    failed_rt_file_prefix: str = FAILED_RT_FILE_PREFIX
    log_dir_name: str = LOG_DIR_NAME
    export_tz: timezone = EXPORT_TZ
    base_url: str = BASE_URL


@dataclass(frozen=True)
class RuntimePaths:
    script_dir: Path
    input_file: Path
    output_file: Path
    import_dir: Path
    import_manual_file: Path
    import_backup_dir: Path
    codex_output_dir: Path
    convert_output_dir: Path
    refreshed_rt_dir: Path
    failed_rt_dir: Path
    log_dir: Path

    @classmethod
    def from_script_dir(cls, script_dir: Path, config: AppConfig) -> "RuntimePaths":
        import_dir = script_dir / config.import_dir_name
        return cls(
            script_dir=script_dir,
            input_file=script_dir / config.input_file_name,
            output_file=script_dir / config.output_file_name,
            import_dir=import_dir,
            import_manual_file=import_dir / config.import_manual_file_name,
            import_backup_dir=script_dir / config.import_backup_dir_name,
            codex_output_dir=script_dir / config.codex_output_dir_name,
            convert_output_dir=script_dir / config.convert_output_dir_name,
            refreshed_rt_dir=script_dir / config.refreshed_rt_dir_name,
            failed_rt_dir=script_dir / config.failed_rt_dir_name,
            log_dir=script_dir / config.log_dir_name,
        )

    def export_dir_for_mode(self, output_mode: str) -> Path:
        return self.codex_output_dir if output_mode == "codex" else self.convert_output_dir


@dataclass
class SourceLoadSummary:
    rt_list: list[str]
    source_tags_by_rt: dict[str, list[str]]
    used_import_files: list[Path]
    import_rt_count: int
    legacy_rt_count: int
    used_legacy_input: bool


@dataclass
class CleanupSummary:
    batch_backup_dir: Path | None = None
    archived_paths: list[Path] = field(default_factory=list)
    deleted_paths: list[Path] = field(default_factory=list)
    removed_backup_dirs: list[Path] = field(default_factory=list)
    manual_input_cleared: bool = False
    legacy_input_cleared: bool = False


@dataclass(frozen=True)
class NormalizedConvertResult:
    output_json: dict[str, Any]
    new_rt: str
    account_id_error: bool


@dataclass
class ProcessResult:
    index: int
    input_rt: str
    source_tags: list[str]
    status: str = "pending"
    attempt: int = 0
    convert_attempts: int = 0
    export_attempts: int = 0
    attempt_history: list[dict[str, Any]] = field(default_factory=list)
    convert_response: dict[str, Any] | None = None
    convert_response_preview: str = ""
    export_file: str | None = None
    export_email: str = ""
    account_id_error: bool = False
    refreshed_rt: str = ""
    chatgpt_account_id: str = ""
    chatgpt_plan_type: str = ""
    codex_ready: bool = False
    timestamp: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    error: str = ""

    def to_record(self, store_input_rt: bool, store_raw_response: bool) -> dict[str, Any]:
        record = {
            "index": self.index,
            "input_rt": self.input_rt if store_input_rt else "",
            "input_rt_preview": redact_secret(self.input_rt, 14, 6),
            "source_tags": self.source_tags,
            "status": self.status,
            "attempt": self.attempt,
            "convert_attempts": self.convert_attempts,
            "export_attempts": self.export_attempts,
            "attempt_history": self.attempt_history,
            "convert_response_preview": self.convert_response_preview,
            "convert_response": self.convert_response if store_raw_response else None,
            "export_file": self.export_file,
            "export_email": self.export_email,
            "account_id_error": self.account_id_error,
            "refreshed_rt": self.refreshed_rt if store_input_rt else "",
            "refreshed_rt_preview": redact_secret(self.refreshed_rt, 14, 6),
            "chatgpt_account_id": self.chatgpt_account_id,
            "chatgpt_plan_type": self.chatgpt_plan_type,
            "codex_ready": self.codex_ready,
            "timestamp": self.timestamp,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "error": self.error,
        }
        return record


class Console:
    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def section(self, title: str) -> None:
        border = "=" * 60
        print(f"\n{border}\n  {title}\n{border}")
        self.logger.info("[SECTION] %s", title)

    def info(self, message: str) -> None:
        print(f"[·] {message}")
        self.logger.info(message)

    def ok(self, message: str) -> None:
        print(f"[√] {message}")
        self.logger.info("[OK] %s", message)

    def warn(self, message: str) -> None:
        print(f"[!] {message}")
        self.logger.warning(message)

    def error(self, message: str) -> None:
        print(f"[X] {message}")
        self.logger.error(message)


def validate_config(config: AppConfig) -> None:
    if config.output_mode not in {"codex", "convert"}:
        raise ValueError(f"OUTPUT_MODE 只支持 codex / convert，当前为: {config.output_mode!r}")
    if config.target_acc_type not in {"CLIProxyAPI", "sub2api"}:
        raise ValueError(f"TARGET_ACC_TYPE 只支持 CLIProxyAPI / sub2api，当前为: {config.target_acc_type!r}")
    if config.max_retry < 1:
        raise ValueError("MAX_RETRY 不能小于 1")
    if (
        config.delay_seconds < 0
        or config.retry_delay_seconds < 0
        or config.export_write_retry < 1
        or config.request_timeout <= 0
    ):
        raise ValueError("DELAY / RETRY_DELAY / EXPORT_WRITE_RETRY / REQUEST_TIMEOUT 配置不合法")
    if config.import_backup_keep_batches < 1:
        raise ValueError("IMPORT_BACKUP_KEEP_BATCHES 不能小于 1")


def setup_logger(log_dir: Path, export_tz: timezone) -> tuple[logging.Logger, Path]:
    log_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(export_tz).strftime("%Y%m%d_%H%M%S")
    log_path = ensure_unique_path(log_dir / f"rt_batch_{timestamp}.log")

    logger = logging.getLogger("rt_batch")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(file_handler)
    return logger, log_path


def now_str(export_tz: timezone) -> str:
    return datetime.now(export_tz).strftime("%Y-%m-%d %H:%M:%S")


def resolve_timestamped_output_path(directory: Path, prefix: str, export_tz: timezone, suffix: str = ".txt") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(export_tz).strftime("%Y%m%d_%H%M%S")
    return ensure_unique_path(directory / f"{prefix}_{timestamp}{suffix}")


def redact_convert_response_preview(convert_response: Any, limit: int = 260) -> str:
    def scrub(value: Any) -> Any:
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, item in value.items():
                lower_key = str(key).lower()
                if any(token_key in lower_key for token_key in ("token", "refresh", "id_token", "access_token")):
                    cleaned[key] = redact_secret(item)
                else:
                    cleaned[key] = scrub(item)
            return cleaned
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            if value.startswith("rt_"):
                return redact_secret(value)
            parts = value.split(".")
            if len(parts) == 3 and all(parts):
                return redact_secret(value)
        return value

    try:
        text = json.dumps(scrub(convert_response), ensure_ascii=False)
    except Exception:
        text = str(convert_response)
    return text[:limit] + ("..." if len(text) > limit else "")


class RTBatchApp:
    def __init__(self, config: AppConfig):
        validate_config(config)
        self.config = config
        self.paths = RuntimePaths.from_script_dir(Path.cwd(), config)
        self.logger, self.log_path = setup_logger(self.paths.log_dir, self.config.export_tz)
        self.console = Console(self.logger)

    def current_target_acc_type(self) -> str:
        return "CLIProxyAPI" if self.config.output_mode == "codex" else self.config.target_acc_type

    def current_output_dir(self) -> Path:
        return self.paths.export_dir_for_mode(self.config.output_mode)

    def current_output_label(self) -> str:
        if self.config.output_mode == "codex":
            return "Codex 导入文件"
        return f"convertAccount 导出文件 ({self.current_target_acc_type()})"

    def requires_codex_claims(self) -> bool:
        return self.current_target_acc_type() != "sub2api"

    def can_prompt(self) -> bool:
        return sys.stdin.isatty()

    def read_text_safe(self, path: Path, *, log_error: bool = True) -> str | None:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            if log_error:
                self.console.warn(f"读取文件失败，已跳过：{path} ({exc})")
            return None

    def ensure_runtime_paths(self) -> list[Path]:
        created_paths: list[Path] = []
        for path in (
            self.paths.import_dir,
            self.paths.import_backup_dir,
            self.paths.codex_output_dir,
            self.paths.convert_output_dir,
            self.paths.refreshed_rt_dir,
            self.paths.failed_rt_dir,
            self.paths.log_dir,
        ):
            if not path.exists():
                path.mkdir(parents=True, exist_ok=True)
                created_paths.append(path)

        if not self.paths.import_manual_file.exists():
            self.paths.import_manual_file.write_text("", encoding="utf-8")
            created_paths.append(self.paths.import_manual_file)

        return created_paths

    def prompt_for_runtime_setup(self, created_paths: list[Path], reason: str) -> bool:
        if not self.can_prompt():
            self.console.warn(f"{reason}，但当前环境不是交互终端，没法暂停等待输入。")
            self.console.warn(f"请先把 RT 放进：{self.paths.import_dir} 或 {self.paths.input_file}，然后重新运行。")
            return False

        self.console.section("开始前先准备一下")
        self.console.info(f"原因：{reason}")
        if created_paths:
            self.console.info("我已经先把这些路径准备好了：")
            for path in created_paths:
                print(f"    {path}")
        self.console.info(f"你可以把任意包含 RT 的文本直接写进：{self.paths.import_manual_file}")
        self.console.info(f"也可以把任意包含 rt_* 的文件扔进：{self.paths.import_dir}")
        self.console.info("准备好后按回车继续；输入 q 再回车就退出。")

        try:
            user_input = input("继续扫描? [Enter/q]: ").strip().lower()
        except EOFError:
            return False
        return user_input != "q"

    def extract_rts(self, text: str) -> list[str]:
        return extract_rts_from_text(text)

    def collect_rts_from_import_dir(self) -> tuple[list[str], list[Path], dict[str, list[str]]]:
        if not self.paths.import_dir.exists():
            return [], [], {}

        rt_list: list[str] = []
        used_files: list[Path] = []
        source_tags_by_rt: dict[str, list[str]] = {}

        for file_path in sorted(path for path in self.paths.import_dir.rglob("*") if path.is_file()):
            text = self.read_text_safe(file_path)
            if text is None:
                continue

            extracted = self.extract_rts(text)
            if not extracted:
                continue

            used_files.append(file_path)
            source_tag = f"import:{safe_relative_to(file_path, self.paths.import_dir).as_posix()}"
            for rt in extracted:
                if rt not in source_tags_by_rt:
                    rt_list.append(rt)
                    source_tags_by_rt[rt] = []
                if source_tag not in source_tags_by_rt[rt]:
                    source_tags_by_rt[rt].append(source_tag)

        return rt_list, used_files, source_tags_by_rt

    def collect_rts_from_legacy_input(self) -> tuple[list[str], dict[str, list[str]]]:
        if not self.paths.input_file.exists():
            return [], {}

        text = self.read_text_safe(self.paths.input_file)
        if text is None:
            return [], {}

        extracted = self.extract_rts(text)
        if not extracted:
            extracted = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]

        rt_list: list[str] = []
        source_tags_by_rt: dict[str, list[str]] = {}
        source_tag = f"legacy:{self.paths.input_file.name}"
        for rt in extracted:
            if rt not in source_tags_by_rt:
                rt_list.append(rt)
                source_tags_by_rt[rt] = [source_tag]
        return rt_list, source_tags_by_rt

    def load_rt_sources(self) -> SourceLoadSummary:
        import_rts, used_import_files, import_sources = self.collect_rts_from_import_dir()
        legacy_rts, legacy_sources = self.collect_rts_from_legacy_input()

        merged_rts: list[str] = []
        merged_sources: dict[str, list[str]] = {}
        for rt in import_rts + legacy_rts:
            if rt not in merged_sources:
                merged_rts.append(rt)
                merged_sources[rt] = []
            for source_tag in import_sources.get(rt, []) + legacy_sources.get(rt, []):
                if source_tag not in merged_sources[rt]:
                    merged_sources[rt].append(source_tag)

        return SourceLoadSummary(
            rt_list=merged_rts,
            source_tags_by_rt=merged_sources,
            used_import_files=used_import_files,
            import_rt_count=len(import_rts),
            legacy_rt_count=len(legacy_rts),
            used_legacy_input=bool(legacy_rts),
        )

    def prompt_cookie_value(self, name: str, current_value: str) -> str:
        value = (current_value or "").strip()
        if value:
            return value

        env_keys = [name, name.upper(), name.lower(), name.replace("-", "_"), name.replace("-", "_").upper()]
        for env_key in env_keys:
            env_value = os.getenv(env_key)
            if env_value and env_value.strip():
                self.console.info(f"已从环境变量读取 {name}。")
                return env_value.strip()

        if not self.can_prompt():
            return ""

        self.console.info(f"需要 {name}，可从浏览器 F12 -> Network -> 任意请求的 Cookie 中获取")
        self.console.info("为了安全，终端里会尽量隐藏你的输入。")
        try:
            return getpass.getpass(f"{name}: ").strip()
        except Exception:
            try:
                return input(f"{name}: ").strip()
            except EOFError:
                return ""

    def build_cookies(self) -> dict[str, str] | None:
        cf_clearance = self.prompt_cookie_value("CF_CLEARANCE", self.config.cf_clearance)
        acg_shop = self.prompt_cookie_value("ACG_SHOP", self.config.acg_shop)

        if not cf_clearance or not acg_shop:
            self.console.warn("缺少必要 Cookie，脚本没法继续往下跑。")
            print("    cf_clearance=xxxxxx")
            print("    ACG-SHOP=xxxxxx")
            return None

        return {
            "cf_clearance": cf_clearance,
            "ACG-SHOP": acg_shop,
        }

    def build_session(self, cookies: dict[str, str]) -> requests.Session:
        session = requests.Session()
        session.headers.update(HEADERS)
        for key, value in cookies.items():
            session.cookies.set(key, value, domain="fk.accgood.com")
        return session

    def step_convert_account(self, session: requests.Session, rt: str) -> dict[str, Any]:
        url = f"{self.config.base_url}/convertAccount"
        form_data = {
            "client_id": self.config.client_id,
            "rt": rt,
            "acc_type": self.current_target_acc_type(),
        }
        try:
            response = session.post(url, data=form_data, timeout=self.config.request_timeout)
            response.raise_for_status()
        except requests.RequestException as exc:
            raise RuntimeError(f"HTTP 请求失败：{exc}") from exc

        try:
            payload = response.json()
        except ValueError as exc:
            preview = response.text[:300].replace("\n", " ")
            raise RuntimeError(f"返回内容不是合法 JSON：{preview}") from exc

        if not isinstance(payload, dict):
            raise RuntimeError(f"接口返回格式异常：{payload!r}")
        return payload

    def normalize_convert_result(self, convert_response: dict[str, Any]) -> NormalizedConvertResult:
        if not isinstance(convert_response, dict):
            raise ValueError(f"convertAccount 返回格式异常：{convert_response!r}")

        if str(convert_response.get("code")) != "200":
            raise ValueError(str(convert_response.get("msg") or "convertAccount 请求失败"))

        data = convert_response.get("data", {})
        if not isinstance(data, dict):
            raise ValueError(f"convertAccount data 字段异常：{data!r}")

        if not data.get("success"):
            if data.get("rt_refresh_failed"):
                err_data = data.get("error_data", {})
                if not isinstance(err_data, dict):
                    err_data = {}
                err_msg = (
                    err_data.get("error_description")
                    or err_data.get("error")
                    or err_data.get("message")
                    or (f"HTTP {err_data.get('status_code')}" if err_data.get("status_code") else "")
                    or json.dumps(err_data, ensure_ascii=False)
                )
                raise ValueError(f"RT 刷新失败：{err_msg}")
            raise ValueError(f"转换失败：{json.dumps(data, ensure_ascii=False)[:300]}")

        raw_output_json = data.get("data", {})
        if not isinstance(raw_output_json, dict):
            raise ValueError(f"转换结果格式异常：{raw_output_json!r}")

        output_json = copy.deepcopy(raw_output_json)
        new_rt = str(data.get("new_rt") or "").strip()
        if self.current_target_acc_type() != "sub2api" and not output_json.get("refresh_token") and new_rt:
            output_json["refresh_token"] = new_rt

        return NormalizedConvertResult(
            output_json=output_json,
            new_rt=new_rt,
            account_id_error=bool(data.get("account_id_error")),
        )

    def build_export_filename(self, output_json: dict[str, Any], index: int) -> str:
        acc_type = self.current_target_acc_type()
        if acc_type == "sub2api":
            accounts = output_json.get("accounts", [])
            first_account = accounts[0] if isinstance(accounts, list) and accounts else {}
            name = first_account.get("name", "").strip() if isinstance(first_account, dict) else ""
            base_name = sanitize_filename(name) if name else f"account_{index}"
            prefix = "sub2api"
        else:
            email = str(output_json.get("email", "") or "").strip()
            base_name = sanitize_filename(email) if email else f"account_{index}"
            prefix = "codex" if self.config.output_mode == "codex" else "convert"
        return f"{prefix}_{base_name}.json"

    def save_converted_account(self, output_json: dict[str, Any], index: int) -> Path:
        output_dir = self.current_output_dir()
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = ensure_unique_path(output_dir / self.build_export_filename(output_json, index))
        write_json_atomic(output_path, output_json, ensure_ascii=False, separators=(",", ":"))
        return output_path

    def get_retry_wait_seconds(self, attempt: int) -> int:
        if attempt <= 1:
            return 0
        return self.config.retry_delay_seconds * (attempt - 1)

    def get_export_retry_wait_seconds(self, attempt: int) -> int:
        if attempt <= 1:
            return 0
        return max(1, self.config.retry_delay_seconds // 2) * (attempt - 1)

    def finalize_attempt_record(self, record: dict[str, Any], started_at_monotonic: float) -> None:
        record["finished_at"] = now_str(self.config.export_tz)
        record["duration_seconds"] = round(time.monotonic() - started_at_monotonic, 3)

    def build_result(self, rt: str, index: int, source_tags: list[str]) -> ProcessResult:
        return ProcessResult(
            index=index,
            input_rt=rt,
            source_tags=source_tags,
            timestamp=now_str(self.config.export_tz),
        )

    def process_single_rt(self, session: requests.Session, rt: str, index: int, total: int, source_tags: list[str]) -> ProcessResult:
        display_rt = redact_secret(rt, 14, 6) if self.config.mask_console_output else rt
        self.console.section(f"第 {index}/{total} 个 RT")
        self.console.info(f"当前处理：{display_rt}")
        if source_tags:
            self.console.info(f"来源：{', '.join(source_tags)}")

        result = self.build_result(rt, index, source_tags)
        started_all = time.monotonic()
        normalized: NormalizedConvertResult | None = None

        for attempt in range(1, self.config.max_retry + 1):
            result.attempt = attempt
            result.convert_attempts = attempt
            attempt_started = time.monotonic()
            attempt_record: dict[str, Any] = {
                "phase": "convert",
                "attempt": attempt,
                "started_at": now_str(self.config.export_tz),
                "finished_at": "",
                "duration_seconds": 0.0,
                "stage": "pending",
                "error": "",
            }

            wait_seconds = self.get_retry_wait_seconds(attempt)
            if wait_seconds > 0:
                self.console.info(f"前一次没成功，我准备再试一次，先等 {wait_seconds}s。")
                time.sleep(wait_seconds)

            self.console.info(f"第 {attempt}/{self.config.max_retry} 次调用 convertAccount ...")
            try:
                convert_response = self.step_convert_account(session, rt)
                result.convert_response = convert_response
                result.convert_response_preview = redact_convert_response_preview(convert_response)
                normalized = self.normalize_convert_result(convert_response)
                result.refreshed_rt = normalized.new_rt
                result.account_id_error = normalized.account_id_error

                codex_claims = extract_codex_claims(normalized.output_json.get("id_token", ""))
                result.chatgpt_account_id = codex_claims["chatgpt_account_id"]
                result.chatgpt_plan_type = codex_claims["chatgpt_plan_type"]
                result.codex_ready = bool(result.chatgpt_account_id and result.chatgpt_plan_type)
                attempt_record["stage"] = "convert_ok"
                self.finalize_attempt_record(attempt_record, attempt_started)
                result.attempt_history.append(attempt_record)
                self.console.ok(f"接口返回正常：{result.convert_response_preview}")
                break
            except Exception as exc:
                attempt_record["stage"] = "convert_error"
                attempt_record["error"] = str(exc)
                self.finalize_attempt_record(attempt_record, attempt_started)
                result.status = "convert_error"
                result.error = str(exc)
                result.attempt_history.append(attempt_record)
                self.console.error(f"转换失败：{exc}")
                if attempt < self.config.max_retry:
                    continue
                result.finished_at = now_str(self.config.export_tz)
                result.duration_seconds = round(time.monotonic() - started_all, 3)
                return result

        if normalized is None:
            result.status = "convert_error"
            result.error = result.error or "转换结果为空"
            result.finished_at = now_str(self.config.export_tz)
            result.duration_seconds = round(time.monotonic() - started_all, 3)
            return result

        for export_attempt in range(1, self.config.export_write_retry + 1):
            result.export_attempts = export_attempt
            attempt_started = time.monotonic()
            attempt_record = {
                "phase": "export",
                "attempt": export_attempt,
                "started_at": now_str(self.config.export_tz),
                "finished_at": "",
                "duration_seconds": 0.0,
                "stage": "pending",
                "error": "",
            }

            wait_seconds = self.get_export_retry_wait_seconds(export_attempt)
            if wait_seconds > 0:
                self.console.info(f"转换结果已经拿到了，我这次只重试保存文件，先等 {wait_seconds}s。")
                time.sleep(wait_seconds)

            self.console.info(f"第 {export_attempt}/{self.config.export_write_retry} 次保存导出文件 ...")
            try:
                export_path = self.save_converted_account(normalized.output_json, index)
                result.export_file = str(export_path)
                result.export_email = str(normalized.output_json.get("email", "") or "")
                result.status = "success"
                result.error = ""
                attempt_record["stage"] = "success"
                self.finalize_attempt_record(attempt_record, attempt_started)
                result.attempt_history.append(attempt_record)
                self.console.ok(f"导出完成：{export_path}")
                if self.requires_codex_claims() and (result.account_id_error or not result.codex_ready):
                    self.console.warn("当前结果缺少 chatgpt_account_id 或 chatgpt_plan_type，导入后可能看不到额度或套餐信息。")
                result.finished_at = now_str(self.config.export_tz)
                result.duration_seconds = round(time.monotonic() - started_all, 3)
                return result
            except Exception as exc:
                attempt_record["stage"] = "export_error"
                attempt_record["error"] = str(exc)
                self.finalize_attempt_record(attempt_record, attempt_started)
                result.status = "export_error"
                result.error = str(exc)
                result.attempt_history.append(attempt_record)
                self.console.error(f"保存导出文件失败：{exc}")
                if export_attempt < self.config.export_write_retry:
                    continue
                result.finished_at = now_str(self.config.export_tz)
                result.duration_seconds = round(time.monotonic() - started_all, 3)
                return result

        result.finished_at = now_str(self.config.export_tz)
        result.duration_seconds = round(time.monotonic() - started_all, 3)
        return result

    def persist_results(self, results: list[ProcessResult]) -> None:
        data = [
            result.to_record(
                store_input_rt=self.config.results_include_input_rt,
                store_raw_response=self.config.results_include_raw_response,
            )
            for result in results
        ]
        write_json_atomic(self.paths.output_file, data, ensure_ascii=False, indent=2)

    def remove_empty_dirs(self, root_dir: Path) -> None:
        if not root_dir.exists():
            return
        for dir_path in sorted((path for path in root_dir.rglob("*") if path.is_dir()), reverse=True):
            try:
                dir_path.rmdir()
            except OSError:
                pass

    def prune_import_backup_batches(self) -> list[Path]:
        if not self.paths.import_backup_dir.exists():
            return []

        batch_dirs = sorted(
            (path for path in self.paths.import_backup_dir.iterdir() if path.is_dir()),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        )
        removed_dirs: list[Path] = []
        for dir_path in batch_dirs[self.config.import_backup_keep_batches :]:
            shutil.rmtree(dir_path, ignore_errors=True)
            removed_dirs.append(dir_path)
        return removed_dirs

    def cleanup_input_sources(self, source_summary: SourceLoadSummary) -> CleanupSummary:
        summary = CleanupSummary()
        batch_dir: Path | None = None

        def ensure_batch_dir() -> Path:
            nonlocal batch_dir
            if batch_dir is None:
                timestamp = datetime.now(self.config.export_tz).strftime("%Y%m%d_%H%M%S")
                batch_dir = ensure_unique_path(self.paths.import_backup_dir / f"batch_{timestamp}")
                batch_dir.mkdir(parents=True, exist_ok=True)
            return batch_dir

        manual_file_resolved = self.paths.import_manual_file.resolve()
        for file_path in source_summary.used_import_files:
            if not file_path.exists():
                continue
            if file_path.resolve() == manual_file_resolved:
                continue

            target_root = ensure_batch_dir() / "import"
            target_path = ensure_unique_path(target_root / safe_relative_to(file_path, self.paths.import_dir))
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(file_path), str(target_path))
            summary.archived_paths.append(target_path)
            summary.deleted_paths.append(file_path)

        self.remove_empty_dirs(self.paths.import_dir)

        manual_used = any(path.resolve() == manual_file_resolved for path in source_summary.used_import_files)
        if manual_used and self.paths.import_manual_file.exists():
            manual_text = self.read_text_safe(self.paths.import_manual_file, log_error=False) or ""
            if self.extract_rts(manual_text):
                backup_path = ensure_unique_path(ensure_batch_dir() / "import" / self.paths.import_manual_file.name)
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.paths.import_manual_file, backup_path)
                summary.archived_paths.append(backup_path)
            write_text_atomic(self.paths.import_manual_file, "")
            summary.manual_input_cleared = True

        if source_summary.used_legacy_input and self.paths.input_file.exists():
            legacy_text = self.read_text_safe(self.paths.input_file, log_error=False) or ""
            if legacy_text.strip():
                backup_path = ensure_unique_path(ensure_batch_dir() / "legacy" / self.paths.input_file.name)
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.paths.input_file, backup_path)
                summary.archived_paths.append(backup_path)
            write_text_atomic(self.paths.input_file, "")
            summary.legacy_input_cleared = True

        summary.batch_backup_dir = batch_dir
        summary.removed_backup_dirs = self.prune_import_backup_batches()
        return summary

    def print_startup_summary(self, source_summary: SourceLoadSummary) -> None:
        self.console.section("RT 批量转换工具")
        self.console.info(f"当前模式：{self.current_output_label()}")
        self.console.info(f"目标类型：{self.current_target_acc_type()}")
        self.console.info(f"导出目录：{self.current_output_dir()}")
        self.console.info(f"结果文件：{self.paths.output_file}")
        self.console.info(f"批量导入目录：{self.paths.import_dir}")
        self.console.info(f"导入备份目录：{self.paths.import_backup_dir}")
        self.console.info(f"刷新 RT 输出目录：{self.paths.refreshed_rt_dir}")
        self.console.info(f"失败 RT 输出目录：{self.paths.failed_rt_dir}")
        self.console.info(f"日志文件：{self.log_path}")
        self.console.info(
            "重试策略：接口最多 "
            f"{self.config.max_retry} 次，请求间隔 {self.config.delay_seconds}s，"
            f"重试基准等待 {self.config.retry_delay_seconds}s，单次超时 {self.config.request_timeout}s；"
            f"导出落盘最多 {self.config.export_write_retry} 次"
        )
        if source_summary.import_rt_count or source_summary.legacy_rt_count:
            self.console.info(
                f"已发现 RT：导入目录 {source_summary.import_rt_count} 个，"
                f"旧输入文件 {source_summary.legacy_rt_count} 个"
            )

    def run(self) -> int:
        created_paths = self.ensure_runtime_paths()
        source_summary = self.load_rt_sources()
        self.print_startup_summary(source_summary)

        if created_paths and not source_summary.rt_list:
            if not self.prompt_for_runtime_setup(created_paths, "检测到运行目录刚创建好，顺手等你把 RT 放进来"):
                return 2
            source_summary = self.load_rt_sources()

        while not source_summary.rt_list:
            if not self.prompt_for_runtime_setup([], "当前还没有提取到任何 RT"):
                return 2
            source_summary = self.load_rt_sources()

        if source_summary.used_legacy_input and source_summary.import_rt_count == 0:
            self.console.ok(f"已从旧输入文件读取到 {source_summary.legacy_rt_count} 个 RT")
        elif source_summary.used_legacy_input:
            self.console.ok(
                f"已合并读取到 {len(source_summary.rt_list)} 个 RT "
                f"（导入目录 {source_summary.import_rt_count} 个，旧输入文件 {source_summary.legacy_rt_count} 个）"
            )
        else:
            self.console.ok(
                f"已从批量导入目录读取到 {source_summary.import_rt_count} 个 RT，"
                f"实际命中的来源文件 {len(source_summary.used_import_files)} 个"
            )

        cookies = self.build_cookies()
        if cookies is None:
            return 2

        refreshed_rt_output_path = resolve_timestamped_output_path(
            self.paths.refreshed_rt_dir,
            self.config.refreshed_rt_file_prefix,
            self.config.export_tz,
        )
        write_text_atomic(refreshed_rt_output_path, "")

        failed_rt_output_path: Path | None = None
        results: list[ProcessResult] = []
        success_count = 0
        fail_count = 0
        refreshed_rt_count = 0

        session = self.build_session(cookies)
        try:
            for index, rt in enumerate(source_summary.rt_list, 1):
                result = self.process_single_rt(
                    session,
                    rt,
                    index,
                    len(source_summary.rt_list),
                    source_summary.source_tags_by_rt.get(rt, []),
                )
                results.append(result)

                if result.refreshed_rt:
                    append_line(refreshed_rt_output_path, result.refreshed_rt)
                    refreshed_rt_count += 1

                if result.status == "success":
                    success_count += 1
                else:
                    fail_count += 1
                    if failed_rt_output_path is None:
                        failed_rt_output_path = resolve_timestamped_output_path(
                            self.paths.failed_rt_dir,
                            self.config.failed_rt_file_prefix,
                            self.config.export_tz,
                        )
                    append_line(failed_rt_output_path, rt)

                self.persist_results(results)

                if index < len(source_summary.rt_list):
                    self.console.info(f"这条处理完了，我先缓 {self.config.delay_seconds}s，避免请求太密。")
                    time.sleep(self.config.delay_seconds)
        finally:
            session.close()

        cleanup_summary = CleanupSummary()
        if not self.config.auto_cleanup_on_all_success:
            self.console.warn("你已经关闭自动清理；原始导入源我会保留不动。")
        elif fail_count == 0:
            cleanup_summary = self.cleanup_input_sources(source_summary)
        else:
            self.console.warn("这次还有失败项。为了保险起见，我没有自动清理原始导入源。")

        self.console.section("这一轮处理完成")
        self.console.info(f"总计：{len(source_summary.rt_list)} | 成功：{success_count} | 失败：{fail_count}")
        self.console.info(f"结果明细：{self.paths.output_file}")
        self.console.info(f"刷新后 RT：{refreshed_rt_output_path}（共 {refreshed_rt_count} 条）")
        self.console.info(f"导出文件目录：{self.current_output_dir()}")
        self.console.info(f"运行日志：{self.log_path}")

        if failed_rt_output_path is not None:
            self.console.warn(f"失败 RT 已单独整理到：{failed_rt_output_path}")

        if fail_count == 0 and self.config.auto_cleanup_on_all_success:
            if cleanup_summary.batch_backup_dir:
                self.console.info(f"本次导入源已备份到：{cleanup_summary.batch_backup_dir}")
            self.console.info(f"已备份 {len(cleanup_summary.archived_paths)} 份导入源")
            if cleanup_summary.manual_input_cleared:
                self.console.info(f"手工导入文件已清空：{self.paths.import_manual_file}")
            if cleanup_summary.legacy_input_cleared:
                self.console.info(f"旧输入文件已清空：{self.paths.input_file}")
            if cleanup_summary.removed_backup_dirs:
                self.console.info(f"已顺手清理旧备份批次 {len(cleanup_summary.removed_backup_dirs)} 个")

        if fail_count > 0:
            self.console.section("需要你回头看一下的失败项")
            for result in results:
                if result.status != "success":
                    display_rt = redact_secret(result.input_rt, 18, 6) if self.config.mask_console_output else result.input_rt
                    print(f"    [{result.index}] {display_rt} -> {result.status}: {result.error}")

        return 0 if fail_count == 0 else 1


def main() -> int:
    app = RTBatchApp(AppConfig())
    try:
        return app.run()
    except KeyboardInterrupt:
        print("\n[!] 你手动中断了这次运行；已落盘的结果文件和导出文件都会保留。")
        app.logger.warning("运行被用户手动中断")
        return 130
    except Exception as exc:
        print(f"\n[X] 脚本异常退出：{exc}")
        app.logger.exception("脚本异常退出")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
