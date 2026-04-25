from __future__ import annotations
import base64
import json
import re
from pathlib import Path
from typing import Any

def redact_secret(value: Any, visible_start: int = 8, visible_end: int = 6) -> str:
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= visible_start + visible_end:
        return text
    return f"{text[:visible_start]}...{text[-visible_end:]}"

def sanitize_filename(name: str) -> str:
    sanitized = re.sub(r'[<>:"/\\|?*]+', "_", str(name or "")).strip()
    sanitized = re.sub(r"\s+", "_", sanitized).strip(" ._")
    return sanitized or "account"

def ensure_unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    counter = 1
    while True:
        candidate = path.with_name(f"{path.stem}_{counter}{path.suffix}")
        if not candidate.exists():
            return candidate
        counter += 1

def write_json_atomic(path: Path, data: Any, *, ensure_ascii: bool = False, indent: int | None = None, separators: tuple[str, str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(f"{path.name}.tmp")
    with temp_path.open("w", encoding="utf-8") as file_obj:
        json.dump(data, file_obj, ensure_ascii=ensure_ascii, indent=indent, separators=separators)
    temp_path.replace(path)

def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(f"{path.name}.tmp")
    temp_path.write_text(text, encoding="utf-8")
    temp_path.replace(path)

def append_line(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file_obj:
        file_obj.write(f"{line}\n")

def safe_relative_to(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return Path(path.name)

def decode_jwt_payload(token: Any) -> dict[str, Any]:
    if not isinstance(token, str):
        return {}
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload.encode("utf-8")).decode("utf-8")
        data = json.loads(decoded)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def extract_codex_claims(id_token: Any) -> dict[str, str]:
    claims = decode_jwt_payload(id_token)
    auth_claims = claims.get("https://api.openai.com/auth", {})
    if not isinstance(auth_claims, dict):
        auth_claims = {}
    return {
        "chatgpt_account_id": str(auth_claims.get("chatgpt_account_id", '') or ''),
        "chatgpt_plan_type": str(auth_claims.get("chatgpt_plan_type", '') or ''),
    }
