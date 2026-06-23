from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


UTC = timezone.utc


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


def iso_utc(value: datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def clean(value: Any) -> str:
    return "" if value is None else str(value).strip()


def same_text(left: str, right: str) -> bool:
    return clean(left).casefold() == clean(right).casefold()


def expand_path(value: str | Path) -> Path:
    return Path(value).expanduser().resolve()


def ensure_private_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except PermissionError:
        pass


def write_private_json(path: Path, payload: dict[str, Any]) -> None:
    ensure_private_parent(path)
    encoded = json.dumps(payload, indent=2, sort_keys=True, default=str).encode("utf-8")
    with tempfile.NamedTemporaryFile("wb", delete=False, dir=str(path.parent)) as tmp:
        tmp.write(encoded)
        tmp.write(b"\n")
        tmp_path = Path(tmp.name)
    tmp_path.chmod(0o600)
    os.replace(tmp_path, path)
    path.chmod(0o600)


def assert_private_file_writable(path: Path) -> None:
    ensure_private_parent(path)
    with tempfile.NamedTemporaryFile("wb", delete=False, dir=str(path.parent)) as tmp:
        tmp.write(b"preflight\n")
        tmp_path = Path(tmp.name)
    tmp_path.chmod(0o600)
    tmp_path.unlink()


def read_json_file(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        message = [
            f"Error: invalid JSON in {path}.",
            f"Position: line {exc.lineno}, column {exc.colno}: {exc.msg}.",
        ]
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
            if 1 <= exc.lineno <= len(lines):
                bad_line = lines[exc.lineno - 1]
                pointer = " " * max(exc.colno - 1, 0) + "^"
                message.extend(["", bad_line, pointer])
        except OSError:
            pass
        raise ValueError("\n".join(message)) from exc
    if not isinstance(data, dict):
        raise ValueError(f"Error: {path} must contain a JSON object at the root.")
    return data


def plan_value(mapping: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in mapping and mapping[name] not in (None, ""):
            return mapping[name]
    return default


def plan_path(value: str, plan_dir: Path) -> Path:
    raw = clean(value)
    if not raw:
        raise ValueError("empty path")
    expanded = Path(raw).expanduser()
    if expanded.is_absolute():
        return expanded.resolve()
    return (plan_dir / expanded).resolve()


def as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def scim_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def short_id(value: str, width: int = 16) -> str:
    text = clean(value)
    if len(text) <= width * 2 + 3:
        return text
    return f"{text[:width]}...{text[-width:]}"


def print_rows(rows: list[dict[str, Any]], fields: list[str]) -> None:
    if not rows:
        print("No rows.")
        return
    widths = {
        field: max(len(field), *(len(clean(row.get(field, ""))) for row in rows))
        for field in fields
    }
    print("  ".join(field.ljust(widths[field]) for field in fields))
    print("  ".join("-" * widths[field] for field in fields))
    for row in rows:
        print("  ".join(clean(row.get(field, "")).ljust(widths[field]) for field in fields))


def format_duration(seconds: float) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    return f"{int(days)}d {int(hours)}h {int(minutes)}m {int(seconds)}s"
