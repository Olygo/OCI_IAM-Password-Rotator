from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from .common import ensure_private_parent


PASSWORD_ROTATION_FIELDS = [
    "time",
    "tenant",
    "profile",
    "domain_name",
    "domain_url",
    "user_name",
    "user_id",
    "action",
    "status",
    "rotated_at",
    "next_rotation_at",
    "rotation_hours",
    "password_length",
    "password_sha256",
    "vault_file",
    "public_key_file",
    "state_file",
    "target_key",
    "opc_request_id",
    "error",
]


class CsvReport:
    def __init__(self, path: Path, fieldnames: list[str] | None = None):
        self.path = path
        self.fieldnames = fieldnames or PASSWORD_ROTATION_FIELDS
        self.handle = None
        self.writer = None

    def __enter__(self) -> "CsvReport":
        ensure_private_parent(self.path)
        self.handle = self.path.open("w", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.handle, fieldnames=self.fieldnames)
        self.writer.writeheader()
        try:
            self.path.chmod(0o600)
        except PermissionError:
            pass
        return self

    def write_row(self, row: dict[str, Any]) -> None:
        if self.writer is None:
            raise RuntimeError("CsvReport must be opened before use")
        self.writer.writerow({key: row.get(key, "") for key in self.fieldnames})

    def __exit__(self, exc_type, exc, traceback) -> None:
        if self.handle:
            self.handle.close()


def report_row(
    time: str,
    tenant: str,
    status: str,
    target: Any | None = None,
    metadata: dict[str, Any] | None = None,
    state_file: str = "",
    vault_file: str = "",
    public_key_file: str = "",
    opc_request_id: str = "",
    error: str = "",
) -> dict[str, Any]:
    metadata = metadata or {}
    return {
        "time": time,
        "tenant": tenant,
        "profile": metadata.get("profile", getattr(target, "profile", "")),
        "domain_name": metadata.get("domainName", getattr(target, "domain_name", "")),
        "domain_url": metadata.get("domainUrl", getattr(target, "domain_url", "")),
        "user_name": metadata.get("userName", getattr(target, "user_name", "")),
        "user_id": metadata.get("userId", getattr(target, "user_id", "")),
        "action": "password-rotate",
        "status": status,
        "rotated_at": metadata.get("rotatedAt", ""),
        "next_rotation_at": metadata.get("nextRotationAt", ""),
        "rotation_hours": metadata.get("rotationHours", ""),
        "password_length": metadata.get("passwordLength", ""),
        "password_sha256": metadata.get("passwordSha256", ""),
        "vault_file": metadata.get("vaultFile", vault_file),
        "public_key_file": metadata.get("publicKeyFile", public_key_file),
        "state_file": state_file,
        "target_key": metadata.get("targetKey", ""),
        "opc_request_id": opc_request_id,
        "error": error,
    }
