from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .auth import normalize_auth
from .common import as_bool, clean, plan_path, plan_value, read_json_file
from .identity_domain import normalize_identity_domain_endpoint
from .passwords import PASSWORD_DEFAULT_LENGTH, validate_password_length
from .storage import DEFAULT_PUBLIC_KEY_FILE, DEFAULT_STATE_FILE, DEFAULT_VAULT_FILE


DEFAULT_CONFIG_FILE = "~/.oci/config"
DEFAULT_ROTATION_HOURS = 10


@dataclass(frozen=True)
class TargetPlan:
    tenant_name: str
    tenant_index: int
    target_index: int
    label: str
    domain_url: str
    domain_name: str
    user_id: str
    state_file: Path
    vault_file: Path
    public_key_file: Path
    rotation_hours: int
    password_length: int
    force: bool
    apply: bool


@dataclass(frozen=True)
class TenantPlan:
    name: str
    index: int
    auth: str
    config_file: Path
    profile: str
    request_timeout_seconds: int
    targets: list[TargetPlan]


@dataclass(frozen=True)
class RotationPlan:
    path: Path
    defaults: dict[str, Any]
    tenants: list[TenantPlan]
    log_file: Path | None
    report_file: Path

    @property
    def target_count(self) -> int:
        return sum(len(tenant.targets) for tenant in self.tenants)


def _setting(
    defaults: dict[str, Any],
    tenant_conf: dict[str, Any],
    target_conf: dict[str, Any],
    *names: str,
    default: Any = None,
) -> Any:
    return plan_value(
        target_conf,
        *names,
        default=plan_value(tenant_conf, *names, default=plan_value(defaults, *names, default=default)),
    )


def load_rotation_plan(path: Path, timestamp: str) -> RotationPlan:
    plan_dir = path.parent
    plan = read_json_file(path, {})
    defaults = plan.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ValueError("Error: defaults must be a JSON object.")
    tenants_raw = plan.get("tenants") or []
    if not isinstance(tenants_raw, list) or not tenants_raw:
        raise ValueError("Error: plan file must contain a non-empty 'tenants' list.")

    log_file_value = plan_value(defaults, "log_file", "log-file", default="")
    log_file = plan_path(str(log_file_value), plan_dir) if log_file_value else None
    report_value = plan_value(defaults, "report_file", "report-file", default=f"password_rotations_{timestamp}.csv")
    report_file = plan_path(str(report_value), plan_dir)

    tenants: list[TenantPlan] = []
    errors: list[str] = []
    for tenant_index, tenant_conf in enumerate(tenants_raw, start=1):
        if not isinstance(tenant_conf, dict):
            errors.append(f"tenants[{tenant_index}] must be a JSON object")
            continue
        tenant_name = clean(plan_value(tenant_conf, "name", default=f"tenant-{tenant_index}"))
        try:
            auth = normalize_auth(str(plan_value(tenant_conf, "auth", default=plan_value(defaults, "auth", default="cf"))))
            config_file = plan_path(
                str(plan_value(tenant_conf, "config_file", "config-file", default=plan_value(defaults, "config_file", "config-file", default=DEFAULT_CONFIG_FILE))),
                plan_dir,
            )
            profile = str(plan_value(tenant_conf, "profile", default=plan_value(defaults, "profile", default="DEFAULT")))
            timeout = int(plan_value(
                tenant_conf,
                "request_timeout_seconds",
                "request-timeout-seconds",
                default=plan_value(defaults, "request_timeout_seconds", "request-timeout-seconds", default=45),
            ))
            if timeout < 5:
                raise ValueError("request_timeout_seconds must be >= 5")
            if auth == "cf" and not config_file.exists():
                raise ValueError(f"config_file not found: {config_file}")
        except Exception as exc:
            errors.append(f"tenant '{tenant_name}': {exc}")
            continue

        targets_raw = tenant_conf.get("targets") or []
        if not isinstance(targets_raw, list) or not targets_raw:
            errors.append(f"tenant '{tenant_name}': targets must be a non-empty list")
            continue

        targets: list[TargetPlan] = []
        for target_index, target_conf in enumerate(targets_raw, start=1):
            if not isinstance(target_conf, dict):
                errors.append(f"tenant '{tenant_name}' target[{target_index}] must be a JSON object")
                continue
            label = clean(plan_value(target_conf, "label", default=f"target-{target_index}"))
            try:
                domain_url = normalize_identity_domain_endpoint(
                    clean(plan_value(target_conf, "domain_url", "domain-url", default=""))
                )
                user_id = clean(plan_value(target_conf, "user_id", "user-id", "user_ocid", "user-ocid", default=""))
                if not user_id:
                    raise ValueError("user_id is required")
                state_file = plan_path(str(_setting(defaults, tenant_conf, target_conf, "state_file", "state-file", default=DEFAULT_STATE_FILE)), plan_dir)
                vault_file = plan_path(str(_setting(defaults, tenant_conf, target_conf, "vault_file", "vault-file", default=DEFAULT_VAULT_FILE)), plan_dir)
                public_key_file = plan_path(
                    str(_setting(defaults, tenant_conf, target_conf, "public_key_file", "public-key-file", "public_key", "public-key", default=DEFAULT_PUBLIC_KEY_FILE)),
                    plan_dir,
                )
                rotation_hours = int(_setting(defaults, tenant_conf, target_conf, "rotation_hours", "rotation-hours", default=DEFAULT_ROTATION_HOURS))
                if rotation_hours < 1:
                    raise ValueError("rotation_hours must be >= 1")
                password_length = int(_setting(defaults, tenant_conf, target_conf, "password_length", "password-length", default=PASSWORD_DEFAULT_LENGTH))
                validate_password_length(password_length)
                force = as_bool(_setting(defaults, tenant_conf, target_conf, "force", default=False))
                apply = as_bool(_setting(defaults, tenant_conf, target_conf, "apply", default=False))
                domain_name = clean(plan_value(target_conf, "domain_name", "domain-name", default=""))
            except Exception as exc:
                errors.append(f"tenant '{tenant_name}' target '{label}': {exc}")
                continue
            targets.append(
                TargetPlan(
                    tenant_name=tenant_name,
                    tenant_index=tenant_index,
                    target_index=target_index,
                    label=label,
                    domain_url=domain_url,
                    domain_name=domain_name,
                    user_id=user_id,
                    state_file=state_file,
                    vault_file=vault_file,
                    public_key_file=public_key_file,
                    rotation_hours=rotation_hours,
                    password_length=password_length,
                    force=force,
                    apply=apply,
                )
            )
        tenants.append(TenantPlan(tenant_name, tenant_index, auth, config_file, profile, timeout, targets))

    if errors:
        detail = "\n".join(f"- {error}" for error in errors)
        raise ValueError(f"Error: invalid plan in {path}\n{detail}")
    return RotationPlan(path=path, defaults=defaults, tenants=tenants, log_file=log_file, report_file=report_file)
