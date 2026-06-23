#!/usr/bin/env python3
# coding: utf-8

from __future__ import annotations

import os
import sys

SCRIPT_VERSION = "1.0.0"
SCRIPT_AUTHOR = "Florian Bonneville"
SCRIPT_DISPLAY_NAME = "OCI IAM Password Rotator"


def clear() -> None:
    if not sys.stderr.isatty():
        return
    try:
        sys.stderr.write("\033[2J\033[H")
        sys.stderr.flush()
    except Exception:
        pass


def print_startup_header() -> None:
    border = "=" * 78
    script_file = os.path.basename(__file__)
    header = (
        f"\n{border}\n"
        f"{SCRIPT_DISPLAY_NAME}\n"
        f"Script  : {script_file}\n"
        f"Version : {SCRIPT_VERSION}\n"
        f"Author  : {SCRIPT_AUTHOR}\n"
        f"{border}\n"
    )
    print(f"\033[92m{header}\033[0m", file=sys.stderr, flush=True)


clear()
print_startup_header()

import argparse
import fcntl
import json
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from rotator.common import clean, expand_path, format_duration, iso_utc, print_rows, same_text, short_id, utc_now


AUTH_CHOICES = ["config", "cf", "ip", "cs"]
AUTH_ALIASES = {
    "config": "cf",
    "cf": "cf",
    "config_file": "cf",
    "config-file": "cf",
    "ip": "ip",
    "instance_principal": "ip",
    "instance_principals": "ip",
    "instance-principal": "ip",
    "instance-principals": "ip",
    "cs": "cs",
    "cloudshell": "cs",
    "cloud_shell": "cs",
    "cloud-shell": "cs",
}
DEFAULT_CONFIG_FILE = "~/.oci/config"
DEFAULT_ROTATION_HOURS = 10
DEFAULT_STATE_FILE = "~/.oci/idcs-password-rotator-state.json"
DEFAULT_VAULT_FILE = "~/.oci/idcs-password-rotator-vault.json"
DEFAULT_PUBLIC_KEY_FILE = "~/.oci/idcs-password-rotator-public.pem"
DEFAULT_PRIVATE_KEY_FILE = "~/.oci/idcs-password-rotator-private.pem"
DEFAULT_LOG_FILE = "~/.oci/idcs-password-rotator.jsonl"
PASSWORD_DEFAULT_LENGTH = 40
ANSI_YELLOW = "\033[33m"
ANSI_GREEN = "\033[32m"
ANSI_BOLD = "\033[1m"
ANSI_RESET = "\033[0m"


HELP_EXAMPLES = """
Examples:
  # Start the interactive one-shot reset wizard
  python3 oci-iam-pwd-rotator.py

  # Generate a public/private key pair for the vault
  python3 oci-iam-pwd-rotator.py keygen --public_key /opt/oci-pwd-rotator/public.pem --private_key /secure/offline/private.pem

  # List visible identity domains
  python3 oci-iam-pwd-rotator.py --auth cf --config_file /opt/oci-pwd-rotator/configs/tenant-a/config domains

  # List visible local users in one identity domain
  python3 oci-iam-pwd-rotator.py users --auth cf --config_file /opt/oci-pwd-rotator/configs/tenant-a/config --domain_name Default --limit 500

  # Single-target planning mode, no OCI change
  python3 oci-iam-pwd-rotator.py rotate --auth cf --config_file /opt/oci-pwd-rotator/configs/tenant-a/config --domain_name Default --user_id ocid1.user.oc1..xxxx --public_key /opt/oci-pwd-rotator/public.pem

  # Single-target real rotation: --apply is required to change OCI
  python3 oci-iam-pwd-rotator.py rotate --apply --auth cf --config_file /opt/oci-pwd-rotator/configs/tenant-a/config --domain_name Default --user_id ocid1.user.oc1..xxxx --public_key /opt/oci-pwd-rotator/public.pem --vault_file /opt/oci-pwd-rotator/vault.json --state_file /opt/oci-pwd-rotator/state.json

  # Run the multi-tenant JSON plan in planning mode only
  python3 oci-iam-pwd-rotator.py run-plan --plan_file /opt/oci-pwd-rotator/rotation_targets.json

  # Run real rotations: --apply forces the whole plan, or use apply:true per JSON target
  python3 oci-iam-pwd-rotator.py run-plan --apply --plan_file /opt/oci-pwd-rotator/rotation_targets.json

  # Disable the CSV report
  python3 oci-iam-pwd-rotator.py run-plan --apply --plan_file /opt/oci-pwd-rotator/rotation_targets.json --no-report

  # Read the encrypted file vault with the private key
  python3 oci-iam-pwd-rotator.py vault-dump --vault_file /opt/oci-pwd-rotator/vault.json --private_key /secure/offline/private.pem

Reading local files:
  python3 -m json.tool /opt/oci-pwd-rotator/rotation_targets.json
  python3 -m json.tool /opt/oci-pwd-rotator/state.json
  tail -f /opt/oci-pwd-rotator/rotator.jsonl
  jq -r . /opt/oci-pwd-rotator/rotator.jsonl
"""


def normalize_auth(value: str) -> str:
    key = clean(value).lower()
    try:
        return AUTH_ALIASES[key]
    except KeyError as exc:
        accepted = ", ".join(sorted(AUTH_ALIASES))
        raise argparse.ArgumentTypeError(f"invalid authentication mode: {value}. Values: {accepted}") from exc


def format_exception_detail_for_log(exc: Exception, step: str = "") -> str:
    if isinstance(exc, ModuleNotFoundError):
        if exc.name == "oci":
            return "OCI Python SDK is not installed in this interpreter. Install it with: python3 -m pip install oci"
        return f"Python module '{exc.name}' is not installed in this interpreter."
    try:
        from rotator.errors import format_exception_detail
    except ModuleNotFoundError as import_exc:
        if import_exc.name == "oci":
            return "OCI Python SDK is not installed in this interpreter. Install it with: python3 -m pip install oci"
        raise
    return format_exception_detail(exc, step=step)


def format_exception_summary_for_cli(exc: Exception, step: str = "") -> str:
    if isinstance(exc, ModuleNotFoundError):
        if exc.name == "oci":
            return "OCI Python SDK is not installed. Install it with: python3 -m pip install oci"
        return f"Python module '{exc.name}' is not installed."
    try:
        from rotator.errors import short_error
    except ModuleNotFoundError as import_exc:
        if import_exc.name == "oci":
            return "OCI Python SDK is not installed. Install it with: python3 -m pip install oci"
        raise
    text = short_error(exc)
    return f"{step}: {text}" if step and step not in text else text


def format_scim_lines_for_cli(exc: Exception, step: str = "") -> list[str]:
    try:
        from rotator.errors import scim_error_lines
    except ModuleNotFoundError as import_exc:
        if import_exc.name == "oci":
            return []
        raise
    return scim_error_lines(exc, step=step)


def configure_output_buffering() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, ValueError):
            pass


def print_cli_error(summary: str, log_file: Path | None = None, extra_lines: list[str] | None = None) -> None:
    print(f"ERROR : {summary}", file=sys.stderr, flush=True)
    for line in extra_lines or []:
        print(f"        {line}", file=sys.stderr, flush=True)
    if log_file:
        print(f"        See log file for more details: {log_file}", file=sys.stderr, flush=True)


def set_error_step(exc: Exception, step: str) -> Exception:
    setattr(exc, "rotator_step", step)
    return exc


def color_text(text: str, color: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{color}{text}{ANSI_RESET}"


def yellow(text: str) -> str:
    return color_text(text, ANSI_YELLOW)


def green(text: str) -> str:
    return color_text(text, ANSI_GREEN)


def bold_green(text: str) -> str:
    return color_text(text, ANSI_BOLD + ANSI_GREEN)


class ProgressPrinter:
    last_step = ""

    def __init__(self, stream: Any = sys.stderr, indent: str = "", width: int = 17):
        self.stream = stream
        self.indent = indent
        self.width = width
        self.current_step = ""

    def _print(self, label: str, status: str = "", detail: str = "") -> None:
        suffix = f" {detail}" if detail else ""
        print(f"{self.indent}{label:<{self.width}}: {status}{suffix}".rstrip(), file=self.stream, flush=True)

    def info(self, label: str, detail: Any) -> None:
        self._print(label, str(detail))

    def start(self, label: str, detail: str = "") -> None:
        self.current_step = label.lower()
        ProgressPrinter.last_step = self.current_step
        self._print(label, "start", detail)

    def ok(self, label: str, detail: str = "") -> None:
        self._print(label, "OK", detail)

    def skipped(self, label: str, detail: str = "") -> None:
        self._print(label, "SKIPPED", detail)


def write_plan_log(log_file: Path | None, event: dict[str, Any]) -> None:
    if log_file is None:
        return
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True, default=str) + "\n")
    try:
        log_file.chmod(0o600)
    except PermissionError:
        pass


def log_file_from_args(args: argparse.Namespace) -> Path:
    raw = getattr(args, "effective_log_file", "") or getattr(args, "log_file", "") or DEFAULT_LOG_FILE
    return expand_path(raw)


def write_error_log(args: argparse.Namespace, exc: Exception, step: str, summary: str, detail: str) -> Path | None:
    log_file = log_file_from_args(args)
    try:
        write_plan_log(
            log_file,
            {
                "time": iso_utc(utc_now()),
                "event": "error",
                "command": getattr(args, "command", ""),
                "step": step,
                "summary": summary,
                "detail": detail,
                "exceptionType": type(exc).__name__,
            },
        )
        return log_file
    except Exception as log_exc:
        print(f"WARNING : unable to write error details to log file {log_file}: {log_exc}", file=sys.stderr, flush=True)
        return None


def select_state_records(state: dict[str, Any], args: argparse.Namespace) -> list[dict[str, Any]]:
    profile = clean(getattr(args, "profile", ""))
    domain_id = clean(getattr(args, "domain_id", ""))
    domain_name = clean(getattr(args, "domain_name", ""))
    user_id = clean(getattr(args, "user_id", ""))
    user_name = clean(getattr(args, "user_name", ""))
    records = list((state.get("records") or {}).values())
    matches: list[dict[str, Any]] = []
    for record in records:
        if profile and record.get("profile") != profile:
            continue
        if domain_id and domain_id != record.get("domainId"):
            continue
        if domain_name and not same_text(domain_name, record.get("domainName", "")):
            continue
        if user_id and user_id not in {record.get("userId"), record.get("ocid"), record.get("id")}:
            continue
        if user_name and not same_text(user_name, record.get("userName", "")):
            continue
        matches.append(record)
    return matches


def require_single_record(state_path: Path, args: argparse.Namespace) -> dict[str, Any]:
    from rotator.storage import load_state

    state = load_state(state_path)
    matches = select_state_records(state, args)
    if not matches:
        raise RuntimeError("no local entry matches this target")
    if len(matches) > 1:
        labels = ", ".join(f"{item.get('profile')}/{item.get('domainName')}/{item.get('userName')}" for item in matches)
        raise RuntimeError(f"ambiguous local target: {labels}")
    return matches[0]


def warn_if_config_self_password_reset(tenant: Any, target: Any, prefix: str = "") -> bool:
    if clean(getattr(tenant, "auth", "")) != "cf":
        return False
    config = getattr(tenant, "config", {}) or {}
    config_user_id = clean(config.get("user"))
    target_user_id = clean(getattr(target, "user_id", ""))
    if not config_user_id or not target_user_id or config_user_id != target_user_id:
        return False

    print(
        f"{prefix}WARNING       : config-file auth user matches the target user ({short_id(target_user_id)}).",
        file=sys.stderr,
        flush=True,
    )
    print(
        f"{prefix}                Self password reset is expected to fail; use a separate admin/service user or instance principal.",
        file=sys.stderr,
        flush=True,
    )
    return True


def prompt_text(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix}: ").strip()
    return value or default


def prompt_choice(prompt: str, choices: list[tuple[str, str, str]]) -> str:
    while True:
        print(prompt)
        for index, (_value, label, description) in enumerate(choices, start=1):
            detail = f" - {description}" if description else ""
            print(f"  {index}. {label}{detail}")
        answer = input("Select a number: ").strip()
        if answer.isdigit():
            selected = int(answer)
            if 1 <= selected <= len(choices):
                return choices[selected - 1][0]
        print("Invalid selection. Please enter one of the displayed numbers.")


def prompt_yes_reset() -> bool:
    answer = input("Type RESET to confirm the password reset, or press Enter to cancel: ").strip()
    return answer == "RESET"


def extract_user_emails(user: Any) -> str:
    emails = getattr(user, "emails", None) or []
    values: list[str] = []
    for item in emails:
        value = ""
        if isinstance(item, dict):
            value = clean(item.get("value"))
        else:
            value = clean(getattr(item, "value", ""))
        if value:
            values.append(value)
    return ", ".join(values)


def choose_domain_interactively(domains: list[dict[str, str]]) -> dict[str, str]:
    if not domains:
        raise RuntimeError("No Identity Domain found for this authentication context.")
    print("\n" + yellow("Identity domains"))
    print("-" * 96)
    for index, domain in enumerate(domains, start=1):
        name = clean(domain.get("displayName") or domain.get("id") or domain.get("url"))
        compartment = clean(domain.get("compartmentPath") or domain.get("compartmentName") or domain.get("compartmentId") or "-")
        endpoint = clean(domain.get("url") or domain.get("homeRegionUrl"))
        domain_ocid = clean(domain.get("id") or domain.get("ocid") or "-")
        print(yellow(f"{index}. Domain {name} in compartment {compartment}"))
        print(f"   Domain OCID: {domain_ocid}")
        if endpoint:
            print(f"   URL        : {endpoint}")
        print()
    while True:
        answer = input("Select a domain number: ").strip()
        if answer.isdigit():
            selected = int(answer)
            if 1 <= selected <= len(domains):
                return domains[selected - 1]
        print("Invalid selection. Please enter one of the displayed numbers.")


def browse_users_interactively(client: Any, page_size: int = 25) -> Any:
    from rotator.auth import custom_retry_strategy
    from rotator.identity_domain import user_id_from_resource

    start_index = 1
    total_results = 0
    while True:
        response = client.list_users(
            start_index=start_index,
            count=page_size,
            attributes="id,ocid,userName,emails",
            attribute_sets=["all"],
            sort_by="userName",
            sort_order="ASCENDING",
            retry_strategy=custom_retry_strategy,
        )
        data = response.data
        users = list(getattr(data, "resources", []) or [])
        total_results = int(getattr(data, "total_results", 0) or len(users))
        if not users:
            raise RuntimeError("No users found in this Identity Domain.")

        end_index = start_index + len(users) - 1
        print("\n" + yellow(f"Users {start_index}-{end_index} of {total_results}"))
        print("-" * 96)
        for offset, user in enumerate(users, start=1):
            user_name = clean(getattr(user, "user_name", ""))
            emails = extract_user_emails(user)
            print(f"{offset}. {user_name}" + (f" | {emails}" if emails else ""))
        print()

        prompt = "Enter a listed number, exact username, n=next page, p=previous page, q=cancel: "
        answer = input(prompt).strip()
        lowered = answer.lower()
        if lowered in {"q", "quit", "cancel"}:
            raise KeyboardInterrupt
        if lowered in {"n", "next"}:
            if end_index >= total_results:
                print("Already on the last page.")
            else:
                start_index += len(users)
            continue
        if lowered in {"p", "prev", "previous"}:
            start_index = max(1, start_index - page_size)
            continue
        if answer.isdigit():
            selected = int(answer)
            if 1 <= selected <= len(users):
                selected_user = users[selected - 1]
                return client.get_user(
                    user_id=user_id_from_resource(selected_user),
                    attribute_sets=["all"],
                    retry_strategy=custom_retry_strategy,
                ).data
        if answer:
            return answer
        print("Invalid selection.")


def choose_user_interactively(client: Any) -> Any:
    from rotator.identity_domain import find_user

    while True:
        answer = prompt_text("Username to reset, or type list to browse users")
        if clean(answer).lower() in {"list", "ls", "?", "help"}:
            selected = browse_users_interactively(client)
            if not isinstance(selected, str):
                return selected
            answer = selected
        if not clean(answer):
            continue
        try:
            return find_user(client, user_name=answer)
        except Exception as exc:
            print(f"User lookup failed: {format_exception_summary_for_cli(exc, step='resolve user')}")
            retry = prompt_text("Enter another username or type list to browse users", "list")
            if clean(retry).lower() in {"list", "ls", "?", "help"}:
                selected = browse_users_interactively(client)
                if not isinstance(selected, str):
                    return selected
                retry = selected
            if clean(retry):
                try:
                    return find_user(client, user_name=retry)
                except Exception as retry_exc:
                    print(f"User lookup failed: {format_exception_summary_for_cli(retry_exc, step='resolve user')}")


def cmd_interactive() -> int:
    if not sys.stdin.isatty():
        raise RuntimeError("Interactive mode requires a terminal. Use CLI arguments for non-interactive execution.")

    from rotator.auth import authenticate
    from rotator.identity_domain import identity_domain_client, list_domains_for_tenant, target_from_user, validate_user_for_rotation
    from rotator.passwords import PASSWORD_DEFAULT_LENGTH, generate_password, put_user_password

    print(yellow("OCI IAM Password Rotator - interactive mode"))
    print("=" * 96)
    auth = prompt_choice(
        "Authentication mode",
        [
            ("cs", "Cloud Shell", "delegation token from Cloud Shell"),
            ("ip", "Instance principal", "OCI instance principal signer"),
            ("cf", "Config file", "OCI config file and profile"),
        ],
    )
    config_file = DEFAULT_CONFIG_FILE
    profile = "DEFAULT"
    if auth == "cf":
        config_file = prompt_text("OCI config file", DEFAULT_CONFIG_FILE)
        profile = prompt_text("OCI config profile", "DEFAULT")

    progress = ProgressPrinter()
    progress.start("Authenticating", f"{auth}/{profile}")
    tenant = authenticate(auth, config_file, profile)
    progress.ok("Authenticating", f"({tenant.tenancy_name})")

    progress.start("List domains")
    domains = list_domains_for_tenant(tenant)
    progress.ok("List domains", f"({len(domains)})")
    domain = choose_domain_interactively(domains)

    progress.start("Create client")
    client = identity_domain_client(tenant, domain, 45)
    progress.ok("Create client")

    progress.start("Resolve user")
    user = choose_user_interactively(client)
    progress.ok("Resolve user", f"({clean(getattr(user, 'user_name', ''))})")

    progress.start("Validate user")
    validate_user_for_rotation(user)
    progress.ok("Validate user")

    target = target_from_user(tenant, domain, user)
    warn_if_config_self_password_reset(tenant, target)

    print("\n" + yellow("Target"))
    print("-" * 96)
    print(f"Domain   : {target.domain_name}")
    print(f"User     : {target.user_name}")
    print(f"User ID  : {short_id(target.user_id)}")
    print()
    print("Interactive mode does not use vault, state, lock, plan, JSONL, or CSV files.")
    print("The generated password will be displayed once on screen.")
    if not prompt_yes_reset():
        print("Cancelled.")
        return 1

    progress.start("Generate password", f"length={PASSWORD_DEFAULT_LENGTH}")
    password = generate_password(PASSWORD_DEFAULT_LENGTH)
    progress.ok("Generate password")

    progress.start("Reset password", "OCI")
    response = put_user_password(client, target.user_id, password)
    progress.ok("Reset password")
    request_id = getattr(response, "request_id", "") or getattr(response, "opc_request_id", "")

    print("\n" + bold_green("Password reset completed"))
    print("=" * 96)
    print(f"Domain        : {target.domain_name}")
    print(f"Username      : {target.user_name}")
    print(f"User ID       : {target.user_id}")
    if request_id:
        print(f"OPC request id: {request_id}")
    print(f"Password      : {bold_green(password)}")
    print("\n" + green("Store this password now. Interactive mode does not save it locally."))
    return 0


def build_single_target(args: argparse.Namespace, progress: ProgressPrinter | None = None) -> tuple[Any, Target]:
    if progress:
        progress.start("Authenticating", f"{args.auth}/{args.profile}")
    from rotator.auth import authenticate
    from rotator.identity_domain import (
        find_user,
        identity_domain_client,
        list_domains_for_tenant,
        select_domain,
        target_from_user,
        validate_user_for_rotation,
    )

    tenant = authenticate(args.auth, args.config_file, args.profile)
    if progress:
        progress.ok("Authenticating", f"({tenant.tenancy_name})")

    if progress:
        progress.start("List domains")
    domains = list_domains_for_tenant(tenant)
    if progress:
        progress.ok("List domains", f"({len(domains)})")

    if progress:
        progress.start("Select domain")
    domain = select_domain(domains, getattr(args, "domain_id", ""), getattr(args, "domain_name", ""))
    if progress:
        progress.ok("Select domain", f"({domain.get('displayName') or domain.get('id')})")

    if progress:
        progress.start("Create client")
    client = identity_domain_client(tenant, domain, args.request_timeout_seconds)
    if progress:
        progress.ok("Create client")

    if progress:
        progress.start("Resolve user")
    user = find_user(client, getattr(args, "user_id", ""), getattr(args, "user_name", ""))
    if progress:
        progress.ok("Resolve user", f"({clean(getattr(user, 'user_name', '')) or short_id(getattr(user, 'id', ''))})")

    if progress:
        progress.start("Validate user")
    validate_user_for_rotation(user)
    if progress:
        progress.ok("Validate user")
    target = target_from_user(tenant, domain, user)
    warn_if_config_self_password_reset(tenant, target)
    return client, target


def rotate_target(
    client: Any,
    target: Target,
    state_file: Path,
    vault_file: Path,
    public_key_file: Path,
    rotation_hours: int,
    password_length: int,
    apply: bool,
    force: bool,
    storage_preflight_done: bool = False,
    progress: ProgressPrinter | None = None,
) -> dict[str, Any]:
    from rotator.passwords import generate_password, put_user_password, target_key, target_metadata
    from rotator.storage import (
        load_state,
        prepare_storage_for_write,
        save_state_record,
        should_refuse_rotation,
        vault_set,
    )

    if progress:
        progress.start("Load state", str(state_file))
    state = load_state(state_file)
    if progress:
        progress.ok("Load state")

    if progress:
        progress.start("Rotation gate", f"{rotation_hours}h{' force' if force else ''}")
    key = target_key(target)
    current_record = (state.get("records") or {}).get(key)
    refusal = should_refuse_rotation(current_record, rotation_hours, force)
    if refusal:
        if progress:
            progress.skipped("Rotation gate", f"({refusal})")
        return {
            "status": "skipped",
            "rotated": False,
            "reason": refusal,
            "target": target,
            "metadata": current_record or {},
        }
    if progress:
        progress.ok("Rotation gate")

    if not apply:
        if progress:
            progress.skipped("Reset password", "(planning mode)")
        return {
            "status": "planned",
            "rotated": False,
            "target": target,
            "metadata": {
                "profile": target.profile,
                "domainName": target.domain_name,
                "domainUrl": target.domain_url,
                "userName": target.user_name,
                "userId": target.user_id,
                "vaultFile": str(vault_file),
                "publicKeyFile": str(public_key_file),
                "vaultMode": "public-key",
                "rotationHours": rotation_hours,
                "passwordLength": password_length,
                "targetKey": key,
            },
        }

    if not storage_preflight_done:
        if progress:
            progress.start("Preflight storage")
        prepare_storage_for_write(state_file, vault_file, public_key_file)
        if progress:
            progress.ok("Preflight storage")

    if progress:
        progress.start("Generate password", f"length={password_length}")
    password = generate_password(password_length)
    if progress:
        progress.ok("Generate password")
    metadata = target_metadata(
        target,
        rotation_hours=rotation_hours,
        password=password,
        vault_file=str(vault_file),
        public_key_file=str(public_key_file),
    )
    if progress:
        progress.start("Reset password", "OCI")
    response = put_user_password(client, target.user_id, password)
    if progress:
        progress.ok("Reset password")

    if progress:
        progress.start("Encrypt password", "public key")
    metadata = vault_set(vault_file, public_key_file, key, password, metadata)
    if progress:
        progress.ok("Encrypt password")

    if progress:
        progress.start("Save state", str(state_file))
    save_state_record(state_file, metadata)
    if progress:
        progress.ok("Save state")
    request_id = getattr(response, "request_id", "") or getattr(response, "opc_request_id", "")
    return {
        "status": "rotated",
        "rotated": True,
        "target": target,
        "metadata": metadata,
        "opcRequestId": request_id,
    }


def cmd_domains(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    progress.start("Authenticating", f"{args.auth}/{args.profile}")
    from rotator.auth import authenticate
    from rotator.identity_domain import list_domains_for_tenant

    tenant = authenticate(args.auth, args.config_file, args.profile)
    progress.ok("Authenticating", f"({tenant.tenancy_name})")
    progress.start("List domains")
    domains = list_domains_for_tenant(tenant)
    progress.ok("List domains", f"({len(domains)})")
    if args.json:
        print(json.dumps(domains, indent=2, sort_keys=True))
    else:
        print_rows(domains, ["displayName", "lifecycleState", "homeRegion", "compartmentPath", "id", "url"])
    return 0


def cmd_users(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    progress.start("Authenticating", f"{args.auth}/{args.profile}")
    from rotator.auth import authenticate
    from rotator.identity_domain import identity_domain_client, list_domain_users, list_domains_for_tenant, select_domain

    tenant = authenticate(args.auth, args.config_file, args.profile)
    progress.ok("Authenticating", f"({tenant.tenancy_name})")
    progress.start("List domains")
    domains = list_domains_for_tenant(tenant)
    progress.ok("List domains", f"({len(domains)})")
    progress.start("Select domain")
    domain = select_domain(domains, args.domain_id, args.domain_name)
    progress.ok("Select domain", f"({domain.get('displayName') or domain.get('id')})")
    progress.start("Create client")
    client = identity_domain_client(tenant, domain, args.request_timeout_seconds)
    progress.ok("Create client")
    progress.start("List users", f"limit={args.limit}")
    users = list_domain_users(client, query=args.query, limit=args.limit)
    progress.ok("List users", f"({len(users)})")
    if args.json:
        print(json.dumps(users, indent=2, sort_keys=True, default=str))
    else:
        print_rows(users, ["userName", "displayName", "active", "userType", "ocid", "id"])
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    try:
        state_file = expand_path(args.state_file)
        vault_file = expand_path(args.vault_file)
        public_key_file = expand_path(args.public_key)
        apply_change = args.apply and not args.dry_run
        progress.info("Mode", "apply" if apply_change else "planning")
        progress.info("Auth", f"{args.auth}/{args.profile}")
        progress.info("State file", state_file)
        progress.info("Vault file", vault_file)
        progress.info("Public key", public_key_file)
        from rotator.storage import prepare_storage_for_write

        if apply_change:
            progress.start("Preflight storage")
            prepare_storage_for_write(state_file, vault_file, public_key_file)
            progress.ok("Preflight storage")
        client, target = build_single_target(args, progress=progress)
        result = rotate_target(
            client=client,
            target=target,
            state_file=state_file,
            vault_file=vault_file,
            public_key_file=public_key_file,
            rotation_hours=args.rotation_hours,
            password_length=args.password_length,
            apply=apply_change,
            force=args.force,
            storage_preflight_done=apply_change,
            progress=progress,
        )
        metadata = result.get("metadata") or {}
        output = {
            "status": result["status"],
            "apply": apply_change,
            "profile": target.profile,
            "domainName": target.domain_name,
            "userName": target.user_name,
            "userId": target.user_id,
            "vaultFile": str(vault_file),
            "publicKeyFile": str(public_key_file),
            "rotatedAt": metadata.get("rotatedAt", ""),
            "nextRotationAt": metadata.get("nextRotationAt", ""),
            "opcRequestId": result.get("opcRequestId", ""),
            "reason": result.get("reason", ""),
        }
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0
    except Exception as exc:
        raise set_error_step(exc, progress.current_step or "rotate")


def cmd_get(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    state_file = expand_path(args.state_file)
    private_key_file = expand_path(args.private_key)
    progress.start("Load state", str(state_file))
    from rotator.storage import vault_get

    record = require_single_record(state_file, args)
    progress.ok("Load state", f"({record.get('userName') or record.get('userId')})")
    vault_file = expand_path(args.vault_file or record.get("vaultFile") or DEFAULT_VAULT_FILE)
    progress.start("Read vault", str(vault_file))
    password = vault_get(vault_file, private_key_file, record["targetKey"])
    progress.ok("Read vault")
    if args.json:
        print(json.dumps({"password": password, "metadata": record}, indent=2, sort_keys=True))
    else:
        print(password)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    state_file = expand_path(args.state_file)
    progress.start("Load state", str(state_file))
    from rotator.storage import load_state

    state = load_state(state_file)
    progress.ok("Load state")
    progress.start("Filter records")
    matches = select_state_records(state, args)
    progress.ok("Filter records", f"({len(matches)})")
    if args.json:
        print(json.dumps(matches, indent=2, sort_keys=True))
    else:
        print_rows(matches, ["profile", "domainName", "userName", "vaultMode", "rotatedAt", "nextRotationAt", "passwordLength"])
    return 0


def cmd_vault_dump(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    vault_file = expand_path(args.vault_file)
    private_key_file = expand_path(args.private_key)
    progress.start("Read vault", str(vault_file))
    from rotator.storage import vault_decrypted_records

    def display_domain(metadata: dict[str, Any], user: str, email: str) -> str:
        rejected = {clean(user), clean(email)}
        for key in ("domainName", "domainUrl", "domainId"):
            value = clean(metadata.get(key))
            if value and value not in rejected:
                return value
        return clean(metadata.get("domainName") or metadata.get("domainUrl") or metadata.get("domainId"))

    rows: list[dict[str, Any]] = []
    for record_key, record in sorted(vault_decrypted_records(vault_file, private_key_file).items()):
        if not isinstance(record, dict):
            continue
        metadata = record.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}
        user = clean(metadata.get("userName") or metadata.get("displayName") or metadata.get("userId"))
        email = clean(metadata.get("userEmail") or metadata.get("email") or metadata.get("primaryEmail"))
        rows.append(
            {
                "targetKey": record_key,
                "tenant": clean(metadata.get("tenancyName") or metadata.get("tenantName") or metadata.get("profile") or metadata.get("tenancyId")),
                "domain": display_domain(metadata, user, email),
                "user": user,
                "email": email,
                "password": str(record.get("password") or ""),
                "metadata": metadata,
            }
        )
    for row in rows:
        if not row["email"] and "@" in row["user"]:
            row["email"] = row["user"]
    progress.ok("Read vault", f"({len(rows)})")
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True, default=str))
    elif not rows:
        print("No rows.")
    else:
        for row in rows:
            print(green(f"Tenancy        : {row['tenant']}"))
            print(f"Identity domain: {row['domain']}")
            print(f"User Name      : {row['user']}")
            print(f"User Email     : {row['email']}")
            print(f"Password       : {row['password']}")
            print()
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    progress = ProgressPrinter()
    private_key_file = expand_path(args.private_key)
    public_key_file = expand_path(args.public_key)
    encrypt_private_key = args.encrypt_private_key
    if encrypt_private_key is None:
        if not sys.stdin.isatty():
            raise RuntimeError("keygen requires --encrypt_private_key or --no_encrypt_private_key in non-interactive mode")
        while True:
            answer = input("Encrypt private key with a passphrase? [Y/n]: ").strip().lower()
            if answer in {"", "y", "yes"}:
                encrypt_private_key = True
                break
            if answer in {"n", "no"}:
                encrypt_private_key = False
                break
            print("Please answer yes or no.")
    detail = "RSA-4096, encrypted private key" if encrypt_private_key else "RSA-4096, unencrypted private key"
    progress.start("Generate keypair", detail)
    from rotator.storage import generate_keypair

    result = generate_keypair(private_key_file, public_key_file, encrypt_private_key)
    progress.ok("Generate keypair")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Private key  : {result['privateKey']}")
        print(f"Public key   : {result['publicKey']}")
        print(f"Public key id: {result['publicKeyId']}")
    return 0


def _effective_apply(args: argparse.Namespace, target_plan: TargetPlan) -> bool:
    if args.dry_run:
        return False
    return bool(args.apply or target_plan.apply)


def _domain_display_name_from_url(domains: list[dict[str, str]], domain_url: str) -> str:
    from rotator.identity_domain import normalize_identity_domain_endpoint

    target_url = normalize_identity_domain_endpoint(domain_url)
    for domain in domains:
        for url_key in ("url", "homeRegionUrl"):
            candidate = clean(domain.get(url_key))
            if not candidate:
                continue
            try:
                if normalize_identity_domain_endpoint(candidate) == target_url:
                    return clean(domain.get("displayName"))
            except ValueError:
                continue
    return ""


def _print_result_table(rows: list[dict[str, Any]]) -> None:
    print("\nTarget results")
    print("=" * 120)
    print_rows(rows, ["tenant", "target", "user", "status", "rotatedAt", "nextRotationAt", "error"])


def cmd_run_plan(args: argparse.Namespace) -> int:
    started = utc_now()
    started_monotonic = time.perf_counter()
    timestamp = started.strftime("%Y-%m-%d_%H-%M-%S")
    plan_file = expand_path(args.plan_file)
    startup_progress = ProgressPrinter()
    startup_progress.start("Load plan", str(plan_file))
    from rotator.plan import load_rotation_plan

    plan = load_rotation_plan(plan_file, timestamp)
    startup_progress.ok("Load plan", f"({plan.target_count} targets)")
    lock_file = expand_path(args.lock_file) if args.lock_file else plan_file.with_suffix(plan_file.suffix + ".lock")
    effective_log_file = expand_path(args.log_file) if args.log_file else (plan.log_file or expand_path(DEFAULT_LOG_FILE))
    args.effective_log_file = str(effective_log_file)

    from rotator.auth import authenticate
    from rotator.errors import format_exception_detail
    from rotator.identity_domain import domain_from_url, identity_domain_client, list_domains_for_tenant, target_from_user, validate_user_for_rotation
    from rotator.reports import CsvReport
    from rotator.storage import prepare_storage_for_write

    print("OCI Identity Domain password rotator - plan mode")
    print("=" * 96)
    print(f"Plan file       : {plan.path}")
    print(f"Started at      : {iso_utc(started)}")
    print(f"Tenants         : {len(plan.tenants)}")
    print(f"Targets         : {plan.target_count}")
    print(f"Apply mode      : {'forced by --apply' if args.apply else 'per target apply:true only'}")
    print(f"Dry run         : {'yes' if args.dry_run else 'no'}")
    print(f"Lock file       : {lock_file}")
    print(f"JSONL log       : {effective_log_file}")
    if args.no_report:
        print("CSV report      : disabled")
    else:
        print(f"CSV report      : {plan.report_file}")
    print("=" * 96)

    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_handle = lock_file.open("w", encoding="utf-8")
    try:
        startup_progress.start("Acquire lock", str(lock_file))
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        startup_progress.ok("Acquire lock")
    except BlockingIOError:
        lock_handle.close()
        raise RuntimeError(f"another run appears to be active (lock: {lock_file})")

    summary = {"planned": 0, "rotated": 0, "skipped": 0, "failed": 0, "preflight": 0}
    result_rows: list[dict[str, Any]] = []
    report_context = nullcontext()
    if not args.no_report:
        report_context = CsvReport(plan.report_file)

    try:
        storage_targets: dict[tuple[str, str, str], tuple[Path, Path, Path]] = {}
        for tenant_plan in plan.tenants:
            for target_plan in tenant_plan.targets:
                if not _effective_apply(args, target_plan):
                    continue
                key = (str(target_plan.state_file), str(target_plan.vault_file), str(target_plan.public_key_file))
                storage_targets[key] = (target_plan.state_file, target_plan.vault_file, target_plan.public_key_file)

        if storage_targets:
            print("\nPreflight storage")
            print("-" * 96)
            for state_file, vault_file, public_key_file in storage_targets.values():
                print(f"  State file    : {state_file}")
                print(f"  Vault file    : {vault_file}")
                print(f"  Public key    : {public_key_file}")
                print("  Result        : start")
                prepare_storage_for_write(state_file, vault_file, public_key_file)
                summary["preflight"] += 1
                print("  Result        : OK")
        else:
            print("\nPreflight storage: skipped, no target is in apply mode")

        startup_progress.start("Open outputs", "CSV/JSONL")
        with report_context as csv_report:
            startup_progress.ok("Open outputs")
            for tenant_plan in plan.tenants:
                domain_name_lookup: list[dict[str, str]] | None = None
                print(f"\n[{tenant_plan.index}/{len(plan.tenants)}] Tenant: {tenant_plan.name}")
                print(f"  Auth           : {tenant_plan.auth}")
                print(f"  Config file    : {tenant_plan.config_file}")
                print(f"  Profile        : {tenant_plan.profile}")
                print(f"  Targets        : {len(tenant_plan.targets)}")
                try:
                    print("  Authenticating : start")
                    tenant = authenticate(tenant_plan.auth, str(tenant_plan.config_file), tenant_plan.profile)
                    print(f"  Authenticating : OK ({tenant.tenancy_name})")
                except Exception as exc:
                    summary_text = format_exception_summary_for_cli(exc, step="tenant authentication")
                    scim_lines = format_scim_lines_for_cli(exc, step="tenant authentication")
                    detail = format_exception_detail(
                        exc,
                        step="tenant authentication",
                        context={"Tenant": tenant_plan.name, "Auth": tenant_plan.auth, "Profile": tenant_plan.profile},
                    )
                    print(f"  ERROR          : {summary_text}")
                    for line in scim_lines:
                        print(f"                   {line}")
                    print(f"                   See log file for more details: {effective_log_file}")
                    summary["failed"] += len(tenant_plan.targets)
                    for target_plan in tenant_plan.targets:
                        row = _result_row(tenant_plan.name, target_plan, "failed", error=summary_text)
                        result_rows.append(row)
                        _write_outputs(csv_report, effective_log_file, row, None, detail)
                    if args.stop_on_error:
                        return 2
                    continue

                for target_plan in tenant_plan.targets:
                    apply_change = _effective_apply(args, target_plan)
                    force = bool(args.force or target_plan.force)
                    effective_domain_name = target_plan.domain_name
                    if not effective_domain_name:
                        if domain_name_lookup is None:
                            print("  Resolve domains : start")
                            try:
                                domain_name_lookup = list_domains_for_tenant(tenant)
                                print(f"  Resolve domains : OK ({len(domain_name_lookup)})")
                            except Exception as exc:
                                domain_name_lookup = []
                                print(f"  Resolve domains : WARNING ({format_exception_summary_for_cli(exc, step='resolve domain names')})")
                        effective_domain_name = _domain_display_name_from_url(domain_name_lookup, target_plan.domain_url)
                    print(f"  - [{target_plan.target_index}/{len(tenant_plan.targets)}] Target: {target_plan.label}")
                    if effective_domain_name:
                        print(f"    Domain name   : {effective_domain_name}")
                    print(f"    Domain URL    : {target_plan.domain_url}")
                    print(f"    User ID       : {short_id(target_plan.user_id)}")
                    print(f"    Apply         : {'yes' if apply_change else 'no'}")
                    print(f"    Vault file    : {target_plan.vault_file}")
                    print(f"    Public key    : {target_plan.public_key_file}")
                    print(f"    Rotation gate : {target_plan.rotation_hours}h{' (force)' if force else ''}")
                    current_step = "resolve user"
                    try:
                        domain = domain_from_url(target_plan.domain_url, label=effective_domain_name)
                        print("    Create client : start")
                        client = identity_domain_client(tenant, domain, tenant_plan.request_timeout_seconds)
                        print("    Create client : OK")
                        print("    Resolve user  : start")
                        user = client.get_user(user_id=target_plan.user_id, attribute_sets=["all"]).data
                        validate_user_for_rotation(user)
                        target = target_from_user(tenant, domain, user, effective_domain_name)
                        warn_if_config_self_password_reset(tenant, target, prefix="    ")
                        print(f"    Resolve user  : OK ({target.user_name or target.user_id})")

                        current_step = "rotate password" if apply_change else "plan password rotation"
                        print("    Rotate        : start")
                        target_progress = ProgressPrinter(indent="    ", width=14)
                        result = rotate_target(
                            client=client,
                            target=target,
                            state_file=target_plan.state_file,
                            vault_file=target_plan.vault_file,
                            public_key_file=target_plan.public_key_file,
                            rotation_hours=target_plan.rotation_hours,
                            password_length=target_plan.password_length,
                            apply=apply_change,
                            force=force,
                            storage_preflight_done=apply_change,
                            progress=target_progress,
                        )
                        status = result["status"]
                        summary["rotated" if status == "rotated" else status] += 1
                        metadata = result.get("metadata") or {}
                        error = result.get("reason", "")
                        if status == "rotated":
                            print("    Rotate        : OK")
                            print(f"    Rotated at    : {metadata.get('rotatedAt')}")
                            print(f"    Next rotation : {metadata.get('nextRotationAt')}")
                        elif status == "planned":
                            print("    Rotate        : PLANNED, no OCI change and no secret stored")
                        else:
                            print(f"    Rotate        : SKIPPED ({error})")
                        row = _result_row(tenant_plan.name, target_plan, status, target=target, metadata=metadata, error=error)
                        result_rows.append(row)
                        current_step = "write outputs"
                        print("    Write outputs : start")
                        _write_outputs(csv_report, effective_log_file, row, metadata, error, result.get("opcRequestId", ""))
                        print("    Write outputs : OK")
                    except Exception as exc:
                        summary["failed"] += 1
                        summary_text = format_exception_summary_for_cli(exc, step=current_step)
                        scim_lines = format_scim_lines_for_cli(exc, step=current_step)
                        detail = format_exception_detail(
                            exc,
                            step=current_step,
                            context={
                                "Tenant": tenant_plan.name,
                                "Target": target_plan.label,
                                "Domain URL": target_plan.domain_url,
                                "User ID": short_id(target_plan.user_id),
                            },
                        )
                        print(f"    ERROR         : {summary_text}")
                        for line in scim_lines:
                            print(f"                    {line}")
                        print(f"                    See log file for more details: {effective_log_file}")
                        row = _result_row(tenant_plan.name, target_plan, "failed", error=summary_text)
                        result_rows.append(row)
                        _write_outputs(csv_report, effective_log_file, row, None, detail)
                        if args.stop_on_error:
                            print("\nStop on error enabled; aborting plan.")
                            return 2

        _print_result_table(result_rows)
        print("\nSummary")
        print("=" * 96)
        print(f"Planned         : {summary['planned']}")
        print(f"Rotated         : {summary['rotated']}")
        print(f"Skipped         : {summary['skipped']}")
        print(f"Failed          : {summary['failed']}")
        print(f"Storage checks  : {summary['preflight']}")
        print(f"Finished at     : {iso_utc(utc_now())}")
        print(f"Execution time  : {format_duration(time.perf_counter() - started_monotonic)}")
        return 2 if summary["failed"] else 0
    finally:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        lock_handle.close()


def _result_row(
    tenant_name: str,
    target_plan: TargetPlan,
    status: str,
    target: Target | None = None,
    metadata: dict[str, Any] | None = None,
    error: str = "",
) -> dict[str, Any]:
    metadata = metadata or {}
    return {
        "tenant": tenant_name,
        "target": target_plan.label,
        "user": metadata.get("userName") or getattr(target, "user_name", "") or short_id(target_plan.user_id),
        "status": status,
        "rotatedAt": metadata.get("rotatedAt", ""),
        "nextRotationAt": metadata.get("nextRotationAt", ""),
        "error": error.splitlines()[0] if error else "",
        "metadata": metadata,
        "target_obj": target,
        "target_plan": target_plan,
    }


def _write_outputs(
    csv_report: CsvReport | None,
    log_file: Path | None,
    row: dict[str, Any],
    metadata: dict[str, Any] | None,
    error: str = "",
    opc_request_id: str = "",
) -> None:
    from rotator.reports import report_row

    now = iso_utc(utc_now())
    target_plan: TargetPlan = row["target_plan"]
    target = row.get("target_obj")
    event = {
        "time": now,
        "tenant": row["tenant"],
        "label": row["target"],
        "status": row["status"],
        "metadata": metadata or {},
        "error": error,
        "opcRequestId": opc_request_id,
    }
    write_plan_log(log_file, event)
    if csv_report:
        csv_report.write_row(
            report_row(
                time=now,
                tenant=row["tenant"],
                status=row["status"],
                target=target,
                metadata=metadata or {},
                state_file=str(target_plan.state_file),
                vault_file=str(target_plan.vault_file),
                public_key_file=str(target_plan.public_key_file),
                opc_request_id=opc_request_id,
                error=error,
            )
        )


def add_common_args(parser: argparse.ArgumentParser, suppress_defaults: bool = False) -> None:
    default_auth: Any = argparse.SUPPRESS if suppress_defaults else "cf"
    default_config_file: Any = argparse.SUPPRESS if suppress_defaults else DEFAULT_CONFIG_FILE
    default_profile: Any = argparse.SUPPRESS if suppress_defaults else "DEFAULT"
    default_timeout: Any = argparse.SUPPRESS if suppress_defaults else 45
    default_json: Any = argparse.SUPPRESS if suppress_defaults else False
    default_log_file: Any = argparse.SUPPRESS if suppress_defaults else DEFAULT_LOG_FILE
    parser.add_argument("--auth", type=normalize_auth, choices=AUTH_CHOICES, default=default_auth)
    parser.add_argument("--config-file", "--config_file", dest="config_file", default=default_config_file)
    parser.add_argument("--profile", default=default_profile)
    parser.add_argument("--request-timeout-seconds", "--request_timeout_seconds", dest="request_timeout_seconds", type=int, default=default_timeout)
    parser.add_argument("--log-file", "--log_file", dest="log_file", default=default_log_file)
    parser.add_argument("--json", action="store_true", default=default_json)


def add_domain_selector(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--domain-id", "--domain_id", dest="domain_id")
    group.add_argument("--domain-name", "--domain_name", dest="domain_name")


def add_user_selector(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--user-id", "--user_id", dest="user_id")
    group.add_argument("--user-name", "--user_name", dest="user_name")


def add_state_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state-file", "--state_file", dest="state_file", default=DEFAULT_STATE_FILE)


def add_vault_write_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vault-file", "--vault_file", dest="vault_file", default=DEFAULT_VAULT_FILE)
    parser.add_argument("--public-key", "--public_key", dest="public_key", default=DEFAULT_PUBLIC_KEY_FILE)


def add_vault_read_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vault-file", "--vault_file", dest="vault_file", default=DEFAULT_VAULT_FILE)
    parser.add_argument("--private-key", "--private_key", dest="private_key", required=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Rotate and locally store an OCI Identity Domain local user's password.",
        epilog=HELP_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_common_args(parser)
    subparsers = parser.add_subparsers(dest="command", required=True)

    domains = subparsers.add_parser("domains", help="List visible identity domains.")
    add_common_args(domains, suppress_defaults=True)
    domains.set_defaults(func=cmd_domains)

    users = subparsers.add_parser("users", help="List or search local domain users.")
    add_common_args(users, suppress_defaults=True)
    add_domain_selector(users)
    users.add_argument("--query", default="", help="Optional userName contains filter.")
    users.add_argument("--limit", type=int, default=100)
    users.set_defaults(func=cmd_users)

    rotate = subparsers.add_parser("rotate", help="Rotate a user's password and store it locally.")
    add_common_args(rotate, suppress_defaults=True)
    add_domain_selector(rotate)
    add_user_selector(rotate)
    add_state_arg(rotate)
    add_vault_write_args(rotate)
    rotate.add_argument("--rotation-hours", "--rotation_hours", dest="rotation_hours", type=int, default=DEFAULT_ROTATION_HOURS)
    rotate.add_argument("--password-length", "--password_length", dest="password_length", type=int, default=PASSWORD_DEFAULT_LENGTH)
    rotate.add_argument("--apply", action="store_true", help="Apply the password change. Without this flag, rotate only plans.")
    rotate.add_argument("--force", action="store_true")
    rotate.add_argument("--dry-run", "--dry_run", dest="dry_run", action="store_true")
    rotate.set_defaults(func=cmd_rotate)

    get = subparsers.add_parser("get", help="Read the current local password for a target.")
    add_common_args(get, suppress_defaults=True)
    add_domain_selector(get)
    add_user_selector(get)
    add_state_arg(get)
    add_vault_read_args(get)
    get.set_defaults(func=cmd_get)

    status = subparsers.add_parser("status", help="Show local rotation metadata.")
    add_common_args(status, suppress_defaults=True)
    status.add_argument("--domain-id", "--domain_id", dest="domain_id")
    status.add_argument("--domain-name", "--domain_name", dest="domain_name")
    status.add_argument("--user-id", "--user_id", dest="user_id")
    status.add_argument("--user-name", "--user_name", dest="user_name")
    add_state_arg(status)
    status.set_defaults(func=cmd_status)

    vault_dump = subparsers.add_parser("vault-dump", help="Display every password stored in the encrypted file vault.")
    add_vault_read_args(vault_dump)
    vault_dump.add_argument("--log-file", "--log_file", dest="log_file", default=DEFAULT_LOG_FILE)
    vault_dump.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    vault_dump.set_defaults(func=cmd_vault_dump)

    keygen = subparsers.add_parser("keygen", help="Generate an RSA key pair for the public-key vault.")
    keygen.add_argument("--private-key", "--private_key", dest="private_key", default=DEFAULT_PRIVATE_KEY_FILE)
    keygen.add_argument("--public-key", "--public_key", dest="public_key", default=DEFAULT_PUBLIC_KEY_FILE)
    key_encryption = keygen.add_mutually_exclusive_group()
    key_encryption.add_argument("--encrypt-private-key", "--encrypt_private_key", dest="encrypt_private_key", action="store_true")
    key_encryption.add_argument("--no-encrypt-private-key", "--no_encrypt_private_key", dest="encrypt_private_key", action="store_false")
    keygen.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    keygen.set_defaults(func=cmd_keygen, encrypt_private_key=None)

    run_plan = subparsers.add_parser("run-plan", help="Run rotations from a multi-tenant JSON plan.")
    run_plan.add_argument("--plan-file", "--plan_file", dest="plan_file", required=True)
    run_plan.add_argument("--lock-file", "--lock_file", dest="lock_file", default="")
    run_plan.add_argument("--log-file", "--log_file", dest="log_file", default="")
    run_plan.add_argument("--apply", action="store_true", help="Apply all plan targets regardless of per-target apply:false.")
    run_plan.add_argument("--force", action="store_true")
    run_plan.add_argument("--dry-run", "--dry_run", dest="dry_run", action="store_true")
    run_plan.add_argument("--stop-on-error", "--stop_on_error", dest="stop_on_error", action="store_true")
    run_plan.add_argument("--no-report", "--no_report", dest="no_report", action="store_true")
    run_plan.set_defaults(func=cmd_run_plan)

    return parser


def main() -> int:
    configure_output_buffering()
    if len(sys.argv) == 1:
        try:
            return cmd_interactive()
        except KeyboardInterrupt:
            print("\nCancelled.", file=sys.stderr, flush=True)
            return 130
        except Exception as exc:
            step = getattr(exc, "rotator_step", "") or ProgressPrinter.last_step or "interactive"
            summary = format_exception_summary_for_cli(exc, step=step)
            scim_lines = format_scim_lines_for_cli(exc, step=step)
            print_cli_error(summary, extra_lines=scim_lines)
            return 2

    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        step = getattr(exc, "rotator_step", "") or ProgressPrinter.last_step or getattr(args, "command", "")
        summary = format_exception_summary_for_cli(exc, step=step)
        scim_lines = format_scim_lines_for_cli(exc, step=step)
        detail = format_exception_detail_for_log(exc, step=step)
        log_file = write_error_log(args, exc, step, summary, detail)
        print_cli_error(summary, log_file, extra_lines=scim_lines)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
