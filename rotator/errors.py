from __future__ import annotations

import re
from typing import Any

import oci

from .common import clean


MAX_ERROR_LENGTH = 1000


def compact_text(value: Any, max_length: int = MAX_ERROR_LENGTH) -> str:
    text = " ".join(str(value).replace("\n", " ").split())
    if len(text) <= max_length:
        return text
    return text[: max_length - 3].rstrip() + "..."


def _exception_attr(exc: Exception, *names: str) -> Any:
    for name in names:
        value = getattr(exc, name, None)
        if value not in (None, ""):
            return value
    return None


def _exception_payload(exc: Exception) -> dict[str, Any]:
    if exc.args and isinstance(exc.args[0], dict):
        return exc.args[0]
    return {}


def _payload_value(exc: Exception, *names: str) -> Any:
    payload = _exception_payload(exc)
    for name in names:
        value = payload.get(name)
        if value not in (None, ""):
            return value
    return None


def _header_value(headers: Any, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == target:
                return clean(value)
    return ""


def request_endpoint_from_text(text: str) -> str:
    marker = "Request Endpoint:"
    if marker not in text:
        return ""
    return text.split(marker, 1)[1].split(" See ", 1)[0].strip()


def request_host_from_text(text: str) -> str:
    endpoint = request_endpoint_from_text(text) or text
    match = re.search(r"https?://([^/\s]+)", endpoint)
    return match.group(1) if match else ""


def request_error_hint(text: str) -> str:
    lowered = text.lower()
    host = request_host_from_text(text)
    target = f" '{host}'" if host else ""
    if "nameresolutionerror" in lowered or "failed to resolve" in lowered or "name or service not known" in lowered:
        return f"Connection error: DNS resolution failed for endpoint{target}. Check domain_url/host."
    if "connecttimeout" in lowered or "readtimeout" in lowered or "timed out" in lowered:
        return f"Connection error: request timed out for endpoint{target}. Check network/proxy and domain_url."
    if "sslerror" in lowered or "certificate" in lowered:
        return f"TLS error: unable to validate endpoint{target}. Check certificate/proxy."
    if "connection refused" in lowered:
        return f"Connection error: connection refused by endpoint{target}."
    if "max retries exceeded" in lowered or "connectionerror" in lowered:
        return f"Connection error: unable to reach endpoint{target} after retries. Check URL, DNS, network and proxy."
    return ""


def _oci_error_hint(exc: Exception, step: str) -> list[str]:
    status = _exception_attr(exc, "status")
    try:
        status_int = int(status)
    except (TypeError, ValueError):
        status_int = 0
    operation = clean(_exception_attr(exc, "operation_name", "operation") or "")
    step_text = step.lower()
    message_id = clean(_payload_value(exc, "messageId") or "")
    extension_error = _payload_value(exc, "urn:ietf:params:scim:api:oracle:idcs:extension:messages:_error")
    if isinstance(extension_error, dict):
        message_id = clean(extension_error.get("messageId") or message_id)

    hints: list[str] = []
    if status_int == 401:
        hints.append("401 = request not authorized by the called service.")
        if message_id.endswith("accessDenied"):
            hints.append("The SCIM accessDenied message confirms an Identity Domain authorization denial.")
        if "rotate" in step_text or "password" in step_text or "put_user_password" in operation.lower():
            hints.append(
                "User lookup succeeded before this step; the rejection is therefore likely on "
                "the password-change operation."
            )
            hints.append(
                "Check: Identity Domain privileges for the principal/API key, domain admin role, "
                "related OCI policy, exact domain_url, and local password capability on the target user."
            )
        else:
            hints.append(
                "Check: auth mode, config/profile, API key or principal, instance clock, "
                "tenancy/user OCID, and called endpoint."
            )
    elif status_int == 403:
        hints.append("403 = authentication accepted, but privileges are insufficient for this operation.")
        hints.append("Check: OCI IAM policies and role/admin privileges in the target Identity Domain.")
    elif status_int == 404:
        hints.append("404 = resource not found on this endpoint.")
        hints.append("Check: domain_url, user_id, target domain, and tenant/profile used.")
    elif status_int == 409:
        hints.append("409 = service-side conflict.")
        hints.append("Check: user state, password constraints, or concurrent operation.")
    elif status_int >= 500:
        hints.append("5xx error = OCI service-side error or temporary unavailability.")
        hints.append("Use the opc-request-id in OCI Console/Support if the error persists.")
    return hints


def _scim_message_id(exc: Exception) -> str:
    message_id = clean(_payload_value(exc, "messageId") or "")
    extension_error = _payload_value(exc, "urn:ietf:params:scim:api:oracle:idcs:extension:messages:_error")
    if isinstance(extension_error, dict):
        message_id = clean(extension_error.get("messageId") or message_id)
    return message_id


def _is_user_action_error(exc: Exception, step: str) -> bool:
    operation = clean(_exception_attr(exc, "operation_name", "operation") or "").lower()
    step_text = step.lower()
    return any(
        marker in f"{step_text} {operation}"
        for marker in (
            "user",
            "password",
            "resolve user",
            "validate user",
            "rotate password",
            "reset password",
            "put_user_password",
            "get_user",
            "list_users",
        )
    )


def scim_error_lines(exc: Exception, step: str = "") -> list[str]:
    if not isinstance(exc, oci.exceptions.ServiceError) or not _is_user_action_error(exc, step):
        return []
    message = _scim_message_id(exc) or clean(_payload_value(exc, "message") or _exception_attr(exc, "message"))
    detail = clean(_payload_value(exc, "detail"))
    lines: list[str] = []
    if message:
        lines.append(f"SCIM message: {compact_text(message, max_length=500)}")
    if detail:
        lines.append(f"SCIM detail : {compact_text(detail, max_length=700)}")
    return lines


def format_exception_detail(
    exc: Exception,
    step: str = "",
    context: dict[str, Any] | None = None,
) -> str:
    if isinstance(exc, oci.exceptions.ServiceError):
        headers = getattr(exc, "headers", None) or {}
        extension_error = _payload_value(exc, "urn:ietf:params:scim:api:oracle:idcs:extension:messages:_error")
        scim_message_id = ""
        if isinstance(extension_error, dict):
            scim_message_id = clean(extension_error.get("messageId"))
        schemas = _payload_value(exc, "schemas")
        if isinstance(schemas, list):
            schemas = ", ".join(clean(item) for item in schemas)

        def add_section(lines: list[str], title: str, fields: list[tuple[str, Any, int]]) -> None:
            section: list[str] = []
            for key, value, max_length in fields:
                text = clean(value)
                if text:
                    section.append(f"- {key}: {compact_text(text, max_length=max_length)}")
            if section:
                lines.append(f"{title}:")
                lines.extend(section)

        lines = ["OCI ServiceError"]
        if context:
            add_section(lines, "Context", [(key, value, 500) for key, value in context.items()])
        add_section(
            lines,
            "Summary",
            [
                ("Step", step, 200),
                ("Type", type(exc).__name__, 200),
                ("HTTP status", _exception_attr(exc, "status"), 80),
                ("OCI code", _exception_attr(exc, "code"), 120),
                ("Message", _exception_attr(exc, "message"), 500),
                ("SCIM detail", _payload_value(exc, "detail"), 500),
                ("SCIM message id", scim_message_id or _payload_value(exc, "messageId"), 300),
            ],
        )
        add_section(
            lines,
            "OCI operation",
            [
                ("Target service", _exception_attr(exc, "target_service", "service_name"), 200),
                ("Operation", _exception_attr(exc, "operation_name", "operation"), 200),
                ("Endpoint", _exception_attr(exc, "request_endpoint", "endpoint"), 1200),
                ("Timestamp", _exception_attr(exc, "timestamp"), 200),
                (
                    "OPC request id",
                    _exception_attr(exc, "opc_request_id", "request_id")
                    or _header_value(headers, "opc-request-id"),
                    300,
                ),
            ],
        )
        add_section(
            lines,
            "Protocol details",
            [
                ("SCIM schemas", schemas, 800),
                ("WWW-Authenticate", _header_value(headers, "www-authenticate"), 500),
                ("API reference", _payload_value(exc, "api_reference_link"), 500),
                ("Troubleshooting", _payload_value(exc, "troubleshooting_tips"), 900),
            ],
        )
        hints = _oci_error_hint(exc, step)
        if hints:
            lines.append("Diagnostic:")
            lines.extend(f"- {hint}" for hint in hints)
        raw = clean(str(exc))
        if raw:
            lines.append("Raw error:")
            lines.append(f"- {compact_text(raw, max_length=1200)}")
        return "\n".join(lines)

    if isinstance(exc, oci.exceptions.RequestException):
        text = compact_text(exc, max_length=2000)
        hint = request_error_hint(text)
        if hint:
            return f"{hint}\nRaw error: {text}"
        return f"OCI RequestException: {text}"

    return f"{type(exc).__name__}: {exc}"


def short_error(exc: Exception) -> str:
    if isinstance(exc, oci.exceptions.ServiceError):
        message = f"{exc.status} {exc.code}: {exc.message}".replace("\n", " ")
        request_id = getattr(exc, "request_id", None)
        return compact_text(f"{message} | opc-request-id: {request_id}" if request_id else message)
    if isinstance(exc, oci.exceptions.RequestException):
        text = compact_text(exc, max_length=1000)
        return request_error_hint(text) or compact_text(f"RequestException: {text}")
    return compact_text(f"{type(exc).__name__}: {exc}")


def print_indented_error(prefix: str, detail: str, indent: int) -> None:
    lines = detail.splitlines() or ["Unknown error"]
    print(f"{prefix}{lines[0]}")
    padding = " " * indent
    for line in lines[1:]:
        print(f"{padding}{line}")
