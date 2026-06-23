from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse

import oci

from .auth import TenantContext, custom_retry_strategy
from .common import clean, same_text, scim_quote
from .errors import short_error


CAPABILITIES_PREFIX = "urn_ietf_params_scim_schemas_oracle_idcs_extension_capabilities_user"
USER_PROFILE_EXTENSION = "urn_ietf_params_scim_schemas_oracle_idcs_extension_user_user"


@dataclass(frozen=True)
class Target:
    profile: str
    tenancy_id: str
    tenancy_name: str
    domain_id: str
    domain_name: str
    domain_url: str
    user_id: str
    user_name: str
    user_email: str
    display_name: str

    @property
    def key_source(self) -> list[str]:
        return [self.profile, self.tenancy_id, self.domain_id, self.user_id]


def safe_getattr(obj: Any, attr_path: str, default: Any = None) -> Any:
    try:
        for attr in attr_path.split("."):
            obj = getattr(obj, attr)
            if obj is None:
                return default
        return obj
    except AttributeError:
        return default


def normalize_identity_domain_endpoint(endpoint: str) -> str:
    text = clean(endpoint)
    if not text:
        raise ValueError("domain_url is required")
    if "://" not in text:
        text = f"https://{text}"
    parsed = urlparse(text)
    if parsed.scheme.lower() != "https":
        raise ValueError("domain_url must use https://")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("domain_url must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("domain_url must not include username or password")
    if any(char.isspace() for char in parsed.netloc):
        raise ValueError("domain_url hostname must not contain spaces")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError(f"domain_url has an invalid port: {exc}") from exc
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("domain_url must be the Identity Domain root URL only, without path/query/fragment")
    return f"{parsed.scheme.lower()}://{parsed.netloc.rstrip('/')}"


def domain_from_url(domain_url: str, label: str = "") -> dict[str, str]:
    url = normalize_identity_domain_endpoint(domain_url)
    name = clean(label) or url
    return {
        "id": url,
        "displayName": name,
        "url": url,
        "homeRegionUrl": url,
        "homeRegion": "",
        "type": "provided_endpoint",
        "licenseType": "",
        "compartmentId": "",
        "compartmentName": "provided_endpoint",
        "compartmentPath": "provided_endpoint",
        "lifecycleState": "",
    }


def identity_domain_client(tenant: TenantContext, domain: dict[str, str], timeout_seconds: int) -> Any:
    endpoint = normalize_identity_domain_endpoint(domain.get("url") or domain.get("homeRegionUrl") or "")
    return oci.identity_domains.IdentityDomainsClient(
        tenant.config,
        service_endpoint=endpoint,
        signer=tenant.signer,
        timeout=(10, max(5, timeout_seconds)),
    )


def user_id_from_resource(user: Any) -> str:
    return clean(getattr(user, "ocid", "") or getattr(user, "id", ""))


def user_emails_from_resource(user: Any) -> str:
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


def user_to_dict(user: Any) -> dict[str, Any]:
    meta = getattr(user, "meta", None)
    return {
        "id": clean(getattr(user, "id", "")),
        "ocid": clean(getattr(user, "ocid", "")),
        "userName": clean(getattr(user, "user_name", "")),
        "displayName": clean(getattr(user, "display_name", "")),
        "active": getattr(user, "active", None),
        "userType": clean(getattr(user, "user_type", "")),
        "created": clean(getattr(meta, "created", "") if meta else ""),
        "lastModified": clean(getattr(meta, "last_modified", "") if meta else ""),
    }


def list_domain_users(client: Any, query: str = "", limit: int = 100) -> list[dict[str, Any]]:
    start_index = 1
    page_size = min(1000, max(1, limit))
    rows: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "count": page_size,
        "attributes": "id,ocid,userName,displayName,active,userType,meta",
        "attribute_sets": ["all"],
        "sort_by": "userName",
        "sort_order": "ASCENDING",
        "retry_strategy": custom_retry_strategy,
    }
    if query:
        kwargs["filter"] = f'userName co "{scim_quote(query)}"'
    while True:
        kwargs["start_index"] = start_index
        response = client.list_users(**kwargs)
        data = response.data
        users = list(getattr(data, "resources", []) or [])
        for user in users:
            rows.append(user_to_dict(user))
            if len(rows) >= limit:
                return rows
        total = int(getattr(data, "total_results", 0) or 0)
        if not users or start_index + len(users) > total:
            break
        start_index += len(users)
    return rows


def find_user(client: Any, user_id: str = "", user_name: str = "") -> Any:
    if clean(user_id):
        return client.get_user(user_id=clean(user_id), attribute_sets=["all"], retry_strategy=custom_retry_strategy).data
    if not clean(user_name):
        raise ValueError("provide --user-id or --user-name")
    response = client.list_users(
        filter=f'userName eq "{scim_quote(user_name)}"',
        count=10,
        attribute_sets=["all"],
        retry_strategy=custom_retry_strategy,
    )
    users = list(getattr(response.data, "resources", []) or [])
    matches = [user for user in users if same_text(clean(getattr(user, "user_name", "")), user_name)]
    if not matches:
        raise ValueError(f"user not found in domain: {user_name}")
    if len(matches) > 1:
        labels = ", ".join(f"{getattr(user, 'user_name', '')} ({user_id_from_resource(user)})" for user in matches)
        raise ValueError(f"ambiguous user selection: {labels}")
    return client.get_user(user_id=user_id_from_resource(matches[0]), attribute_sets=["all"], retry_strategy=custom_retry_strategy).data


def local_password_enabled(user: Any) -> bool:
    return bool(safe_getattr(user, f"{CAPABILITIES_PREFIX}.can_use_console_password", False))


def federated_user(user: Any) -> bool:
    return bool(safe_getattr(user, f"{USER_PROFILE_EXTENSION}.is_federated_user", False))


def validate_user_for_rotation(user: Any) -> None:
    user_name = clean(getattr(user, "user_name", "")) or user_id_from_resource(user)
    if getattr(user, "active", None) is not True:
        raise ValueError(f"user is not active: {user_name}")
    # Federated users can still have a local password in OCI Identity Domains.
    # Keep this guard disabled while validating local-password rotation behavior.
    # if federated_user(user):
    #     raise ValueError(f"user is federated, only local OCI users are supported: {user_name}")
    if not local_password_enabled(user):
        raise ValueError(f"local password capability is disabled for user: {user_name}")


def target_from_user(
    tenant: TenantContext,
    domain: dict[str, str],
    user: Any,
    domain_name: str = "",
) -> Target:
    user_id = user_id_from_resource(user)
    if not user_id:
        raise ValueError("user OCID/id not found")
    domain_url = normalize_identity_domain_endpoint(domain.get("url") or domain.get("homeRegionUrl") or "")
    domain_id = clean(getattr(user, "domain_ocid", "")) or clean(domain.get("id")) or domain_url
    return Target(
        profile=tenant.profile,
        tenancy_id=tenant.tenancy_id,
        tenancy_name=tenant.tenancy_name,
        domain_id=domain_id,
        domain_name=clean(domain_name or domain.get("displayName") or domain_url),
        domain_url=domain_url,
        user_id=user_id,
        user_name=clean(getattr(user, "user_name", "")),
        user_email=user_emails_from_resource(user),
        display_name=clean(getattr(user, "display_name", "")),
    )


def build_identity_client(tenant: TenantContext) -> Any:
    return oci.identity.IdentityClient(tenant.config, signer=tenant.signer, retry_strategy=custom_retry_strategy)


def _compartment_row(compartment: Any) -> dict[str, str]:
    return {
        "id": clean(getattr(compartment, "id", "")),
        "name": clean(getattr(compartment, "name", "")),
        "path": clean(getattr(compartment, "name", "")),
    }


def list_accessible_compartments(identity_client: Any, tenancy_id: str) -> list[dict[str, str]]:
    rows = [{"id": tenancy_id, "name": "root", "path": "root"}]
    try:
        response = oci.pagination.list_call_get_all_results(
            identity_client.list_compartments,
            tenancy_id,
            compartment_id_in_subtree=True,
            access_level="ACCESSIBLE",
            retry_strategy=custom_retry_strategy,
        )
    except TypeError:
        response = oci.pagination.list_call_get_all_results(
            identity_client.list_compartments,
            tenancy_id,
            retry_strategy=custom_retry_strategy,
        )
    for compartment in response.data:
        if clean(getattr(compartment, "lifecycle_state", "")) != "ACTIVE":
            continue
        rows.append(_compartment_row(compartment))
    return rows


def domain_to_dict(domain: Any, compartment: dict[str, str]) -> dict[str, str]:
    return {
        "id": clean(getattr(domain, "id", "") or getattr(domain, "ocid", "")),
        "displayName": clean(getattr(domain, "display_name", "")),
        "url": clean(getattr(domain, "url", "")),
        "homeRegionUrl": clean(getattr(domain, "home_region_url", "")),
        "homeRegion": clean(getattr(domain, "home_region", "")),
        "type": clean(getattr(domain, "type", "")),
        "licenseType": clean(getattr(domain, "license_type", "")),
        "compartmentId": clean(compartment.get("id", "")),
        "compartmentName": clean(compartment.get("name", "")),
        "compartmentPath": clean(compartment.get("path", "")),
        "lifecycleState": clean(getattr(domain, "lifecycle_state", "")),
    }


def list_domains_for_tenant(tenant: TenantContext) -> list[dict[str, str]]:
    identity_client = build_identity_client(tenant)
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for compartment in list_accessible_compartments(identity_client, tenant.tenancy_id):
        try:
            response = oci.pagination.list_call_get_all_results(
                identity_client.list_domains,
                compartment["id"],
                retry_strategy=custom_retry_strategy,
            )
        except Exception as exc:
            print(f"Warning: domain list failed in {compartment.get('path')}: {short_error(exc)}")
            continue
        for domain in response.data:
            row = domain_to_dict(domain, compartment)
            key = row["id"] or row["url"] or row["displayName"]
            if key and key not in seen:
                seen.add(key)
                rows.append(row)
    rows.sort(key=lambda item: (item.get("displayName", ""), item.get("id", "")))
    return rows


def select_domain(domains: list[dict[str, str]], domain_id: str = "", domain_name: str = "") -> dict[str, str]:
    if not clean(domain_id) and not clean(domain_name):
        raise ValueError("provide --domain-id or --domain-name")
    matches: list[dict[str, str]] = []
    for domain in domains:
        if domain_id and domain_id in {domain.get("id"), domain.get("ocid")}:
            matches.append(domain)
        elif domain_name and same_text(domain.get("displayName", ""), domain_name):
            matches.append(domain)
    if not matches:
        raise ValueError(f"identity domain not found: {domain_id or domain_name}")
    if len(matches) > 1:
        names = ", ".join(f"{item.get('displayName')} ({item.get('id')})" for item in matches)
        raise ValueError(f"ambiguous domain selection: {names}")
    endpoint = matches[0].get("url") or matches[0].get("homeRegionUrl")
    if not endpoint:
        raise ValueError("missing identity domain endpoint")
    return matches[0]


def endpoint_domain(domain_url: str, label: str = "") -> SimpleNamespace:
    normalized = normalize_identity_domain_endpoint(domain_url)
    return SimpleNamespace(id=normalized, display_name=clean(label) or normalized, url=normalized)
