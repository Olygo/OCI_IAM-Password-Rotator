from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import oci

from .common import clean, expand_path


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


custom_retry_strategy = oci.retry.RetryStrategyBuilder(
    max_attempts_check=True,
    max_attempts=3,
    total_elapsed_time_check=True,
    total_elapsed_time_seconds=20,
    retry_max_wait_between_calls_seconds=5,
    retry_base_sleep_time_seconds=2,
).get_retry_strategy()


@dataclass(frozen=True)
class TenantContext:
    config: dict[str, Any]
    signer: Any
    tenancy_id: str
    tenancy_name: str
    home_region: str
    auth: str
    profile: str
    config_file: str


def normalize_auth(value: str) -> str:
    key = clean(value).lower()
    try:
        return AUTH_ALIASES[key]
    except KeyError as exc:
        accepted = ", ".join(sorted(AUTH_ALIASES))
        raise argparse.ArgumentTypeError(f"invalid authentication mode: {value}. Values: {accepted}") from exc


def _config_signer(config: dict[str, Any]) -> Any:
    return oci.signer.Signer(
        tenancy=config["tenancy"],
        user=config["user"],
        fingerprint=config["fingerprint"],
        private_key_file_location=config.get("key_file"),
        pass_phrase=oci.config.get_config_value_or_default(config, "pass_phrase"),
        private_key_content=config.get("key_content"),
    )


def _tenancy_name(config: dict[str, Any], signer: Any, tenancy_id: str) -> tuple[str, str]:
    identity = oci.identity.IdentityClient(config=config, signer=signer, retry_strategy=custom_retry_strategy)
    tenancy = identity.get_tenancy(tenancy_id).data
    return clean(getattr(tenancy, "name", "")), clean(getattr(tenancy, "home_region_key", ""))


def authenticate(
    auth: str,
    config_file: str,
    profile: str,
) -> TenantContext:
    mode = normalize_auth(auth)
    resolved_config_file = str(expand_path(config_file))

    if mode == "cf":
        config = oci.config.from_file(file_location=resolved_config_file, profile_name=profile)
        oci.config.validate_config(config)
        signer = _config_signer(config)
        tenancy_id = config["tenancy"]
        tenancy_name, home_region = _tenancy_name(config, signer, tenancy_id)
        return TenantContext(config, signer, tenancy_id, tenancy_name, home_region, mode, profile, resolved_config_file)

    if mode == "cs":
        env_file = os.environ.get("OCI_CONFIG_FILE")
        env_profile = os.environ.get("OCI_CONFIG_PROFILE")
        source_file = resolved_config_file if Path(resolved_config_file).exists() else env_file
        source_profile = profile or env_profile or "DEFAULT"
        if not source_file:
            raise RuntimeError("Cloud Shell auth requires OCI_CONFIG_FILE or --config_file.")
        config = oci.config.from_file(file_location=source_file, profile_name=source_profile)
        oci.config.validate_config(config)
        token_file = config.get("delegation_token_file")
        if not token_file:
            raise RuntimeError("Cloud Shell auth requires delegation_token_file in the OCI config.")
        with open(Path(token_file).expanduser(), "r", encoding="utf-8") as handle:
            delegation_token = handle.read().strip()
        signer = oci.auth.signers.InstancePrincipalsDelegationTokenSigner(delegation_token=delegation_token)
        tenancy_id = config["tenancy"]
        tenancy_name, home_region = _tenancy_name(config, signer, tenancy_id)
        return TenantContext(config, signer, tenancy_id, tenancy_name, home_region, mode, source_profile, str(source_file))

    signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner(retry_strategy=custom_retry_strategy)
    config = {"region": signer.region, "tenancy": signer.tenancy_id}
    tenancy_id = signer.tenancy_id
    tenancy_name, home_region = _tenancy_name(config, signer, tenancy_id)
    return TenantContext(config, signer, tenancy_id, tenancy_name, home_region, mode, profile, resolved_config_file)
