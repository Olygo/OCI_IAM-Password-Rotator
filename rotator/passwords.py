from __future__ import annotations

import hashlib
import secrets
import string
from datetime import timedelta
from typing import Any

import oci

from .auth import custom_retry_strategy
from .common import iso_utc, utc_now
from .identity_domain import Target


PASSWORD_DEFAULT_LENGTH = 40
PASSWORD_ABSOLUTE_MAX_LENGTH = 100
PASSWORD_MIN_LENGTH = 4
PASSWORD_SPECIAL_CHARACTERS = "!#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
PASSWORD_ALLOWED_CHARACTERS = (
    string.ascii_lowercase
    + string.ascii_uppercase
    + string.digits
    + PASSWORD_SPECIAL_CHARACTERS
)
USER_PASSWORD_CHANGER_SCHEMA = "urn:ietf:params:scim:schemas:oracle:idcs:UserPasswordChanger"


def validate_password_length(length: int) -> None:
    if length < PASSWORD_MIN_LENGTH:
        raise ValueError(f"password_length must be at least {PASSWORD_MIN_LENGTH}")
    if length > PASSWORD_ABSOLUTE_MAX_LENGTH:
        raise ValueError(f"password_length cannot exceed {PASSWORD_ABSOLUTE_MAX_LENGTH}")


def validate_generated_password(password: str) -> None:
    if not any(char.isdigit() for char in password):
        raise RuntimeError("Generated password does not contain a numeric character.")
    if not any(char.islower() for char in password):
        raise RuntimeError("Generated password does not contain a lowercase character.")
    if not any(char.isupper() for char in password):
        raise RuntimeError("Generated password does not contain an uppercase character.")
    if not any(char in PASSWORD_SPECIAL_CHARACTERS for char in password):
        raise RuntimeError("Generated password does not contain a special character.")
    if len(password) > PASSWORD_ABSOLUTE_MAX_LENGTH:
        raise RuntimeError("Generated password exceeds the absolute maximum length.")


def generate_password(length: int = PASSWORD_DEFAULT_LENGTH) -> str:
    validate_password_length(length)
    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(PASSWORD_SPECIAL_CHARACTERS),
    ]
    chars.extend(secrets.choice(PASSWORD_ALLOWED_CHARACTERS) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    password = "".join(chars)
    validate_generated_password(password)
    return password


def target_key(target: Target) -> str:
    raw = "|".join(target.key_source)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def target_metadata(
    target: Target,
    rotation_hours: int,
    password: str,
    vault_file: str = "",
    public_key_file: str = "",
) -> dict[str, Any]:
    rotated_at = utc_now()
    next_rotation = rotated_at + timedelta(hours=rotation_hours)
    metadata = {
        "targetKey": target_key(target),
        "profile": target.profile,
        "tenancyId": target.tenancy_id,
        "tenancyName": target.tenancy_name,
        "domainId": target.domain_id,
        "domainName": target.domain_name,
        "domainUrl": target.domain_url,
        "userId": target.user_id,
        "userName": target.user_name,
        "userEmail": target.user_email,
        "displayName": target.display_name,
        "vaultMode": "public-key",
        "vaultAlgorithm": "RSA-OAEP-SHA256+A256GCM",
        "rotatedAt": iso_utc(rotated_at),
        "nextRotationAt": iso_utc(next_rotation),
        "rotationHours": rotation_hours,
        "passwordLength": len(password),
        "passwordSha256": hashlib.sha256(password.encode("utf-8")).hexdigest(),
    }
    if vault_file:
        metadata["vaultFile"] = vault_file
    if public_key_file:
        metadata["publicKeyFile"] = public_key_file
    return metadata


def put_user_password(identity_domain_client: Any, user_id: str, password: str) -> Any:
    body = oci.identity_domains.models.UserPasswordChanger(
        schemas=[USER_PASSWORD_CHANGER_SCHEMA],
        password=password,
        bypass_notification=True,
    )
    return identity_domain_client.put_user_password_changer(
        user_password_changer_id=user_id,
        user_password_changer=body,
        retry_strategy=custom_retry_strategy,
    )
