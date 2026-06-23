from __future__ import annotations

import base64
import getpass
import json
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .common import assert_private_file_writable, parse_iso_utc, read_json_file, utc_now, write_private_json


DEFAULT_STATE_FILE = "~/.oci/idcs-password-rotator-state.json"
DEFAULT_VAULT_FILE = "~/.oci/idcs-password-rotator-vault.json"
DEFAULT_PUBLIC_KEY_FILE = "~/.oci/idcs-password-rotator-public.pem"
DEFAULT_PRIVATE_KEY_FILE = "~/.oci/idcs-password-rotator-private.pem"
VAULT_VERSION = 2
VAULT_MODE = "public-key"
VAULT_ALGORITHM = "RSA-OAEP-SHA256+A256GCM"


def b64_encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64_decode(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))


def load_public_key(public_key_file: Path) -> Any:
    with public_key_file.open("rb") as handle:
        key = serialization.load_pem_public_key(handle.read())
    return key


def load_private_key(private_key_file: Path) -> Any:
    data = private_key_file.read_bytes()
    try:
        return serialization.load_pem_private_key(data, password=None)
    except TypeError as exc:
        passphrase = getpass.getpass("Private key passphrase: ").encode("utf-8")
        if not passphrase:
            raise RuntimeError("empty private key passphrase refused") from exc
        return serialization.load_pem_private_key(data, password=passphrase)


def public_key_id(public_key: Any) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def generate_keypair(private_key_file: Path, public_key_file: Path, encrypt_private_key: bool) -> dict[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    encryption_algorithm: serialization.KeySerializationEncryption
    if encrypt_private_key:
        first = getpass.getpass("Private key passphrase: ")
        second = getpass.getpass("Confirm private key passphrase: ")
        if first != second:
            raise RuntimeError("private key passphrases do not match")
        if not first:
            raise RuntimeError("empty private key passphrase refused")
        encryption_algorithm = serialization.BestAvailableEncryption(first.encode("utf-8"))
    else:
        encryption_algorithm = serialization.NoEncryption()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algorithm,
    )
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_file.parent.mkdir(parents=True, exist_ok=True)
    public_key_file.parent.mkdir(parents=True, exist_ok=True)
    private_key_file.write_bytes(private_bytes)
    public_key_file.write_bytes(public_bytes)
    private_key_file.chmod(0o600)
    public_key_file.chmod(0o644)
    return {
        "privateKey": str(private_key_file),
        "publicKey": str(public_key_file),
        "publicKeyId": public_key_id(public_key),
    }


def _new_vault() -> dict[str, Any]:
    return {"version": VAULT_VERSION, "mode": VAULT_MODE, "algorithm": VAULT_ALGORITHM, "records": {}}


def load_vault(path: Path) -> dict[str, Any]:
    if not path.exists():
        return _new_vault()
    vault = read_json_file(path, {})
    version = int(vault.get("version", 0) or 0)
    mode = str(vault.get("mode", ""))
    if version != VAULT_VERSION or mode != VAULT_MODE:
        raise RuntimeError(
            f"unsupported vault format in {path}: version={vault.get('version')} mode={vault.get('mode')}. "
            "Create a new public-key vault or migrate records manually."
        )
    vault.setdefault("algorithm", VAULT_ALGORITHM)
    vault.setdefault("records", {})
    if not isinstance(vault["records"], dict):
        raise RuntimeError("invalid vault format: records must be a JSON object")
    return vault


def save_vault(path: Path, payload: dict[str, Any]) -> None:
    payload.setdefault("version", VAULT_VERSION)
    payload.setdefault("mode", VAULT_MODE)
    payload.setdefault("algorithm", VAULT_ALGORITHM)
    payload.setdefault("records", {})
    write_private_json(path, payload)


def prepare_storage_for_write(state_file: Path, vault_file: Path, public_key_file: Path) -> None:
    prepare_state_for_write(state_file)
    if not public_key_file.exists():
        raise RuntimeError(f"public key file not found: {public_key_file}")
    load_public_key(public_key_file)
    vault = load_vault(vault_file)
    assert_private_file_writable(vault_file)
    save_vault(vault_file, vault)


def _vault_aad(target_key: str, key_id: str) -> bytes:
    return f"{target_key}|{key_id}|{VAULT_ALGORITHM}".encode("utf-8")


def vault_set(
    vault_file: Path,
    public_key_file: Path,
    target_key: str,
    password: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    public_key = load_public_key(public_key_file)
    key_id = public_key_id(public_key)
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    payload = json.dumps({"password": password, "metadata": metadata}, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(data_key).encrypt(nonce, payload, _vault_aad(target_key, key_id))
    encrypted_key = public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    vault = load_vault(vault_file)
    vault.setdefault("records", {})
    record_metadata = dict(metadata)
    record_metadata["vaultFile"] = str(vault_file)
    record_metadata["publicKeyFile"] = str(public_key_file)
    record_metadata["publicKeyId"] = key_id
    record_metadata["vaultMode"] = VAULT_MODE
    record_metadata["vaultAlgorithm"] = VAULT_ALGORITHM
    vault["records"][target_key] = {
        "version": VAULT_VERSION,
        "mode": VAULT_MODE,
        "algorithm": VAULT_ALGORITHM,
        "keyId": key_id,
        "encryptedKey": b64_encode(encrypted_key),
        "nonce": b64_encode(nonce),
        "ciphertext": b64_encode(ciphertext),
        "metadata": record_metadata,
    }
    save_vault(vault_file, vault)
    return record_metadata


def decrypt_vault_record(private_key: Any, target_key: str, record: dict[str, Any]) -> dict[str, Any]:
    key_id = str(record.get("keyId") or "")
    try:
        encrypted_key = b64_decode(str(record["encryptedKey"]))
        nonce = b64_decode(str(record["nonce"]))
        ciphertext = b64_decode(str(record["ciphertext"]))
    except KeyError as exc:
        raise RuntimeError(f"invalid vault record, missing field: {exc}") from exc
    data_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    try:
        plaintext = AESGCM(data_key).decrypt(nonce, ciphertext, _vault_aad(target_key, key_id))
    except InvalidTag as exc:
        raise RuntimeError("invalid private key or corrupted vault record") from exc
    payload = json.loads(plaintext.decode("utf-8"))
    metadata = record.get("metadata") or payload.get("metadata") or {}
    return {"password": str(payload.get("password") or ""), "metadata": metadata}


def vault_get(vault_file: Path, private_key_file: Path, target_key: str) -> str:
    vault = load_vault(vault_file)
    record = (vault.get("records") or {}).get(target_key)
    if not record:
        raise RuntimeError("secret not found in vault")
    private_key = load_private_key(private_key_file)
    return decrypt_vault_record(private_key, target_key, record)["password"]


def vault_records(vault_file: Path) -> dict[str, Any]:
    vault = load_vault(vault_file)
    records = vault.get("records") or {}
    return records if isinstance(records, dict) else {}


def vault_decrypted_records(vault_file: Path, private_key_file: Path) -> dict[str, Any]:
    private_key = load_private_key(private_key_file)
    rows: dict[str, Any] = {}
    for target_key, record in vault_records(vault_file).items():
        if isinstance(record, dict):
            rows[target_key] = decrypt_vault_record(private_key, target_key, record)
    return rows


def prepare_state_for_write(path: Path) -> None:
    state = load_state(path)
    assert_private_file_writable(path)
    if path.exists():
        save_state(path, state)


def load_state(path: Path) -> dict[str, Any]:
    state = read_json_file(path, {"version": 1, "records": {}})
    state.setdefault("version", 1)
    state.setdefault("records", {})
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    state.setdefault("version", 1)
    state.setdefault("records", {})
    write_private_json(path, state)


def save_state_record(path: Path, metadata: dict[str, Any]) -> None:
    state = load_state(path)
    state.setdefault("records", {})
    state["records"][metadata["targetKey"]] = metadata
    save_state(path, state)


def should_refuse_rotation(record: dict[str, Any] | None, rotation_hours: int, force: bool) -> str | None:
    if force or not record:
        return None
    rotated = parse_iso_utc(record.get("rotatedAt"))
    if rotated is None:
        return None
    next_allowed = rotated + timedelta(hours=rotation_hours)
    now = utc_now()
    if now >= next_allowed:
        return None
    return (
        f"last rotation at {rotated.replace(microsecond=0).isoformat().replace('+00:00', 'Z')}; "
        f"next rotation allowed at {next_allowed.replace(microsecond=0).isoformat().replace('+00:00', 'Z')}"
    )
