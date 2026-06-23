# OCI IAM Password Rotator

This tool rotates passwords for local OCI Identity Domain users and stores the latest password in a local public-key encrypted vault.

The recommended production mode is `run-plan`, where a JSON file lists tenants and target users. Each target is identified by `domain_url` and `user_id`.

## Key Behavior

- Users must be active and have local password capability enabled in the OCI Identity Domain.
- A user cannot reset its own password when using config file authentication
- No OCI password change happens unless `--apply` is passed or the JSON target has `apply: true`.
- The only local secret backend is the public-key encrypted file vault.
- The rotation host only needs the public key to encrypt new passwords.
- The private key is required only when reading passwords with `get` or `vault-dump`.
- Password length is 40 characters by default and 100 characters maximum.
- CSV reports never contain clear-text passwords.
- Progress and error messages are written to stderr. Command results, JSON output, and retrieved passwords stay on stdout.
- Terminal errors are short by default. Full error details, diagnostics, and raw OCI payloads are written to the JSONL log.
- For user-related OCI/SCIM errors, the terminal also prints `SCIM message` and `SCIM detail` when available.
- When launched without arguments, the script starts an interactive one-shot reset wizard and does not use vault, state, lock, plan, JSONL, or CSV files.

## Requirements

Python:

- Minimum supported version: Python `3.10`.
- Recommended version: Python `3.12`.
- Do not replace the operating system `/usr/bin/python3`. Install a newer Python in parallel and run this script with that interpreter or with a virtual environment.

AlmaLinux / RHEL / Oracle Linux style installation:

```bash
sudo dnf install -y \
  python3.12 \
  python3.12-pip \
  python3.12-devel \
  gcc \
  openssl-devel \
  libffi-devel
```

Bootstrap or repair `pip` for Python 3.12:

```bash
python3.12 -m ensurepip --upgrade
python3.12 -m pip install --upgrade --force-reinstall pip setuptools wheel
```

Create a dedicated virtual environment:

```bash
sudo mkdir -p /opt/oci-pwd-rotator
sudo chown "$USER":"$USER" /opt/oci-pwd-rotator

python3.12 -m venv /opt/oci-pwd-rotator/venv
/opt/oci-pwd-rotator/venv/bin/python -m ensurepip --upgrade
/opt/oci-pwd-rotator/venv/bin/python -m pip install --upgrade --force-reinstall pip setuptools wheel
```

Install or reinstall the required Python packages:

```bash
/opt/oci-pwd-rotator/venv/bin/python -m pip install --upgrade --force-reinstall \
  oci \
  cryptography
```

Optional, only if you also want the OCI CLI on the instance:

```bash
/opt/oci-pwd-rotator/venv/bin/python -m pip install --upgrade --force-reinstall oci-cli
```

Run the rotator with the virtual environment interpreter:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py --help
```

Suggested layout on an OCI Linux instance:

```text
/home/opc/oci-iam-pwd-rotator.py
/home/opc/rotator/
/home/opc/oci-pwd-rotator/rotation_targets.json
/home/opc/oci-pwd-rotator/state.json
/home/opc/oci-pwd-rotator/vault.json
/home/opc/oci-pwd-rotator/public.pem
/home/opc/oci-pwd-rotator/rotator.jsonl
/home/opc/oci-pwd-rotator/password_rotations.csv
```

Keep the private key outside the rotation host when possible:

```text
/secure/offline/private.pem
```

## Public/Private Keys

The rotation host only needs the public key. It can rotate passwords and write encrypted vault records, but it cannot read passwords back.

The private key is required only for password recovery or inspection:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py vault-dump \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --private_key /secure/offline/private.pem
```

### Generate Keys With The Script

Interactive key generation:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem
```

The script asks:

```text
Encrypt private key with a passphrase? [Y/n]:
```

Answering `Y` encrypts the private key at PEM level and prompts for the passphrase.

Force encrypted private key without the yes/no prompt:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --encrypt_private_key
```

Force unencrypted private key without the yes/no prompt:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --no_encrypt_private_key
```

When the private key is encrypted, `get` and `vault-dump` prompt for the private key passphrase. Rotation still needs only the public key and never prompts for a vault passphrase.

### Generate Keys With OpenSSL

Unencrypted private key:

```bash
mkdir -p /home/opc/oci-pwd-rotator/keys
chmod 700 /home/opc/oci-pwd-rotator/keys

openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -out /secure/offline/private.pem

openssl rsa \
  -pubout \
  -in /secure/offline/private.pem \
  -out /home/opc/oci-pwd-rotator/public.pem

chmod 600 /secure/offline/private.pem
chmod 644 /home/opc/oci-pwd-rotator/public.pem
```

Private key encrypted at PEM level:

```bash
openssl genpkey \
  -algorithm RSA \
  -aes-256-cbc \
  -pkeyopt rsa_keygen_bits:4096 \
  -out /secure/offline/private.pem
```

Then export the public key:

```bash
openssl rsa \
  -pubout \
  -in /secure/offline/private.pem \
  -out /home/opc/oci-pwd-rotator/public.pem
```

## Vault Model

The vault uses hybrid encryption:

1. A random AES-256 key is generated for each password record.
2. The password payload is encrypted with AES-256-GCM.
3. The AES key is encrypted with RSA-4096 OAEP-SHA256 using the public key.
4. The vault stores encrypted payloads plus clear-text metadata.

Vault records include useful metadata in clear text, such as tenant, domain, user, rotation time, and next rotation time. Passwords are never stored in clear text.

## Authentication

Global option:

```text
--auth {config,cf,ip,cs}
```

Values:

| Value | Meaning |
| --- | --- |
| `cf` | OCI config file |
| `config` | Alias for `cf` |
| `ip` | Instance principals |
| `cs` | Cloud Shell delegation token |

Common options:

| Option | Meaning |
| --- | --- |
| `--config_file`, `--config-file` | OCI config file path |
| `--profile` | OCI config profile, default `DEFAULT` |
| `--request_timeout_seconds` | Identity Domain request timeout, default `45` |
| `--log_file`, `--log-file` | JSONL log path for detailed errors, default `~/.oci/idcs-password-rotator.jsonl` |
| `--json` | JSON output when supported |

Config file example:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py \
  --auth cf \
  --config_file /home/opc/OCI_Config/TenantA/config \
  --profile DEFAULT \
  domains
```

Instance principals example:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py \
  --auth ip \
  domains
```

Important self-reset limitation:

With `--auth cf` / `--auth config`, the OCI config file authenticates as a specific OCI user. If that authenticated user is the same user being reset, in the same Identity Domain and with the same user OCID, the password reset is expected to fail because a user cannot reset its own password through this API flow.

The script detects this condition after resolving the target user and prints a warning before the reset attempt.

Use a separate administrator/service user in the config file for `cf` authentication. This limitation should not apply in the same way to `--auth ip` instance principals or `--auth cs` Cloud Shell delegation, because those modes do not authenticate as the target local user.

## Commands

### Interactive Mode

Run the script without arguments to start the interactive wizard:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py
```

Interactive mode is intentionally one-shot:

- no vault file
- no state file
- no lock file
- no plan file
- no JSONL log
- no CSV report

The generated password is displayed on screen once after the reset. Store it immediately.

### `keygen`

Generate a key pair for the vault. In interactive mode, the script asks whether the private key should be encrypted with a passphrase:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem
```

Generate a password-protected private key:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --encrypt_private_key
```

Generate an unencrypted private key explicitly:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py keygen \
  --private_key /secure/offline/private.pem \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --no_encrypt_private_key
```

### `domains`

Lists Identity Domains visible to the current tenant/auth context.

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py domains \
  --auth cf \
  --config_file /home/opc/OCI_Config/TenantA/config
```

### `users`

Lists or searches users in one Identity Domain.

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py users \
  --auth cf \
  --config_file /home/opc/OCI_Config/TenantA/config \
  --domain_name Default \
  --limit 500
```

Strict username lookup is used where applicable. For broad listing, use `--query all` when supported by the command behavior.

### `rotate`

Planning mode, no OCI change and no vault write:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py rotate \
  --auth cf \
  --config_file /home/opc/OCI_Config/TenantA/config \
  --domain_name Default \
  --user_id ocid1.user.oc1..aaaa \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --state_file /home/opc/oci-pwd-rotator/state.json
```

Apply mode:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py rotate \
  --apply \
  --auth cf \
  --config_file /home/opc/OCI_Config/TenantA/config \
  --domain_name Default \
  --user_id ocid1.user.oc1..aaaa \
  --public_key /home/opc/oci-pwd-rotator/public.pem \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --state_file /home/opc/oci-pwd-rotator/state.json
```

### `run-plan`

Planning mode:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py run-plan \
  --plan_file /home/opc/oci-pwd-rotator/rotation_targets.json
```

Apply mode:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py run-plan \
  --apply \
  --plan_file /home/opc/oci-pwd-rotator/rotation_targets.json
```

Disable the CSV report:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py run-plan \
  --apply \
  --plan_file /home/opc/oci-pwd-rotator/rotation_targets.json \
  --no-report
```

### `status`

Shows local rotation metadata. It does not need the private key.

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py status \
  --state_file /home/opc/oci-pwd-rotator/state.json
```

Filter by user:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py status \
  --state_file /home/opc/oci-pwd-rotator/state.json \
  --user_id ocid1.user.oc1..aaaa
```

### `vault-dump`

Prints all passwords from the encrypted vault. The private key is required.

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py vault-dump \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --private_key /secure/offline/private.pem
```

Default output format:

```text
Tenancy        : TenantA
Identity domain: Default
User Name      : florian.bonneville@example.com
User Email     : florian.bonneville@example.com
Password       : generated-password

Tenancy        : TenantB
Identity domain: Default
User Name      : ops-local-admin
User Email     : ops-local-admin@example.com
Password       : generated-password
```

JSON output:

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py vault-dump \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --private_key /secure/offline/private.pem \
  --json
```

### `get`

Prints one locally stored password. The private key is required.

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py get \
  --domain_name Default \
  --user_id ocid1.user.oc1..aaaa \
  --state_file /home/opc/oci-pwd-rotator/state.json \
  --vault_file /home/opc/oci-pwd-rotator/vault.json \
  --private_key /secure/offline/private.pem
```

## Rotation Plan JSON

Minimal example:

```json
{
  "defaults": {
    "apply": true,
    "rotation_hours": 10,
    "password_length": 40,
    "vault_file": "/home/opc/oci-pwd-rotator/vault.json",
    "public_key_file": "/home/opc/oci-pwd-rotator/public.pem",
    "state_file": "/home/opc/oci-pwd-rotator/state.json",
    "log_file": "/home/opc/oci-pwd-rotator/rotator.jsonl",
    "report_file": "/home/opc/oci-pwd-rotator/password_rotations.csv",
    "request_timeout_seconds": 45
  },
  "tenants": [
    {
      "name": "TenantA",
      "auth": "cf",
      "config_file": "/home/opc/OCI_Config/TenantA/config",
      "profile": "DEFAULT",
      "targets": [
        {
          "label": "tenant-a-admin",
          "domain_url": "https://idcs-tenant-a.identity.oraclecloud.com:443",
          "domain_name": "Default",
          "user_id": "ocid1.user.oc1..tenantAuser1"
        }
      ]
    }
  ]
}
```

Three-tenant example:

```json
{
  "defaults": {
    "apply": true,
    "rotation_hours": 10,
    "password_length": 40,
    "vault_file": "/home/opc/oci-pwd-rotator/vault.json",
    "public_key_file": "/home/opc/oci-pwd-rotator/public.pem",
    "state_file": "/home/opc/oci-pwd-rotator/state.json",
    "log_file": "/home/opc/oci-pwd-rotator/rotator.jsonl",
    "report_file": "/home/opc/oci-pwd-rotator/password_rotations.csv",
    "request_timeout_seconds": 45
  },
  "tenants": [
    {
      "name": "TenantA",
      "auth": "cf",
      "config_file": "/home/opc/OCI_Config/TenantA/config",
      "profile": "DEFAULT",
      "targets": [
        {
          "label": "tenant-a-admin",
          "domain_url": "https://idcs-tenant-a.identity.oraclecloud.com:443",
          "domain_name": "Default",
          "user_id": "ocid1.user.oc1..tenantAuser1"
        },
        {
          "label": "tenant-a-ops",
          "domain_url": "https://idcs-tenant-a.identity.oraclecloud.com:443",
          "domain_name": "Default",
          "user_id": "ocid1.user.oc1..tenantAuser2"
        }
      ]
    },
    {
      "name": "TenantB",
      "auth": "cf",
      "config_file": "/home/opc/OCI_Config/TenantB/config",
      "profile": "ROTATOR",
      "targets": [
        {
          "label": "tenant-b-breakglass",
          "domain_url": "https://idcs-tenant-b.identity.oraclecloud.com:443",
          "domain_name": "Default",
          "user_id": "ocid1.user.oc1..tenantBuser1"
        }
      ]
    },
    {
      "name": "TenantC",
      "auth": "ip",
      "profile": "DEFAULT",
      "targets": [
        {
          "label": "tenant-c-local-admin",
          "domain_url": "https://idcs-tenant-c.identity.oraclecloud.com:443",
          "domain_name": "Default",
          "user_id": "ocid1.user.oc1..tenantCuser1",
          "rotation_hours": 8,
          "force": false
        }
      ]
    }
  ]
}
```

Plan fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `defaults` | No | Defaults inherited by tenants and targets |
| `tenants[]` | Yes | Tenant connection definitions |
| `name` | No | Display label |
| `auth` | No | `cf`, `ip`, or `cs`; default `cf` |
| `config_file` | For `cf`/`cs` | OCI config file path |
| `profile` | No | OCI config profile, default `DEFAULT` |
| `targets[]` | Yes | Users to rotate |
| `domain_url` | Yes | Identity Domain root URL |
| `domain_name` | Recommended | Identity Domain display name stored in the vault, for example `Default`. If omitted, `run-plan` tries to resolve it by listing domains; if that fails, the URL is used as fallback. |
| `user_id` | Yes | User OCID/id |
| `vault_file` | No | Public-key encrypted vault path |
| `public_key_file` | No | Public key used to encrypt passwords |
| `state_file` | No | Local metadata state path |
| `rotation_hours` | No | Rotation gate; default `10` |
| `password_length` | No | Generated password length; default `40`, max `100` |
| `force` | No | Ignore rotation gate for this target |
| `apply` | No | Apply this target even without global `--apply` |

## Reading Local Files

Validate plan JSON:

```bash
python3 -m json.tool /home/opc/oci-pwd-rotator/rotation_targets.json
```

Validate state JSON:

```bash
python3 -m json.tool /home/opc/oci-pwd-rotator/state.json
```

Follow JSONL logs:

```bash
tail -f /home/opc/oci-pwd-rotator/rotator.jsonl
```

Pretty-print JSONL logs:

```bash
jq -r . /home/opc/oci-pwd-rotator/rotator.jsonl
```

Read the CSV report:

```bash
column -s, -t < /home/opc/oci-pwd-rotator/password_rotations.csv
```

## Automation Example

```bash
/opt/oci-pwd-rotator/venv/bin/python /home/opc/oci-iam-pwd-rotator.py run-plan \
  --apply \
  --plan_file /home/opc/oci-pwd-rotator/rotation_targets.json
```

Do not copy the private key to the rotation host unless you explicitly need to read passwords there.

## Security Notes

- Keep `/home/opc/oci-pwd-rotator` protected with mode `700`.
- Keep `vault.json`, `state.json`, `rotator.jsonl`, and reports protected with mode `600`.
- The public key can remain on the rotation host.
- Store the private key offline or in a stronger secret-management location.
- If the private key must be on a machine, protect it with mode `600`.
- If the private key is encrypted at PEM level, `get` and `vault-dump` ask for the private key passphrase.
- Public-key encryption protects confidentiality. It does not prevent deletion, rollback, or replacement of vault files by someone with write access.
