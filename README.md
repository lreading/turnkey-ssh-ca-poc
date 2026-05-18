# Cert Issuance POC

This POC validates one narrow claim: Turnkey can hold an SSH CA private key, sign the canonical bytes-to-be-signed for an OpenSSH user certificate, and return signature material that can be assembled into a valid OpenSSH user certificate.

It includes a local demo wrapper:

```bash
cargo run --bin turnkey-ssh-ca-poc -- ssh demo-server --dry-run
cargo run --bin turnkey-ssh-ca-poc -- ssh demo-server
```

The wrapper issues a short-lived certificate, verifies it locally, then either prints or runs normal OpenSSH with `IdentityFile` and `CertificateFile`.

# Results

The POC successfully proved that Turnkey can act as a trusted custodian for an OpenSSH CA used to mint user certificates.

***It also uncovered an opportunity to add a verifiable, policy-aware authorization boundary for certificate signing.***  For more information on how this could be accomplished, please see the [SCHEMA_AWARE_SIGNING_PROPOSAL.md](./SCHEMA_AWARE_SIGNING_PROPOSAL.md) doc.

# THIS IS INSECURE

This POC is intentionally not a secure access system.

The major security flaw is that the local CLI controls the OpenSSH certificate contents. It chooses:

- the certificate principal
- the Unix login target passed to `ssh`
- the validity window
- the key ID
- the user public key being certified

Turnkey signs the raw OpenSSH certificate payload, but it does not currently parse the OpenSSH certificate fields inside that opaque payload. Turnkey policy can restrict the signing activity, the API user or approver, the CA private key being used, the payload encoding, and the hash function. It cannot, in this POC, independently enforce that:

- `leo` may only receive cert principal `leo`
- `leo` may not mint a cert for `root`
- a cert is only valid for a specific host or environment
- the requested validity window is below a maximum
- the certified public key belongs to the authenticated human

Therefore, giving an end user direct Turnkey API permission to call `sign_raw_payload` with the SSH CA key would be dangerous. Any such user could mint a certificate for any principal that a server trusts.

The safe production shape needs a policy-aware issuer or broker between the user and Turnkey:

```text
user request
  -> issuer validates identity, target, principal, key, and TTL
  -> issuer builds canonical OpenSSH cert payload
  -> issuer asks Turnkey to sign
  -> user receives short-lived cert
```

Turnkey remains the protected CA signing boundary. The separate issuer owns SSH-specific authorization semantics.

Other non-production shortcuts in this POC:

- `.env` is used for local configuration.
- The local CLI has direct signing permission.
- There is no user identity provider integration.
- There is no grant store or approval workflow.
- There is no host inventory.
- There is no server enrollment automation.
- There is no revocation strategy beyond short TTLs.
- There is no protection against a modified local client requesting broader principals.
- The remote server only sees normal OpenSSH certificate authentication and cannot tell why the cert was issued.

## Setup From Scratch

### 1. Create the Turnkey resources

Create or choose a Turnkey organization and copy its organization ID:

```env
TURNKEY_BASE_URL=https://api.turnkey.com
TURNKEY_ORGANIZATION_ID=<turnkey_org_id>
```

Create a P-256 private key to act as the SSH user CA:

- name: `turnkey-ssh-user-ca`
- curve: P-256
- address/public key format: uncompressed if the UI offers a choice

Copy these values:

```env
TURNKEY_CA_PRIVATE_KEY_ID=<turnkey_ssh_user_ca_private_key_id>
TURNKEY_CA_PUBLIC_KEY_HEX=<turnkey_ssh_user_ca_public_key_hex>
```

`TURNKEY_CA_PUBLIC_KEY_HEX` should be the CA public key, not private key material. The POC accepts uncompressed SEC1 hex with a leading `04`, or raw `x || y` hex without the leading `04`.

Create a non-root API user for the POC, for example:

- user name: `turnkey-ssh-ca-issuer`
- API key name: `turnkey-ssh-ca-issuer`
- key type: P-256

Copy the API key values into `.env`:

```env
TURNKEY_API_PUBLIC_KEY=<compressed_p256_api_public_key_hex>
TURNKEY_API_PRIVATE_KEY=<p256_api_private_key_hex_without_suffix>
```

If the copied private key ends with a suffix like `:p256`, remove the suffix. The runtime code intentionally rejects suffixed private keys.

Set the P-256 signing mode:

```env
TURNKEY_PAYLOAD_ENCODING=PAYLOAD_ENCODING_HEXADECIMAL
TURNKEY_HASH_FUNCTION=HASH_FUNCTION_SHA256
```

### 2. Add a Turnkey policy

The POC API user needs permission to sign raw payloads with only the SSH CA private key.

Policy intent:

```text
Allow turnkey-ssh-ca-issuer to perform ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2
only when:
  private_key.id == TURNKEY_CA_PRIVATE_KEY_ID
  activity.params.encoding == PAYLOAD_ENCODING_HEXADECIMAL
  activity.params.hash_function == HASH_FUNCTION_SHA256
```

If using the helper script, put the setup-only issuer user ID in a separate local shell environment or setup env file:

```bash
export TURNKEY_SSH_CA_ISSUER_USER_ID=<turnkey_ssh_ca_issuer_user_id>
./scripts/create-policy.sh
```

Do not add `TURNKEY_SSH_CA_ISSUER_USER_ID` to the runtime `.env`; the CLI does not need it after policy creation.

The policy helper assumes you have a working Turnkey CLI key named `turnkey-ssh-ca-bootstrap-root`. If you prefer the UI, create the equivalent allow policy there instead.

Optional CLI helpers in this repo:

```bash
./scripts/create-bootstrap-key.sh
./scripts/create-ssh-user-ca.sh
./scripts/fetch-ca-public-key.sh
./scripts/create-local-key.sh
./scripts/create-policy.sh
```

Use these only as setup helpers. The runtime CLI reads only the values in `.env`.

### 3. Create local `.env`

Start from `.env.example`:

```bash
cp .env.example .env
```

Minimum runtime values:

```env
TURNKEY_BASE_URL=https://api.turnkey.com
TURNKEY_ORGANIZATION_ID=<turnkey_org_id>
TURNKEY_API_PUBLIC_KEY=<compressed_p256_api_public_key_hex>
TURNKEY_API_PRIVATE_KEY=<p256_api_private_key_hex_without_suffix>
TURNKEY_CA_PRIVATE_KEY_ID=<turnkey_ssh_user_ca_private_key_id>
TURNKEY_CA_PUBLIC_KEY_HEX=<turnkey_ssh_user_ca_public_key_hex>
TURNKEY_PAYLOAD_ENCODING=PAYLOAD_ENCODING_HEXADECIMAL
TURNKEY_HASH_FUNCTION=HASH_FUNCTION_SHA256

TURNKEY_SSH_CA_IDENTITY_FILE=./fixtures/user_key
TURNKEY_SSH_CA_CERT_FILE=./out/user_key-cert.pub
TURNKEY_SSH_CA_PRINCIPAL=<ssh_cert_principal>
TURNKEY_SSH_CA_SSH_USER=<remote_unix_user>
TURNKEY_SSH_CA_VALID_MINUTES=10
```

For the simplest server test, use the same value for `TURNKEY_SSH_CA_PRINCIPAL` and `TURNKEY_SSH_CA_SSH_USER`.

### 4. Verify Turnkey and local cert issuance

```bash
cargo run --bin turnkey-ssh-ca-poc -- doctor
cargo run --bin turnkey-ssh-ca-poc -- gen-user-key --out ./fixtures/user_key
cargo run --bin turnkey-ssh-ca-poc -- ssh demo-server --dry-run
```

The dry run still asks Turnkey to sign a real cert. It stops before opening the SSH network session.

### 5. Export the CA public key for servers

```bash
cargo run --bin turnkey-ssh-ca-poc -- ca-public-key --out ./out/turnkey_ssh_ca.pub
ssh-keygen -l -f ./out/turnkey_ssh_ca.pub
```

Copy it to the target server:

```bash
scp ./out/turnkey_ssh_ca.pub <admin_user>@<server_ip>:/tmp/turnkey_ssh_ca.pub
```

### 6. Configure an Ubuntu OpenSSH server

The server needs only the CA public key and a principal mapping. It does not need Turnkey config or Turnkey secrets.

Copy the CA public key and helper script to the server:

```bash
scp ./out/turnkey_ssh_ca.pub <admin_user>@<server_ip>:/tmp/turnkey_ssh_ca.pub
scp ./scripts/setup-server.sh <admin_user>@<server_ip>:/tmp/setup-server.sh
```

Run it on the server. Use a Unix account that is safe for the test:

```bash
ssh <admin_user>@<server_ip>
chmod +x /tmp/setup-server.sh
SSH_USER=<remote_unix_user> SSH_PRINCIPAL=<ssh_cert_principal> /tmp/setup-server.sh
```

For the simplest test, use the same value for both:

```bash
SSH_USER=ssh-ca-test SSH_PRINCIPAL=ssh-ca-test /tmp/setup-server.sh
```

The script:

- creates the Unix user if needed
- installs `/tmp/turnkey_ssh_ca.pub` to `/etc/ssh/turnkey_ssh_ca.pub`
- writes `/etc/ssh/auth_principals/$SSH_USER`
- writes `/etc/ssh/sshd_config.d/90-turnkey-ssh-ca.conf`
- runs `sshd -t`
- reloads ssh

If debugging server-side auth, check the effective sshd settings:

```bash
sudo sshd -T -C user=<remote_unix_user>,host=<server_ip>,addr=<client_ip> \
  | grep -E 'trustedusercakeys|authorizedprincipalsfile|pubkeyauthentication|strictmodes'
```

Expected:

```text
pubkeyauthentication yes
trustedusercakeys /etc/ssh/turnkey_ssh_ca.pub
authorizedprincipalsfile /etc/ssh/auth_principals/%u
strictmodes yes
```

### 7. Test end to end

From the local workstation:

```bash
cargo run --bin turnkey-ssh-ca-poc -- ssh <server_ip> \
  --user <remote_unix_user> \
  --principal <ssh_cert_principal> \
  --dry-run
```

Then connect:

```bash
cargo run --bin turnkey-ssh-ca-poc -- ssh <server_ip> \
  --user <remote_unix_user> \
  --principal <ssh_cert_principal>
```

If OpenSSH falls back to a password prompt, the client offered the cert but the server rejected it. Check:

```bash
sudo journalctl -u ssh -n 80 --no-pager
```

## Useful Commands

```bash
cargo run --bin turnkey-ssh-ca-poc -- doctor
cargo run --bin turnkey-ssh-ca-poc -- ca-public-key --out ./out/turnkey_ssh_ca.pub
cargo run --bin turnkey-ssh-ca-poc -- gen-user-key --out ./fixtures/user_key
cargo run --bin turnkey-ssh-ca-poc -- issue \
  --user-public-key ./fixtures/user_key.pub \
  --out ./out/user_key-cert.pub \
  --principal <ssh_cert_principal> \
  --valid-minutes 10
cargo run --bin turnkey-ssh-ca-poc -- ssh <server_ip> \
  --user <remote_unix_user> \
  --principal <ssh_cert_principal> \
  --dry-run
```

## Current POC Flow

```text
┌─────────────────────────────────────────────────────────────────────┐
│                         CERT ISSUANCE POC                           │
└─────────────────────────────────────────────────────────────────────┘

┌────────────────────────────┐
│ Local user SSH key         │
│ ./fixtures/user_key        │
│ ./fixtures/user_key.pub    │
└─────────────┬──────────────┘
              │
              │ read public key only
              ▼
┌──────────────────────────────────────────────────────┐
│ Local POC CLI                                        │
│                                                      │
│  1. parse user's SSH public key                      │
│  2. build OpenSSH user certificate fields            │
│     - cert key type                                  │
│     - nonce                                          │
│     - user's public key                              │
│     - serial                                         │
│     - cert type: user                                │
│     - key ID                                         │
│     - principals                                     │
│     - valid_after                                    │
│     - valid_before                                   │
│     - critical options                               │
│     - extensions                                     │
│     - reserved                                       │
│     - signature key = Turnkey CA public key          │
│  3. serialize bytes-to-be-signed                     │
│  4. send exact bytes-to-be-signed to Turnkey         │
└─────────────┬────────────────────────────────────────┘
              │
              │ sign_raw_payload
              │ payload = hex(OpenSSH cert bytes before signature)
              │ signWith = TURNKEY_CA_PRIVATE_KEY_ID
              │ hashFunction = HASH_FUNCTION_SHA256
              ▼
┌──────────────────────────────────────────────────────┐
│ Turnkey                                              │
│                                                      │
│  1. authenticates request stamp                      │
│  2. evaluates Turnkey policy for the signing action  │
│  3. signs payload with Turnkey-held P-256 CA key     │
│  4. returns ECDSA signature components r and s       │
│                                                      │
│  Important: Turnkey is not parsing SSH cert fields   │
│  or deciding which SSH principal is appropriate.     │
└─────────────┬────────────────────────────────────────┘
              │
              │ signature result
              ▼
┌──────────────────────────────────────────────────────┐
│ Local POC CLI                                        │
│                                                      │
│  1. encode r and s in OpenSSH ECDSA signature format │
│  2. append signature to cert                         │
│  3. write OpenSSH cert file:                         │
│       ./out/user_key-cert.pub                        │
│  4. validate locally with ssh-key crate              │
│  5. inspect with ssh-keygen -L                       │
│  6. optionally run normal ssh                        │
└─────────────┬────────────────────────────────────────┘
              │
              │ ssh -i ./fixtures/user_key
              │   -o CertificateFile=./out/user_key-cert.pub
              ▼
┌──────────────────────────────────────────────────────┐
│ Remote OpenSSH server                                │
│                                                      │
│  - trusts Turnkey CA public key                      │
│  - validates cert signature and TTL                  │
│  - maps cert principal to Unix login account         │
│  - owns no Turnkey secret and no CA private key      │
└──────────────────────────────────────────────────────┘
```

