#!/usr/bin/env bash

source .env

turnkey request \
  --path /public/v1/submit/create_policies \
  --body '{
    "type": "ACTIVITY_TYPE_CREATE_POLICIES",
    "timestampMs": "'"$(date +%s)"'000",
    "organizationId": "'"$TURNKEY_ORGANIZATION_ID"'",
    "parameters": {
      "policies": [
        {
          "policyName": "Allow turnkey-ssh-ca-issuer to sign OpenSSH cert payloads with P-256 CA",
          "effect": "EFFECT_ALLOW",
          "consensus": "approvers.any(user, user.id == '\'''"$TURNKEY_SSH_CA_ISSUER_USER_ID"''\'')",
          "condition": "activity.type == '\''ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2'\'' && private_key.id == '\'''"$TURNKEY_CA_PRIVATE_KEY_ID"''\'' && activity.params.encoding == '\''PAYLOAD_ENCODING_HEXADECIMAL'\'' && activity.params.hash_function == '\''HASH_FUNCTION_SHA256'\''",
          "notes": "POC-only: allow non-root API user turnkey-ssh-ca-issuer to sign raw OpenSSH user certificate payloads with the disposable P-256 SSH user CA key only."
        }
      ]
    }
  }' \
  --key-name turnkey-ssh-ca-bootstrap-root

