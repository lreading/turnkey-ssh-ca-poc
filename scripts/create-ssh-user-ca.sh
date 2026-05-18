#!/usr/bin/env bash

source .env

turnkey request \
  --path /public/v1/submit/create_private_keys \
  --body '{
    "type": "ACTIVITY_TYPE_CREATE_PRIVATE_KEYS_V2",
    "timestampMs": "'"$(date +%s)"'000",
    "organizationId": "'"$TURNKEY_ORGANIZATION_ID"'",
    "parameters": {
      "privateKeys": [
        {
          "privateKeyName": "turnkey-ssh-user-ca",
          "curve": "CURVE_P256",
          "privateKeyTags": [],
          "addressFormats": ["ADDRESS_FORMAT_UNCOMPRESSED"]
        }
      ]
    }
  }' \
  --key-name turnkey-ssh-ca-bootstrap-root

