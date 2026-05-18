#!/usr/bin/env bash

source .env

turnkey request \
  --path /public/v1/query/get_private_key \
  --body '{
    "organizationId": "'"$TURNKEY_ORGANIZATION_ID"'",
    "privateKeyId": "'"$TURNKEY_CA_PRIVATE_KEY_ID"'"
  }' \
  --key-name turnkey-ssh-ca-bootstrap-root

