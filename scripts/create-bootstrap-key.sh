#!/usr/bin/env bash

source .env

turnkey generate api-key \
  --organization "$TURNKEY_ORGANIZATION_ID" \
  --key-name turnkey-ssh-ca-bootstrap-root

