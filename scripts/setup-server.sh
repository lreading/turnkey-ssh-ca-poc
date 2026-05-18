#!/usr/bin/env bash

SSH_USER="${SSH_USER:-ssh-ca-test}"
SSH_PRINCIPAL="${SSH_PRINCIPAL:-$SSH_USER}"
CA_PUBLIC_KEY_SOURCE="${CA_PUBLIC_KEY_SOURCE:-/tmp/turnkey_ssh_ca.pub}"

sudo adduser --disabled-password --gecos "" "$SSH_USER" || true

sudo install -m 0644 -o root -g root "$CA_PUBLIC_KEY_SOURCE" /etc/ssh/turnkey_ssh_ca.pub

sudo mkdir -p /etc/ssh/auth_principals
echo "$SSH_PRINCIPAL" | sudo tee "/etc/ssh/auth_principals/$SSH_USER" >/dev/null
sudo chmod 0755 /etc/ssh/auth_principals
sudo chmod 0644 "/etc/ssh/auth_principals/$SSH_USER"

sudo tee /etc/ssh/sshd_config.d/90-turnkey-ssh-ca.conf >/dev/null <<'EOF'
PubkeyAuthentication yes
TrustedUserCAKeys /etc/ssh/turnkey_ssh_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
EOF

sudo sshd -t
sudo systemctl reload ssh

echo "Configured OpenSSH cert auth for Unix user '$SSH_USER' and cert principal '$SSH_PRINCIPAL'."
