#!/usr/bin/env bash
# Install the key-auth RustDesk build on this host and restart the service.
set -euo pipefail
DEB=/home/natanfreeman/rustdesk_fork/dist/rustdesk-x86_64.deb
echo "Installing $DEB"
dpkg -i "$DEB"
systemctl restart rustdesk
sleep 5
systemctl is-active rustdesk
ss -ltnp | grep 21118 || echo "WARNING: nothing listening on 21118 yet"
