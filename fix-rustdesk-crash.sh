#!/usr/bin/env bash
# Blocked syscalls (the clipboard FUSE mount) return EPERM instead of killing rustdesk.
set -euo pipefail
mkdir -p /etc/systemd/system/rustdesk.service.d
printf '[Service]\nSystemCallErrorNumber=EPERM\n' > /etc/systemd/system/rustdesk.service.d/eperm.conf
systemctl daemon-reload
systemctl restart rustdesk
sleep 4
systemctl show rustdesk -p SystemCallErrorNumber
ss -ltn | grep 21118
