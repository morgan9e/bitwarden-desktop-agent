#!/bin/bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local/bin}"
BIND="${BIND:-tailscale0:8787}"
STATE="/var/lib/bw-key"
SVC_USER="bwkey"
UNIT="/etc/systemd/system/bw-keyd.service"

cd "$(dirname "$0")"

[ "$(id -u)" -eq 0 ] || { echo "install-server: run as root" >&2; exit 1; }
for b in bw-keyd bw-keyctl; do
    [ -f "$b" ] || { echo "install-server: ./$b not found" >&2; exit 1; }
done

getent passwd "$SVC_USER" >/dev/null ||
    useradd --system --no-create-home --shell "$(command -v nologin || echo /usr/sbin/nologin)" "$SVC_USER"

install -d -m 755 "$PREFIX"
install -m 755 bw-keyd bw-keyctl "$PREFIX/"

cat > "$UNIT" <<EOF
[Unit]
Description=bw-agent key server
After=network-online.target tailscaled.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=$SVC_USER
ExecStart=$PREFIX/bw-keyd --bind $BIND --state $STATE
Restart=on-failure
RestartSec=5

StateDirectory=bw-key
StateDirectoryMode=0700
UMask=0077

CapabilityBoundingSet=
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable bw-keyd
systemctl restart bw-keyd
sleep 1
systemctl --no-pager --lines=5 status bw-keyd || true

echo
echo "admin as the service user:  sudo -u $SVC_USER $PREFIX/bw-keyctl list"
