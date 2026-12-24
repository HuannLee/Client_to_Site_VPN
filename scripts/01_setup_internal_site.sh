#!/usr/bin/env bash
# ==============================================================================
# 01_setup_internal_site.sh
# Tao mang noi bo cong ty co lap (Linux Network Namespace: site-lan 10.10.20.0/24)
# va chay Web Server noi bo (TechCorp Intranet) tai 10.10.20.10:8080
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[LOI] Vui long chay script bang sudo: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_SRC="${SCRIPT_DIR}/../site-app/intranet_server.py"
APP_DST="/opt/vpn-site/intranet_server.py"

if [[ ! -f "${APP_SRC}" ]]; then
  echo "[LOI] Khong tim thay ${APP_SRC}" >&2
  exit 1
fi

echo "[1/5] Bat IPv4 forwarding tren VPN Gateway..."
cat <<'EOF' > /etc/sysctl.d/99-openvpn-forward.conf
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null

echo "[2/5] Copy ung dung Intranet toi ${APP_DST}..."
mkdir -p /opt/vpn-site
cp "${APP_SRC}" "${APP_DST}"
chmod 755 "${APP_DST}"

echo "[3/5] Tao helper script khoi tao network namespace 'site-lan'..."
cat <<'EOF' > /usr/local/bin/start-internal-site.sh
#!/usr/bin/env bash
set -euo pipefail

# Don dep neu da ton tai tu lan chay truoc
ip netns delete site-lan 2>/dev/null || true
ip link delete veth-gw 2>/dev/null || true

# Tao namespace co lap site-lan va cap veth pair
ip netns add site-lan
ip link add veth-gw type veth peer name veth-srv
ip link set veth-srv netns site-lan

# Cau hinh phia VPN Gateway
ip addr add 10.10.20.1/24 dev veth-gw
ip link set veth-gw up

# Cau hinh phia Internal Site Server
ip netns exec site-lan ip link set lo up
ip netns exec site-lan ip addr add 10.10.20.10/24 dev veth-srv
ip netns exec site-lan ip link set veth-srv up
ip netns exec site-lan ip route add default via 10.10.20.1

exec ip netns exec site-lan /usr/bin/python3 /opt/vpn-site/intranet_server.py --host 10.10.20.10 --port 8080
EOF
chmod 755 /usr/local/bin/start-internal-site.sh

echo "[4/5] Cai dat systemd service vpn-internal-site.service..."
cat <<'EOF' > /etc/systemd/system/vpn-internal-site.service
[Unit]
Description=TechCorp Isolated Internal Site (NetNS site-lan 10.10.20.10:8080)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/start-internal-site.sh
ExecStopPost=-/sbin/ip netns delete site-lan
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vpn-internal-site.service
systemctl restart vpn-internal-site.service
sleep 2

echo "[5/5] Kiem tra ket noi noi bo tu VPN Gateway toi 10.10.20.10..."
ping -c 2 10.10.20.10
echo ""
curl -fsS http://10.10.20.10:8080/api/secret
echo ""
echo "[OK] Mang noi bo site-lan (10.10.20.10:8080) da san sang!"
