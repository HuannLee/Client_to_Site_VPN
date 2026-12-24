#!/usr/bin/env bash
# ==============================================================================
# 05_setup_enterprise_portal.sh
# Nang cap len mo hinh Cong ty Vua (TechCorp Enterprise):
#   1. Bat OpenVPN Management Interface (127.0.0.1:7505) de Admin Portal ngat phien tuc thoi
#   2. Cap nhat TechCorp Intranet Portal (SQLite, Tai lieu mat, Danh ba, Su co IT, Audit)
#   3. Cai dat VPN Admin Management Portal (HTTPS :8443, ky boi TechCorp Root CA)
# Su dung: sudo bash 05_setup_enterprise_portal.sh [SERVER_WAN_IP]
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[LOI] Vui long chay script bang sudo: sudo bash $0 [SERVER_WAN_IP]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

INTRANET_SRC="${ROOT_DIR}/site-app/intranet_server.py"
ADMIN_SRC="${ROOT_DIR}/admin-portal/admin_server.py"

if [[ ! -f "${INTRANET_SRC}" || ! -f "${ADMIN_SRC}" ]]; then
  echo "[LOI] Khong tim thay ${INTRANET_SRC} hoac ${ADMIN_SRC}" >&2
  exit 1
fi

detect_wan_ip() {
  local ip_addr
  ip_addr="$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.56\./ {split($4,a,"/"); print a[1]; exit}')"
  if [[ -n "${ip_addr}" ]]; then
    echo "${ip_addr}"
    return 0
  fi
  ip_addr="$(ip -4 -o addr show | awk '$2 !~ /^(lo|tun|veth-gw)/ {split($4,a,"/"); print a[1]; exit}')"
  if [[ -n "${ip_addr}" ]]; then
    echo "${ip_addr}"
    return 0
  fi
  echo "192.168.56.101"
}

SERVER_IP="${1:-$(detect_wan_ip)}"
echo "[INFO] Trien khai TechCorp Enterprise Portal voi WAN IP: ${SERVER_IP}"

echo "[1/6] Bat OpenVPN Management Interface (127.0.0.1:7505)..."
OVPN_CONF="/etc/openvpn/server/server.conf"
if [[ -f "${OVPN_CONF}" ]]; then
  if ! grep -q "^management 127.0.0.1 7505" "${OVPN_CONF}"; then
    echo "management 127.0.0.1 7505" >> "${OVPN_CONF}"
  fi
  systemctl restart openvpn-server@server
  sleep 1
else
  echo "[CANH BAO] Chua thay ${OVPN_CONF}. Hay chay 02_setup_openvpn_pki.sh truoc neu chua cai OpenVPN."
fi

echo "[2/6] Cap nhat TechCorp Intranet Portal (/opt/vpn-site/intranet_server.py)..."
mkdir -p /opt/vpn-site /var/lib/vpn-site
cp "${INTRANET_SRC}" /opt/vpn-site/intranet_server.py
chmod 755 /opt/vpn-site/intranet_server.py

START_SITE_SCRIPT="/usr/local/bin/start-internal-site.sh"
if [[ -f "${START_SITE_SCRIPT}" ]]; then
  if ! grep -q -- "--db /var/lib/vpn-site/intranet.db" "${START_SITE_SCRIPT}"; then
    sed -i 's|intranet_server.py --host 10.10.20.10 --port 8080|intranet_server.py --host 10.10.20.10 --port 8080 --db /var/lib/vpn-site/intranet.db|' "${START_SITE_SCRIPT}"
  fi
fi
systemctl restart vpn-internal-site.service
sleep 2

echo "[3/6] Cai dat VPN Admin Management Portal (/opt/vpn-admin/admin_server.py)..."
mkdir -p /opt/vpn-admin /var/lib/vpn-admin /etc/vpn-admin
cp "${ADMIN_SRC}" /opt/vpn-admin/admin_server.py
chmod 755 /opt/vpn-admin/admin_server.py

echo "[4/6] Tao chung chi HTTPS TLS cho VPN Admin Portal (ky boi TechCorp Root CA)..."
CA_CRT="/etc/openvpn/easy-rsa/pki/ca.crt"
CA_KEY="/etc/openvpn/easy-rsa/pki/private/ca.key"
ADMIN_KEY="/etc/vpn-admin/admin.key"
ADMIN_CSR="/etc/vpn-admin/admin.csr"
ADMIN_CRT="/etc/vpn-admin/admin.crt"
SAN_EXT="/etc/vpn-admin/admin_san.ext"

cat <<EOF > "${SAN_EXT}"
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:${SERVER_IP},IP:127.0.0.1,DNS:vpn-admin.techcorp.local
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${ADMIN_KEY}"
if [[ -f "${CA_CRT}" && -f "${CA_KEY}" ]]; then
  openssl req -new -key "${ADMIN_KEY}" -subj "/CN=vpn-admin.techcorp.local/O=TechCorp/OU=IT-Security" -out "${ADMIN_CSR}"
  openssl x509 -req -in "${ADMIN_CSR}" -CA "${CA_CRT}" -CAkey "${CA_KEY}" -CAcreateserial \
    -out "${ADMIN_CRT}" -days 825 -sha256 -extfile "${SAN_EXT}"
  rm -f "${ADMIN_CSR}"
else
  openssl req -new -x509 -key "${ADMIN_KEY}" -subj "/CN=vpn-admin.techcorp.local/O=TechCorp" \
    -out "${ADMIN_CRT}" -days 825 -sha256 -extensions v3_req
fi
chmod 600 "${ADMIN_KEY}"
chmod 644 "${ADMIN_CRT}"

echo "[5/6] Mo cong TCP 8443 cho VPN Admin Portal & tao systemd service..."
iptables -C INPUT -p tcp --dport 8443 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 8443 -j ACCEPT
netfilter-persistent save >/dev/null 2>&1 || true

cat <<EOF > /etc/systemd/system/vpn-admin-portal.service
[Unit]
Description=TechCorp VPN Admin Management Portal (HTTPS :8443)
After=network.target openvpn-server@server.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/vpn-admin/admin_server.py --host 0.0.0.0 --port 8443 --cert /etc/vpn-admin/admin.crt --key /etc/vpn-admin/admin.key --db /var/lib/vpn-admin/vpn_admin.db --server-wan-ip ${SERVER_IP}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vpn-admin-portal.service
systemctl restart vpn-admin-portal.service
sleep 2

echo "[6/6] Kiem tra trang thai 2 cong thong tin & Management Socket..."
curl -fsS http://10.10.20.10:8080/api/secret | head -n 5
echo ""
curl -kfsS https://127.0.0.1:8443/health
echo ""
ss -tlnp | grep -E "7505|8443" || true

echo ""
echo "=============================================================================="
echo "[HOAN THANH] He thong TechCorp Enterprise VPN da san sang!"
echo ""
echo "1. VPN Admin Management Portal (Quan tri PKI, Cap/Thu hoi, Firewall, Logs):"
echo "   URL: https://${SERVER_IP}:8443"
echo "   Tai khoan: admin / TechCorp@2026"
echo "   (Trinh duyet se hoi canh bao chung chi noi bo -> chon Advanced -> Proceed)"
echo ""
echo "2. TechCorp Enterprise Intranet (Chi truy cap duoc khi bat VPN!):"
echo "   URL: http://10.10.20.10:8080"
echo "   Tai khoan mau: nhanvien@techcorp.vn / SecretVPN2026!"
echo "=============================================================================="
