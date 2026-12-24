#!/usr/bin/env bash
# ==============================================================================
# 02_setup_openvpn_pki.sh
# Cai dat OpenVPN + Easy-RSA PKI/TLS + tls-crypt + CRL + iptables Least-Privilege
# Su dung: sudo bash 02_setup_openvpn_pki.sh [SERVER_WAN_IP]
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[LOI] Vui long chay script bang sudo: sudo bash $0 [SERVER_WAN_IP]" >&2
  exit 1
fi

detect_wan_ip() {
  local ip_addr
  # Uu tien IP dai Host-Only cua VirtualBox (192.168.56.x)
  ip_addr="$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.56\./ {split($4,a,"/"); print a[1]; exit}')"
  if [[ -n "${ip_addr}" ]]; then
    echo "${ip_addr}"
    return 0
  fi
  # Fallback: lay IP khac loopback, khac tun0, khac veth-gw
  ip_addr="$(ip -4 -o addr show | awk '$2 !~ /^(lo|tun|veth-gw)/ {split($4,a,"/"); print a[1]; exit}')"
  if [[ -n "${ip_addr}" ]]; then
    echo "${ip_addr}"
    return 0
  fi
  return 1
}

SERVER_IP="${1:-}"
if [[ -z "${SERVER_IP}" ]]; then
  if ! SERVER_IP="$(detect_wan_ip)"; then
    echo "[LOI] Khong tu dong nhan dien duoc IP WAN cua Server. Hay truyen thu cong: sudo bash $0 <SERVER_IP>" >&2
    exit 1
  fi
fi

echo "[INFO] Su dung IP cong OpenVPN (remote): ${SERVER_IP}:1194 (UDP)"

echo "[1/7] Cai dat cac goi can thiet (openvpn, easy-rsa, iptables, tcpdump, curl)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections
echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections
apt-get install -y openvpn easy-rsa iptables iptables-persistent tcpdump curl openssl

echo "[2/7] Xay dung he thong PKI & Chung chi so (Root CA, Server, client1, client2)..."
rm -rf /etc/openvpn/easy-rsa
make-cadir /etc/openvpn/easy-rsa
cd /etc/openvpn/easy-rsa

export EASYRSA_BATCH=1
export EASYRSA_ALGO="ec"
export EASYRSA_CURVE="prime256v1"

./easyrsa init-pki
EASYRSA_REQ_CN="TechCorp-Root-CA" ./easyrsa build-ca nopass
./easyrsa build-server-full server nopass
./easyrsa build-client-full client1 nopass
./easyrsa build-client-full client2 nopass
./easyrsa gen-crl

echo "[3/7] Tao khoa doi xung tls-crypt va phan quyen chuan cho /etc/openvpn/server..."
mkdir -p /etc/openvpn/server /var/log/openvpn
if openvpn --genkey secret /etc/openvpn/server/tc.key 2>/dev/null; then
  true
else
  openvpn --genkey --secret /etc/openvpn/server/tc.key
fi

cp /etc/openvpn/easy-rsa/pki/ca.crt /etc/openvpn/server/ca.crt
cp /etc/openvpn/easy-rsa/pki/issued/server.crt /etc/openvpn/server/server.crt
cp /etc/openvpn/easy-rsa/pki/private/server.key /etc/openvpn/server/server.key
cp /etc/openvpn/easy-rsa/pki/crl.pem /etc/openvpn/server/crl.pem

# Quan trong: OpenVPN chay duoi user nobody:nogroup can doc duoc crl.pem, ca.crt, server.crt
chmod 755 /etc/openvpn/server
chmod 600 /etc/openvpn/server/server.key /etc/openvpn/server/tc.key
chmod 644 /etc/openvpn/server/ca.crt /etc/openvpn/server/server.crt /etc/openvpn/server/crl.pem

echo "[4/7] Ghi cau hinh OpenVPN Server (/etc/openvpn/server/server.conf)..."
cat <<'EOF' > /etc/openvpn/server/server.conf
# ==============================================================================
# TechCorp Client-to-Site OpenVPN Server Configuration
# ==============================================================================
port 1194
proto udp
dev tun
topology subnet

# Dai IP ao cua duong ham VPN (Tunnel Subnet)
server 10.8.0.0 255.255.255.0

# Split-Tunneling: Chi day route mang noi bo cong ty (10.10.20.0/24) qua VPN.
# (Neu muon Full-Tunneling toan bo Internet qua VPN, thay dong duoi bang:
#  push "redirect-gateway def1 bypass-dhcp"
#  push "dhcp-option DNS 1.1.1.1")
push "route 10.10.20.0 255.255.255.0"

# PKI & Xac thuc 2 chieu (Mutual TLS) + CRL
ca /etc/openvpn/server/ca.crt
cert /etc/openvpn/server/server.crt
key /etc/openvpn/server/server.key
dh none
crl-verify /etc/openvpn/server/crl.pem

# Bao mat Control Channel (chong DoS, Port Scan, MITM) & Data Channel (AEAD)
tls-crypt /etc/openvpn/server/tc.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256

# Duy tri ket noi & giam dac quyen (Least Privilege)
keepalive 10 120
user nobody
group nogroup
persist-key
persist-tun

# Ghi log & Management Interface phuc vu Admin Portal
management 127.0.0.1 7505
status /var/log/openvpn/openvpn-status.log 5
log-append /var/log/openvpn/openvpn.log
verb 3
explicit-exit-notify 1
EOF

echo "[5/7] Cau hinh tuong lua iptables (chain VPN_SITE_FW) theo nguyen tac Least Privilege..."
# Dam bao ip_forward bat
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Tao hoac lam sach chain VPN_SITE_FW (idempotent)
iptables -N VPN_SITE_FW 2>/dev/null || iptables -F VPN_SITE_FW

# Go lien ket cu trong FORWARD neu co
while iptables -C FORWARD -o veth-gw -j VPN_SITE_FW 2>/dev/null; do
  iptables -D FORWARD -o veth-gw -j VPN_SITE_FW
done
while iptables -C FORWARD -i veth-gw -j VPN_SITE_FW 2>/dev/null; do
  iptables -D FORWARD -i veth-gw -j VPN_SITE_FW
done

# Quy tac trong VPN_SITE_FW:
# 1. Cho phep luu luong tra ve (ESTABLISHED, RELATED) tu mang noi bo ra tun0
iptables -A VPN_SITE_FW -i veth-gw -o tun0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# 2. Chi cho phep VPN client (tun0) truy cap Web Intranet 10.10.20.10:8080 va ICMP Ping
iptables -A VPN_SITE_FW -i tun0 -o veth-gw -d 10.10.20.10 -p tcp --dport 8080 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
iptables -A VPN_SITE_FW -i tun0 -o veth-gw -d 10.10.20.10 -p icmp -j ACCEPT
# 3. Ghi log va CHAN moi ket noi truc tiep tu WAN hoac cac cong khac vao mang noi bo
iptables -A VPN_SITE_FW -m limit --limit 10/min -j LOG --log-prefix "[VPN-FW-BLOCKED] " --log-level 4
iptables -A VPN_SITE_FW -j DROP

# Gan VPN_SITE_FW vao FORWARD
iptables -I FORWARD 1 -o veth-gw -j VPN_SITE_FW
iptables -I FORWARD 2 -i veth-gw -j VPN_SITE_FW

# Mo cong UDP 1194 tren INPUT (an toan ke ca khi INPUT policy la DROP)
iptables -C INPUT -p udp --dport 1194 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 1194 -j ACCEPT

# Luu cau hinh iptables qua reboot
netfilter-persistent save >/dev/null 2>&1 || true

echo "[6/7] Khoi dong dich vu openvpn-server@server..."
systemctl enable openvpn-server@server
systemctl restart openvpn-server@server
sleep 2
ip -4 addr show tun0

echo "[7/7] Xuat file cau hinh client1.ovpn va client2.ovpn (inline PKI + tls-crypt)..."
generate_ovpn() {
  local client_name="$1"
  local out_file="$2"
  cat <<EOF > "${out_file}"
client
dev tun
proto udp
remote ${SERVER_IP} 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
verb 3

<ca>
$(openssl x509 -in /etc/openvpn/easy-rsa/pki/ca.crt)
</ca>

<cert>
$(openssl x509 -in "/etc/openvpn/easy-rsa/pki/issued/${client_name}.crt")
</cert>

<key>
$(cat "/etc/openvpn/easy-rsa/pki/private/${client_name}.key")
</key>

<tls-crypt>
$(cat /etc/openvpn/server/tc.key)
</tls-crypt>
EOF
  chmod 600 "${out_file}"
}

mkdir -p /root/vpn-clients
generate_ovpn "client1" "/root/vpn-clients/client1.ovpn"
generate_ovpn "client2" "/root/vpn-clients/client2.ovpn"

TARGET_HOME=""
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  TARGET_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
  mkdir -p "${TARGET_HOME}/vpn-clients"
  cp /root/vpn-clients/client1.ovpn /root/vpn-clients/client2.ovpn "${TARGET_HOME}/vpn-clients/"
  chown -R "${SUDO_USER}:${SUDO_USER}" "${TARGET_HOME}/vpn-clients"
  chmod 600 "${TARGET_HOME}/vpn-clients/"*.ovpn
fi

echo ""
echo "=============================================================================="
echo "[HOAN THANH] OpenVPN Server & PKI da san sang tai ${SERVER_IP}:1194 (UDP)!"
echo "File cau hinh client da duoc tao:"
echo "  - /root/vpn-clients/client1.ovpn (va client2.ovpn)"
if [[ -n "${TARGET_HOME}" ]]; then
  echo "  - ${TARGET_HOME}/vpn-clients/client1.ovpn (va client2.ovpn)"
  echo ""
  echo "Tren Windows PowerShell, chay lenh sau de tai ve may:"
  echo "  scp ${SUDO_USER}@${SERVER_IP}:~/vpn-clients/*.ovpn ."
fi
echo "=============================================================================="
