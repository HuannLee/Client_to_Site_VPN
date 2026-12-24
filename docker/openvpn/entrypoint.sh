#!/usr/bin/env bash
set -euo pipefail

OVPN_DATA="/etc/openvpn/server"
EASYRSA_DIR="${OVPN_DATA}/easy-rsa"
CLIENT_DIR="/clients"
SERVER_HOST="${OVPN_SERVER_HOST:-127.0.0.1}"

mkdir -p "${OVPN_DATA}" "${CLIENT_DIR}" /var/log/openvpn

if [[ ! -f "${OVPN_DATA}/server.conf" ]]; then
  echo "[Docker OpenVPN] Khoi tao PKI & chung chi lan dau..."
  make-cadir "${EASYRSA_DIR}"
  cd "${EASYRSA_DIR}"
  export EASYRSA_BATCH=1
  export EASYRSA_ALGO="ec"
  export EASYRSA_CURVE="prime256v1"

  ./easyrsa init-pki
  EASYRSA_REQ_CN="TechCorp-Root-CA" ./easyrsa build-ca nopass
  ./easyrsa build-server-full server nopass
  ./easyrsa build-client-full client1 nopass
  ./easyrsa build-client-full client2 nopass
  ./easyrsa gen-crl

  if openvpn --genkey secret "${OVPN_DATA}/tc.key" 2>/dev/null; then
    true
  else
    openvpn --genkey --secret "${OVPN_DATA}/tc.key"
  fi

  cp "${EASYRSA_DIR}/pki/ca.crt" "${OVPN_DATA}/ca.crt"
  cp "${EASYRSA_DIR}/pki/issued/server.crt" "${OVPN_DATA}/server.crt"
  cp "${EASYRSA_DIR}/pki/private/server.key" "${OVPN_DATA}/server.key"
  cp "${EASYRSA_DIR}/pki/crl.pem" "${OVPN_DATA}/crl.pem"
  chmod 644 "${OVPN_DATA}/ca.crt" "${OVPN_DATA}/server.crt" "${OVPN_DATA}/crl.pem"
  chmod 600 "${OVPN_DATA}/server.key" "${OVPN_DATA}/tc.key"

  cat <<EOF > "${OVPN_DATA}/server.conf"
port 1194
proto udp
dev tun
topology subnet
server 10.8.0.0 255.255.255.0
push "route 10.10.20.0 255.255.255.0"
ca ${OVPN_DATA}/ca.crt
cert ${OVPN_DATA}/server.crt
key ${OVPN_DATA}/server.key
dh none
crl-verify ${OVPN_DATA}/crl.pem
tls-crypt ${OVPN_DATA}/tc.key
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
keepalive 10 120
persist-key
persist-tun
status /var/log/openvpn/openvpn-status.log 5
verb 3
EOF

  for c in client1 client2; do
    cat <<EOF > "${CLIENT_DIR}/${c}.ovpn"
client
dev tun
proto udp
remote ${SERVER_HOST} 1194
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
$(openssl x509 -in "${EASYRSA_DIR}/pki/ca.crt")
</ca>

<cert>
$(openssl x509 -in "${EASYRSA_DIR}/pki/issued/${c}.crt")
</cert>

<key>
$(cat "${EASYRSA_DIR}/pki/private/${c}.key")
</key>

<tls-crypt>
$(cat "${OVPN_DATA}/tc.key")
</tls-crypt>
EOF
  done
fi

# Firewall & NAT tu tun0 (10.8.0.0/24) vao mang site_lan (10.10.20.0/24)
iptables -F FORWARD || true
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i tun0 -d 10.10.20.10 -p tcp --dport 8080 -j ACCEPT
iptables -A FORWARD -i tun0 -d 10.10.20.10 -p icmp -j ACCEPT
iptables -A FORWARD -j DROP
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -d 10.10.20.0/24 -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -d 10.10.20.0/24 -j MASQUERADE

exec openvpn --config "${OVPN_DATA}/server.conf"
