#!/usr/bin/env bash
# ==============================================================================
# 03_revoke_client.sh
# Thu hoi chung chi so cua mot VPN Client va cap nhat CRL (Certificate Revocation List)
# Su dung: sudo bash 03_revoke_client.sh client2
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[LOI] Vui long chay script bang sudo: sudo bash $0 <client_name>" >&2
  exit 1
fi

CLIENT_NAME="${1:-}"
if [[ -z "${CLIENT_NAME}" ]]; then
  echo "Su dung: sudo bash $0 <client_name>"
  echo "Vi du demo thu hoi chung chi: sudo bash $0 client2"
  exit 1
fi

EASYRSA_DIR="/etc/openvpn/easy-rsa"
if [[ ! -d "${EASYRSA_DIR}/pki" ]]; then
  echo "[LOI] Chua khoi tao PKI tai ${EASYRSA_DIR}. Hay chay 02_setup_openvpn_pki.sh truoc." >&2
  exit 1
fi

cd "${EASYRSA_DIR}"
export EASYRSA_BATCH=1

echo "[1/3] Dang thu hoi chung chi cho '${CLIENT_NAME}'..."
./easyrsa revoke "${CLIENT_NAME}"

echo "[2/3] Dang tao danh sach thu hoi chung chi moi (CRL)..."
./easyrsa gen-crl
cp "${EASYRSA_DIR}/pki/crl.pem" /etc/openvpn/server/crl.pem
chmod 644 /etc/openvpn/server/crl.pem

echo "[3/3] Noi dung CRL hien tai (/etc/openvpn/server/crl.pem):"
openssl crl -in /etc/openvpn/server/crl.pem -text -noout | grep -A 6 "Revoked Certificates" || true

echo ""
echo "[OK] Da thu hoi chung chi '${CLIENT_NAME}'!"
echo "OpenVPN Server tu dong kiem tra crl-verify ma khong can khoi dong lai."
echo "Hay thu ket noi lai '${CLIENT_NAME}.ovpn' tu Windows de thay Server tu choi (VERIFY ERROR / certificate revoked)."
