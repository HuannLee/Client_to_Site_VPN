#!/usr/bin/env bash
# ==============================================================================
# 04_verify_and_capture.sh
# Cong cu kiem tra trang thai VPN, Firewall va bat goi tin chung minh ma hoa
# Su dung: sudo bash 04_verify_and_capture.sh [status|capture-wan|capture-tun|logs]
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[LOI] Vui long chay script bang sudo: sudo bash $0 [status|capture-wan|capture-tun|logs]" >&2
  exit 1
fi

detect_wan_if() {
  local ifname
  ifname="$(ip -4 -o addr show | awk '$4 ~ /^192\.168\.56\./ {print $2; exit}')"
  if [[ -n "${ifname}" ]]; then
    echo "${ifname}"
    return 0
  fi
  ip -4 -o addr show | awk '$2 !~ /^(lo|tun|veth-gw)/ {print $2; exit}'
}

CMD="${1:-status}"

case "${CMD}" in
  status)
    echo "=== 1. GIAO DIEN MANG TREN VPN GATEWAY ==="
    ip -4 -br addr show
    echo ""
    echo "=== 2. GIAO DIEN TRONG NAMESPACE NOI BO (site-lan) ==="
    ip netns exec site-lan ip -4 -br addr show
    echo ""
    echo "=== 3. CLIENT DANG KET NOI VPN ==="
    if [[ -f /var/log/openvpn/openvpn-status.log ]]; then
      cat /var/log/openvpn/openvpn-status.log
    else
      echo "(Chua co file openvpn-status.log)"
    fi
    echo ""
    echo "=== 4. BO DEM TUONG LUA VPN_SITE_FW ==="
    iptables -L VPN_SITE_FW -v -n
    ;;
  capture-wan)
    WAN_IF="$(detect_wan_if)"
    rm -f /tmp/wan_encrypted.pcap
    echo "[INFO] Dang bat 15 goi tin UDP/1194 tren giao dien WAN '${WAN_IF}' (Ciphertext)..."
    echo "[INFO] Hay mo trinh duyet tren Windows dang nhap http://10.10.20.10:8080/login hoac duyet web noi bo!"
    tcpdump -Z root -i "${WAN_IF}" -n udp port 1194 -X -c 15 -w /tmp/wan_encrypted.pcap || true
    echo "[INFO] Xem nhanh noi dung da bat (chi toan du lieu ma hoa):"
    tcpdump -r /tmp/wan_encrypted.pcap -X -c 5
    ;;
  capture-tun)
    rm -f /tmp/tun_decrypted.pcap
    echo "[INFO] Dang bat 20 goi tin ben trong duong ham 'tun0' toi 10.10.20.10 (Plaintext sau giai ma)..."
    echo "[INFO] Hay mo trinh duyet tren Windows dang nhap http://10.10.20.10:8080/login ngay bay gio!"
    tcpdump -Z root -i tun0 -n -A host 10.10.20.10 -c 20 -w /tmp/tun_decrypted.pcap || true
    echo "[INFO] Xem nhanh noi dung da giai ma tren tun0:"
    tcpdump -r /tmp/tun_decrypted.pcap -A -c 10
    ;;
  logs)
    echo "[INFO] Theo doi OpenVPN log (/var/log/openvpn/openvpn.log) - Nhan Ctrl+C de dung:"
    tail -n 30 -f /var/log/openvpn/openvpn.log
    ;;
  *)
    echo "Su dung: sudo bash $0 [status|capture-wan|capture-tun|logs]"
    exit 1
    ;;
esac
