# Đồ án Cuối kỳ: Building a Client-to-Site VPN (OpenVPN + PKI/TLS)

Bộ Lab thực hành **Client-to-Site VPN** hoàn chỉnh, chạy thật 100%, được thiết kế tối ưu cho **máy Windows của bạn** (đã có sẵn **Oracle VirtualBox 7.2**, không cần cài Docker hay khởi động lại máy để bật WSL2).

---

## 1. Lộ trình hoàn thành trọn vẹn trong 1 ngày (~4 giờ)

| Khung giờ | Công việc | Thời lượng |
|---|---|---|
| **Ca 1 (Chuẩn bị)** | Tải Ubuntu Server 24.04 LTS ISO + Cài **OpenVPN GUI** trên Windows | ~45 phút |
| **Ca 2 (Dựng VM)** | Tạo 1 máy ảo Ubuntu trên VirtualBox (2 card mạng: NAT + Host-Only) & cài OS | ~45 phút |
| **Ca 3 (Chạy Lab)** | Chạy 2 script `01_setup_internal_site.sh` & `02_setup_openvpn_pki.sh` trên Ubuntu | ~20 phút |
| **Ca 4 (Kiểm thử)** | Kéo `client1.ovpn`, `client2.ovpn` về Windows, test Before/After & bắt gói tin | ~45 phút |
| **Ca 5 (Ôn vấn đáp)** | Đọc kỹ tài liệu [GIAI_THICH_KY_THUAT_VA_VAN_DAP.md](docs/GIAI_THICH_KY_THUAT_VA_VAN_DAP.md) & tập thuyết trình thử 2 lượt | ~60 phút |

---

## 2. Kiến trúc mạng Client-to-Site VPN

```mermaid
flowchart LR
    WIN["Windows Remote Client\n(OpenVPN GUI)\nWAN: 192.168.56.1\nVPN tun: 10.8.0.2"]
    GW["Ubuntu VPN Gateway\nWAN (Host-Only): 192.168.56.x\nVPN tun0: 10.8.0.1\nLAN veth-gw: 10.10.20.1\nFirewall: VPN_SITE_FW"]
    LAN["Isolated Corporate Site LAN\n(Linux NetNS: site-lan)\nveth-srv: 10.10.20.10:8080\nTechCorp Intranet Server"]

    WIN -- "1. Encrypted UDP:1194\n(TLS 1.2+ / AES-256-GCM / tls-crypt)" --> GW
    GW -- "2. Decrypted & Filtered\n(Only tun0 -> 10.10.20.10:8080 & ICMP)" --> LAN
```

### Bảng quy hoạch địa chỉ IP
| Thành phần | Giao diện | Địa chỉ IP | Vai trò |
|---|---|---|---|
| Windows Client (Physical Host) | VirtualBox Host-Only | `192.168.56.1` | Máy nhân viên làm việc từ xa (ngoài Internet/WAN) |
| Windows Client (Khi bật VPN) | OpenVPN Wintun (`tun`) | `10.8.0.2/24` | IP ảo trong đường hầm VPN |
| Ubuntu VPN Gateway (WAN) | `enp0s8` (Host-Only) | `192.168.56.x/24` | Cổng tiếp nhận kết nối VPN (UDP `1194`) |
| Ubuntu VPN Gateway (Internet) | `enp0s3` (NAT) | DHCP (`10.0.2.15`) | Dùng để tải gói `apt` khi cài đặt |
| Ubuntu VPN Gateway (Tunnel) | `tun0` | `10.8.0.1/24` | Đầu cuối đường hầm VPN phía Server |
| Ubuntu VPN Gateway (Site LAN) | `veth-gw` | `10.10.20.1/24` | Default Gateway của mạng nội bộ công ty |
| Internal Corporate Site | `veth-srv` (trong `site-lan`) | `10.10.20.10/24` | Web Server nội bộ **không lộ ra WAN** |

---

## 3. Hướng dẫn cài đặt từng bước trên Windows + VirtualBox

### Bước 1: Tải phần mềm cần thiết trên Windows
1. **Ubuntu Server 24.04 LTS ISO** (file nhẹ ~2.6 GB, không giao diện đồ họa, chạy rất nhanh):
   - Tải tại: https://ubuntu.com/download/server
2. **OpenVPN Community Client (OpenVPN GUI)** cho Windows:
   - Tải bộ cài `.msi` (64-bit) tại: https://openvpn.net/community-downloads/
3. *(Tùy chọn)* **Wireshark** (nếu muốn show giao diện đồ họa khi bắt gói tin, ngoài `tcpdump` có sẵn trên Ubuntu):
   - Tải tại: https://www.wireshark.org/download.html

> **Lưu ý dung lượng ổ đĩa**: Đảm bảo ổ đĩa chứa máy ảo VirtualBox còn trống ít nhất **15–20 GB**. (Nếu ổ `C:` đầy, hãy đặt thư mục máy ảo sang ổ khác trong *VirtualBox -> File -> Preferences -> General -> Default Machine Folder*).

### Bước 2: Tạo máy ảo Ubuntu Server trên VirtualBox
1. Mở **Oracle VirtualBox**, bấm **New**:
   - **Name**: `Ubuntu-VPN-Gateway`
   - **ISO Image**: Chọn file `ubuntu-24.04.x-live-server-amd64.iso` vừa tải.
   - **Skip Unattended Installation**: Tích chọn để tự cấu hình mạng/SSH chuẩn xác (hoặc dùng Unattended cũng được nhưng nhớ bật SSH).
   - **Memory**: `2048 MB` (2 GB RAM), **Processors**: `2 CPU`, **Hard Disk**: `15 GB`.
2. Vào **Settings -> Network** của máy ảo vừa tạo:
   - **Adapter 1**: Tích *Enable Network Adapter*, Attached to: **NAT** (để máy ảo có Internet tải gói `openvpn`, `easy-rsa`).
   - **Adapter 2**: Tích *Enable Network Adapter*, Attached to: **Host-only Adapter** (Name: `VirtualBox Host-Only Ethernet Adapter`).
     *(Nếu chưa thấy Host-Only Adapter, vào VirtualBox -> File -> Tools -> Network Manager -> Create để tạo 1 cái với dải `192.168.56.1/24`)*.
3. Khởi động máy ảo và cài đặt Ubuntu Server:
   - Chọn **Install OpenSSH Server** (bấm phím `Space` để đánh dấu `[X]`) khi trình cài đặt hỏi, giúp bạn copy file và SSH từ Windows PowerShell cực nhanh.
   - Đặt username ví dụ: `vpnadmin`.
4. Sau khi cài xong và đăng nhập, kiểm tra IP Host-Only của Ubuntu:
   ```bash
   ip -4 -br addr show
   ```
   Ghi nhớ IP có dạng `192.168.56.xxx` (ví dụ `192.168.56.101`).

### Bước 3: Đưa thư mục Lab vào Ubuntu và chạy Script tự động
Mở **Windows PowerShell** tại thư mục `client-to-site-vpn-lab` và copy toàn bộ project lên Ubuntu (thay `vpnadmin` và `192.168.56.101` theo máy bạn):
```powershell
scp -r . vpnadmin@192.168.56.101:~/client-to-site-vpn-lab
```

SSH vào Ubuntu từ PowerShell:
```powershell
ssh vpnadmin@192.168.56.101
```

Trên Ubuntu, chạy lần lượt 2 script:
```bash
cd ~/client-to-site-vpn-lab/scripts
sudo bash 01_setup_internal_site.sh
sudo bash 02_setup_openvpn_pki.sh
```
*Chỉ mất ~1–2 phút, script sẽ tự dựng mạng nội bộ `site-lan`, cài OpenVPN, tạo Root CA + Server/Client Cert + `tls-crypt` + `CRL`, cấu hình `iptables` và xuất ra `client1.ovpn`, `client2.ovpn`!*

### Bước 4: Tải file `.ovpn` về Windows và nhập vào OpenVPN GUI
Mở một cửa sổ **Windows PowerShell** (trên máy thật):
```powershell
mkdir C:\vpn-lab -Force
scp vpnadmin@192.168.56.101:~/vpn-clients/*.ovpn C:\vpn-lab\
```
1. Mở **OpenVPN GUI** trên Windows (biểu tượng ổ khóa ở khay hệ thống góc dưới bên phải).
2. Chuột phải vào biểu tượng OpenVPN GUI -> **Import -> Import file...** -> Chọn `C:\vpn-lab\client1.ovpn` (và làm tương tự với `client2.ovpn`).

---

## 4. Kịch bản Demo 5 bước ăn điểm tuyệt đối

1. **Bước 1 — Before VPN (Chứng minh mạng nội bộ được cô lập an toàn)**:
   - Đảm bảo OpenVPN GUI đang **Disconnected**.
   - Trên Windows PowerShell, chạy:
     ```powershell
     .\windows\demo_check.ps1
     ```
   - Kết quả: Không có IP `10.8.0.x`, không có route `10.10.20.0/24`, Ping và HTTP tới `10.10.20.10:8080` đều **BLOCKED / TIMEOUT**.
2. **Bước 2 — Kết nối Client-to-Site VPN & After VPN**:
   - Chuột phải OpenVPN GUI -> **Connect** với `client1`.
   - Chạy lại `.\windows\demo_check.ps1` -> Thấy IP `10.8.0.2`, route `10.10.20.0/24`, Ping thông và lấy được JSON bí mật từ `/api/secret` (hiện rõ `client_ip: 10.8.0.2`).
   - Mở trình duyệt truy cập `http://10.10.20.10:8080` -> Thấy giao diện **TechCorp Internal Site** báo xanh *"Connected via Encrypted OpenVPN Tunnel (tun0)"*.
3. **Bước 3 — Chứng minh mã hóa đường truyền (WAN vs `tun0`)**:
   - Trên Ubuntu Terminal 1: `sudo bash 04_verify_and_capture.sh capture-wan`
   - Trên Windows trình duyệt: Bấm nút **"Gửi dữ liệu qua VPN Tunnel"** trên form (chứa `admin` / `SecretVPN2026!`).
   - Cho thầy xem terminal `capture-wan`: Gói tin UDP cổng `1194` chỉ toàn dữ liệu mã hóa vô nghĩa, **không hề thấy chữ `SecretVPN2026!`**.
   - Chạy tiếp `sudo bash 04_verify_and_capture.sh capture-tun` và bấm gửi form lần nữa: Thấy rõ dữ liệu HTTP sau khi được VPN Gateway giải mã ở `tun0`.
4. **Bước 4 — Kiểm chứng Firewall Least Privilege (`VPN_SITE_FW`)**:
   - Chạy `sudo bash 04_verify_and_capture.sh status` để show bộ đếm gói tin `ACCEPT` (chỉ cổng `8080` & ICMP từ `tun0 -> veth-gw`) và `DROP` cho mọi truy cập trái phép.
5. **Bước 5 — Thu hồi chứng chỉ (Certificate Revocation - CRL)**:
   - Ngắt `client1`, kết nối thử `client2` -> Thành công.
   - Ngắt `client2`. Trên Ubuntu chạy:
     ```bash
     sudo bash 03_revoke_client.sh client2
     ```
   - Mở `sudo bash 04_verify_and_capture.sh logs` rồi kết nối lại `client2` trên Windows -> Server lập tức từ chối với lỗi `VERIFY ERROR` / `certificate revoked`!

---

## Cấu trúc thư mục Lab
- `site-app/intranet_server.py`: Web Server nội bộ (Python 3 thuần, không cần cài thư viện ngoài).
- `scripts/01_setup_internal_site.sh`: Dựng mạng nội bộ cô lập `site-lan` (`10.10.20.10:8080`) + systemd service.
- `scripts/02_setup_openvpn_pki.sh`: Dựng OpenVPN + PKI + `tls-crypt` + `CRL` + `iptables`.
- `scripts/03_revoke_client.sh`: Thu hồi chứng chỉ client và cập nhật CRL tức thời.
- `scripts/04_verify_and_capture.sh`: Xem trạng thái, firewall counters, bắt gói tin `tcpdump` WAN/TUN và xem log.
- `windows/demo_check.ps1`: Script PowerShell kiểm chứng Before/After trên Windows.
- `docs/GIAI_THICH_KY_THUAT_VA_VAN_DAP.md`: Giải thích lý thuyết chuyên sâu & 15 câu hỏi vấn đáp.
- `docker/`: Phương án dự phòng chạy bằng Docker Compose.
