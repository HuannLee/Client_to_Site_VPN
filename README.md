# Đồ án Cuối kỳ: TechCorp Enterprise Client-to-Site VPN (OpenVPN + PKI/TLS + Admin Portal)

Hệ thống **Client-to-Site VPN quy mô công ty vừa (Mid-Size Enterprise)** chạy thật 100% trên Windows + Ubuntu VirtualBox, tách biệt rõ **Management Plane (VPN Admin Portal HTTPS)** và **Data Plane (Corporate Intranet sau đường hầm VPN)**.

---

## 1. Kiến trúc hệ thống (Separation of Duties)

```mermaid
flowchart LR
    WIN["Windows Remote Client\n(OpenVPN GUI + Browser)\nWAN: 192.168.56.1\nVPN tun: 10.8.0.x"]
    GW["Ubuntu VPN Gateway (192.168.56.101)\n- OpenVPN UDP:1194 + Mgmt 127.0.0.1:7505\n- VPN Admin Portal HTTPS:8443\n- Firewall: VPN_SITE_FW (Least Privilege)"]
    LAN["Isolated Corporate Site LAN\n(Linux NetNS: site-lan)\n10.10.20.10:8080\nTechCorp Intranet + SQLite"]

    WIN -- "1. Quan tri PKI / CRL / Firewall\n(HTTPS :8443 - TechCorp Root CA)" --> GW
    WIN -- "2. Encrypted VPN Tunnel\n(UDP:1194 | TLS 1.2+ | AES-256-GCM | tls-crypt)" --> GW
    GW -- "3. Decrypted & Filtered (No NAT)\n(Only tun0 -> 10.10.20.10:8080 & ICMP)" --> LAN
```

### Hai cổng Web thực tế của doanh nghiệp
1. **VPN Admin Management Portal (`https://192.168.56.101:8443`)** — Dành cho IT Security Admin:
   - Đăng nhập bảo mật (`admin` / `TechCorp@2026`, PBKDF2-SHA256 + CSRF + HTTPS ký bởi TechCorp Root CA).
   - Giám sát phiên VPN đang Online theo thời gian thực qua **OpenVPN Management Interface (`127.0.0.1:7505`)**.
   - **Cấp chứng chỉ VPN mới** cho nhân viên (sinh ECDSA P-256 + xuất file `.ovpn` tải trực tiếp về máy).
   - **Thu hồi & Ngắt phiên tức thời (Revoke & Kick)**: cập nhật `crl.pem` và đá văng phiên đang kết nối ngay lập tức.
   - Xem bộ đếm tường lửa `VPN_SITE_FW`, Root CA, CRL và Nhật ký quản trị.
2. **TechCorp Enterprise Intranet (`http://10.10.20.10:8080`)** — Dành cho nhân viên (chỉ vào được khi bật VPN):
   - Đăng nhập nhân viên (`nhanvien@techcorp.vn` / `SecretVPN2026!`, `ketoan@techcorp.vn` / `TechCorp@123`, `admin@techcorp.vn` / `Admin@2026`).
   - **Kho Tài liệu Mật**: xem, tải xuống, tải lên tài liệu nội bộ (`TỐI MẬT` / `NỘI BỘ`).
   - **Danh bạ Nhân viên**: tra cứu phòng ban, máy lẻ, VPN Common Name.
   - **Yêu cầu IT & Sự cố Bảo mật**: gửi phiếu báo mất laptop yêu cầu khóa VPN khẩn cấp.
   - **Nhật ký Truy cập (Audit Log)**: ghi nhận chính xác Client VPN IP (`10.8.0.x`) nhờ kiến trúc không NAT.

---

## 2. Triển khai & Nâng cấp nhanh trên máy ảo Ubuntu đang chạy

Nếu bạn đã dựng xong `01_setup_internal_site.sh` và `02_setup_openvpn_pki.sh` trước đó, chỉ cần **2 bước** để nâng cấp lên bản Enterprise hoàn chỉnh:

1. **Từ Windows PowerShell**, đồng bộ code mới lên Ubuntu (`192.168.56.101`):
   ```powershell
   cd C:\DontTouchMe\Year_4_HK1\CyberSecurity\VPN
   scp -r . vpnadmin@192.168.56.101:~/vpn-lab
   ```
2. **SSH vào Ubuntu** và chạy 1 lệnh nâng cấp duy nhất:
   ```bash
   ssh vpnadmin@192.168.56.101
   cd ~/vpn-lab/scripts
   sudo bash 05_setup_enterprise_portal.sh
   ```

*(Nếu dựng mới hoàn toàn từ đầu trên Ubuntu trắng, chạy lần lượt: `01_setup_internal_site.sh` → `02_setup_openvpn_pki.sh` → `05_setup_enterprise_portal.sh`).*

---

## 3. Hướng dẫn Demo nhanh

Xem kịch bản Demo 5 cảnh gói gọn trong 1 trang tại [DEMO_CHEATSHEET.txt](DEMO_CHEATSHEET.txt) và tài liệu ôn vấn đáp chuyên sâu tại [docs/GIAI_THICH_KY_THUAT_VA_VAN_DAP.md](docs/GIAI_THICH_KY_THUAT_VA_VAN_DAP.md).

---

## Cấu trúc thư mục
- `admin-portal/admin_server.py`: Web Admin Management Portal (HTTPS `:8443`, PKI, CRL, Kick, Firewall, Logs).
- `site-app/intranet_server.py`: Web Intranet Công ty (`10.10.20.10:8080`, SQLite, Tài liệu, Danh bạ, Tickets, Audit).
- `scripts/01_setup_internal_site.sh`..`05_setup_enterprise_portal.sh`: Bộ script tự động dựng và nâng cấp hệ thống.
- `windows/demo_check.ps1`: Script kiểm chứng Before/After trên Windows.
- `DEMO_CHEATSHEET.txt`: Bảng tóm tắt kịch bản demo 1 trang.
- `docs/GIAI_THICH_KY_THUAT_VA_VAN_DAP.md`: Phân tích kỹ thuật chuyên sâu & 18 câu hỏi vấn đáp.
- `docker/`: Phương án dự phòng chạy bằng Docker Compose.
