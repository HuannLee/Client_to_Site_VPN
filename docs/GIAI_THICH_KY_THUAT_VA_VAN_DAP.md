# Giải thích Kỹ thuật Chuyên sâu & Bộ Câu hỏi Vấn đáp (Client-to-Site VPN)

Tài liệu này giúp bạn nắm vững toàn bộ bản chất **An toàn hệ thống thông tin** đằng sau bài Lab, kịch bản thuyết trình 10 phút, và trả lời tự tin mọi câu hỏi vấn đáp của giảng viên.

---

## PHẦN 1: TỔNG QUAN VỀ VPN & MÔ HÌNH CLIENT-TO-SITE

### 1.1. VPN (Virtual Private Network) là gì?
**VPN (Mạng riêng ảo)** là công nghệ thiết lập một kết nối mạng logic an toàn (gọi là **Tunnel — đường hầm**) đi xuyên qua một hạ tầng mạng công cộng không đáng tin cậy (như Internet). Thay vì phải thuê đường truyền riêng vật lý (Leased Line) tốn kém, VPN sử dụng kỹ thuật **Đóng gói (Encapsulation)** và **Mã hóa (Encryption)** để biến mạng Internet công cộng thành một đường truyền riêng tư.

### 1.2. VPN giải quyết bộ 3 nguyên lý CIA (Confidentiality, Integrity, Authentication) như thế nào?
1. **Confidentiality (Tính bí mật)**: Toàn bộ gói tin IP nội bộ (gồm cả địa chỉ IP đích nội bộ và dữ liệu ứng dụng) được mã hóa bằng thuật toán đối xứng mạnh (`AES-256-GCM`). Kẻ nghe lén trên đường truyền (Sniffing / MITM) chỉ thấy các gói UDP mã hóa vô nghĩa.
2. **Integrity (Tính toàn vẹn)**: Sử dụng cơ chế **AEAD (Authenticated Encryption with Associated Data)** của `AES-GCM` (hoặc HMAC-SHA256). Mọi sự chỉnh sửa dù chỉ 1 bit trên đường truyền đều bị phát hiện và loại bỏ gói tin ngay lập tức. Kèm theo **Packet ID & Sliding Window** để chống tấn công phát lại (*Replay Attack*).
3. **Authentication (Tính xác thực)**: Sử dụng **hạ tầng khóa công khai (PKI)** và **Mutual TLS (mTLS)** — cả Server và Client đều phải xuất trình chứng chỉ số X.509 hợp lệ được ký bởi cùng một **Root CA** nội bộ, loại bỏ hoàn toàn nguy cơ giả mạo danh tính hoặc giả mạo VPN Server.

### 1.3. So sánh Client-to-Site VPN vs. Site-to-Site VPN

| Tiêu chí | Client-to-Site VPN (Remote Access) | Site-to-Site VPN |
|---|---|---|
| **Mục đích** | Kết nối **người dùng đơn lẻ** (laptop, điện thoại làm việc từ xa) vào mạng nội bộ công ty. | Kết nối **hai hoặc nhiều mạng LAN cố định** (ví dụ: Trụ sở chính <-> Chi nhánh). |
| **Phần mềm đầu cuối** | Cần cài **VPN Client** (OpenVPN GUI, WireGuard...) trên máy người dùng. | Không cần cài trên máy nhân viên; xử lý trực tiếp tại **VPN Gateway / Router** ở hai đầu. |
| **IP nguồn truy cập LAN** | Client nhận IP ảo từ dải tunnel (`10.8.0.x`). | Các máy ở Site A giữ nguyên IP LAN A khi đi sang LAN B. |
| **Giao thức phổ biến** | OpenVPN (TLS/SSL), WireGuard, IKEv2/IPsec, SSTP. | IPsec (IKEv1/IKEv2), OpenVPN Peer-to-Peer, WireGuard. |

---

## PHẦN 2: PHÂN TÍCH KỸ THUẬT TRONG BÀI LAB OPENVPN

### 2.1. Tại sao dùng chế độ `dev tun` (Layer 3) thay vì `dev tap` (Layer 2)?
- **`tun` (Network Tunnel - Layer 3)**: Chỉ đóng gói gói tin IP. Không truyền các gói tin Broadcast/Multicast (ARP, NetBIOS) vốn rất ồn ào trên mạng LAN -> **Hiệu năng cao, tiết kiệm băng thông, dễ định tuyến và dễ kiểm soát bằng Firewall**. Đây là chuẩn công nghiệp cho Client-to-Site VPN.
- **`tap` (Ethernet Bridge - Layer 2)**: Mô phỏng card mạng Ethernet ảo, truyền cả Ethernet Frame -> Tốn băng thông vì broadcast, chỉ dùng khi bắt buộc cần giao thức không định tuyến được ở Layer 3.

### 2.2. Tại sao dùng `proto udp` thay vì `proto tcp`? (Hiện tượng *TCP Meltdown*)
- Khi chạy **TCP bên trong TCP** (ví dụ: duyệt web HTTP/HTTPS chạy TCP, bọc trong đường hầm OpenVPN chạy TCP), nếu mạng Internet bị nghẽn và rớt gói:
  - Cả tầng TCP bên ngoài (OpenVPN) và tầng TCP bên trong (trình duyệt) **cùng phát hiện mất gói và cùng kích hoạt cơ chế truyền lại (Retransmission) & giảm tốc độ (Congestion Control)** độc lập với nhau -> Gây bùng nổ độ trễ và sụt giảm băng thông nghiêm trọng (**TCP-over-TCP Meltdown**).
- Dùng **UDP** ở tầng ngoài để OpenVPN đóng vai trò như một đường truyền không kết nối nhẹ nhàng; việc kiểm soát thứ tự và truyền lại giao hẳn cho tầng TCP bên trong (hoặc ứng dụng).

### 2.3. Kiến trúc 2 kênh của OpenVPN: Control Channel & Data Channel
1. **Control Channel (Kênh điều khiển)**:
   - Thiết lập phiên **Mutual TLS (mTLS 1.2+)** trên nền giao thức tin cậy do OpenVPN tự quản lý.
   - Sử dụng **ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)** để trao đổi khóa phiên, đảm bảo tính chất **Perfect Forward Secrecy (PFS)**: *Ngay cả khi kẻ tấn công đánh cắp được Private Key của Server trong tương lai, chúng cũng không thể giải mã lại lưu lượng VPN đã bắt giữ trong quá khứ.*
   - **Bảo vệ bằng `tls-crypt`**: Mã hóa và xác thực ngay cả các gói tin bắt tay TLS đầu tiên bằng Pre-shared Key (`tc.key`). Tác dụng:
     - Ngăn chặn quét cổng (Port Scanning) phát hiện dịch vụ OpenVPN (Server im lặng thả gói tin nếu không có chữ ký `tls-crypt` hợp lệ).
     - Chống tấn công DoS làm cạn kiệt CPU trong quá trình TLS Handshake.
     - Tăng cường lớp phòng thủ chống MITM trước khi TLS bắt đầu.
2. **Data Channel (Kênh dữ liệu)**:
   - Sau khi Control Channel xác thực xong và cấp phát Session Key, toàn bộ lưu lượng IP người dùng đi qua Data Channel.
   - Mã hóa bằng **AEAD (`AES-256-GCM`)**: Vừa mã hóa vừa tạo Authentication Tag trong một bước, nhanh hơn và an toàn hơn mô hình cũ (`AES-CBC + HMAC-SHA1`).

### 2.4. Split Tunneling vs. Full Tunneling
- **Split Tunneling (Đang dùng trong Lab)**: Server chỉ đẩy route mạng nội bộ (`push "route 10.10.20.0 255.255.255.0"`). Lưu lượng truy cập Internet thông thường (Google, YouTube) của nhân viên đi thẳng qua mạng nhà họ; **chỉ lưu lượng tới `10.10.20.0/24` mới chui vào đường hầm VPN**.
  - *Ưu điểm*: Giảm tải băng thông và CPU cho VPN Gateway công ty, tốc độ Internet của nhân viên không bị chậm.
  - *Nhược điểm bảo mật*: Nếu máy nhân viên bị nhiễm mã độc hoặc ngồi ở Wi-Fi công cộng không an toàn, lưu lượng Internet của họ không đi qua hệ thống lọc/IDS của công ty.
- **Full Tunneling**: Đẩy `push "redirect-gateway def1 bypass-dhcp"`, ép 100% lưu lượng (kể cả Internet) đi qua VPN Gateway để kiểm soát bảo mật tập trung.

### 2.5. Tường lửa Least Privilege (`VPN_SITE_FW`) & Không dùng NAT trên Gateway
- Trong Lab, ta **không NAT** địa chỉ `10.8.0.x` thành IP của Gateway khi đi vào mạng nội bộ `10.10.20.0/24`. Nhờ vậy, máy chủ Web nội bộ (`10.10.20.10`) nhìn thấy **chính xác IP ảo `10.8.0.2` của từng nhân viên** để ghi nhật ký kiểm toán (Audit Log).
- Chain `VPN_SITE_FW` trên `iptables` áp dụng nguyên tắc **Đặc quyền tối thiểu (Least Privilege)**:
  - Chỉ cho phép từ `tun0` đi vào `veth-gw` tới đúng IP `10.10.20.10` ở cổng `TCP 8080` và `ICMP`.
  - Mọi gói tin đi thẳng từ WAN vào `veth-gw` hoặc từ VPN Client quét sang cổng khác (như SSH 22, SMB 445) đều bị ghi log `[VPN-FW-BLOCKED]` và `DROP`.

### 2.6. Quản lý vòng đời chứng chỉ & Thu hồi bằng CRL (`crl-verify`)
- Khi nhân viên nghỉ việc hoặc làm mất laptop chứa file `client2.ovpn`, việc xóa file trên máy chủ là **không đủ** vì chứng chỉ X.509 của họ vẫn còn hạn và mang chữ ký hợp lệ của Root CA.
- Ta phải **thu hồi chứng chỉ (Revoke)** và cập nhật **CRL (Certificate Revocation List — `crl.pem`)**. OpenVPN Server kiểm tra file `crl.pem` động mỗi khi có kết nối mới mà không cần khởi động lại dịch vụ (Zero-downtime).

---

## PHẦN 3: KỊCH BẢN THUYẾT TRÌNH DEMO 10 PHÚT

1. **Phút 1–2 (Giới thiệu kiến trúc)**: Mở sơ đồ mạng trong `README.md`, giải thích 3 vùng mạng: Windows Remote Client (`192.168.56.1`) -> WAN -> Ubuntu VPN Gateway (`10.8.0.1`) -> Isolated Site LAN (`10.10.20.10:8080` chạy trong Network Namespace `site-lan` hoàn toàn cô lập).
2. **Phút 3–4 (Before/After)**: Chạy `.\windows\demo_check.ps1` khi chưa bật VPN (báo đỏ, chặn hoàn toàn). Bật `client1` trên OpenVPN GUI -> Chạy lại `demo_check.ps1` (báo xanh, nhận IP `10.8.0.2`, lấy được JSON bí mật). Mở trình duyệt `http://10.10.20.10:8080` cho thấy Client IP là `10.8.0.2`.
3. **Phút 5–7 (Chứng minh mã hóa với `tcpdump`)**: Chạy `04_verify_and_capture.sh capture-wan`, bấm gửi form chứa `SecretVPN2026!` -> Chỉ thấy ciphertext trên UDP `1194`. Chạy `capture-tun`, gửi lại form -> Thấy plaintext sau khi được Gateway giải mã đi vào `tun0`.
4. **Phút 8–9 (Firewall & CRL Revocation)**: Chạy `04_verify_and_capture.sh status` chỉ vào bộ đếm `VPN_SITE_FW`. Sau đó kết nối thử `client2` -> ngắt -> chạy `03_revoke_client.sh client2` -> kết nối lại `client2` cho thấy Server chặn ngay lập tức trong log.
5. **Phút 10 (Kết luận)**: Tóm tắt lại 3 giá trị bảo mật đạt được (CIA Triad + Least Privilege + Zero-downtime CRL).

---

## PHẦN 4: 15 CÂU HỎI VẤN ĐÁP KINH ĐIỂN & ĐÁP ÁN CHUẨN

1. **Hỏi: Phân biệt Client-to-Site VPN và Site-to-Site VPN? Bài lab này thuộc loại nào?**
   - *Đáp*: Client-to-Site kết nối thiết bị đầu cuối đơn lẻ của người dùng từ xa vào mạng nội bộ thông qua phần mềm VPN Client; Site-to-Site kết nối cố định 2 mạng LAN qua 2 Gateway. Bài lab này là **Client-to-Site VPN** (Windows Client dùng OpenVPN GUI kết nối vào Ubuntu VPN Gateway).
2. **Hỏi: Tại sao bài lab dùng OpenVPN ở chế độ `tun` mà không dùng `tap`?**
   - *Đáp*: `tun` hoạt động ở Layer 3 (IP), không truyền gói Broadcast/Multicast như `tap` (Layer 2), giúp giảm overhead, tối ưu băng thông qua Internet và dễ kiểm soát định tuyến/firewall.
3. **Hỏi: Tại sao chọn giao thức UDP cổng 1194 thay vì TCP?**
   - *Đáp*: Để tránh hiện tượng **TCP-over-TCP Meltdown** (khi mất gói trên đường truyền, cả TCP ngoài và TCP trong cùng truyền lại và bóp băng thông gây nghẽn nặng).
4. **Hỏi: Dữ liệu đi qua VPN trong bài lab được mã hóa bằng thuật toán nào? Độ dài khóa?**
   - *Đáp*: Kênh dữ liệu dùng **AES-256-GCM** (mã hóa đối xứng + xác thực toàn vẹn AEAD với khóa 256-bit). Kênh điều khiển dùng **TLS 1.2+** với trao đổi khóa **ECDHE** và chứng chỉ **ECDSA (prime256v1)**.
5. **Hỏi: `tls-crypt` có tác dụng gì? Khác gì với `tls-auth`?**
   - *Đáp*: Cả hai đều dùng Pre-shared Key để xác thực gói tin TLS Handshake, giúp chống Port Scan và DoS. Nhưng `tls-auth` chỉ ký HMAC (không mã hóa header bắt tay), còn `tls-crypt` **vừa mã hóa vừa xác thực** toàn bộ gói tin Control Channel, ẩn hoàn toàn dấu vết chứng chỉ và phiên TLS.
6. **Hỏi: Perfect Forward Secrecy (PFS) là gì và bài lab có đạt được không?**
   - *Đáp*: PFS đảm bảo khóa phiên (Session Key) được tạo tạm thời cho mỗi lần kết nối (nhờ ECDHE) và không phụ thuộc trực tiếp vào Private Key dài hạn của Server. Nếu Private Key của Server bị lộ sau này, kẻ xấu vẫn không giải mã được dữ liệu VPN đã ghi lại trước đó. Lab này có PFS mặc định qua TLS ECDHE.
7. **Hỏi: Trong bài lab, việc xác thực Client dựa trên cơ chế nào? Nếu chỉ dùng Username/Password có an toàn hơn không?**
   - *Đáp*: Lab dùng **Mutual TLS (mTLS)** — xác thực bằng cặp khóa bất đối xứng & chứng chỉ số X.509 của từng Client. Dùng chứng chỉ số mạnh hơn hẳn Username/Password đơn thuần vì chống được Brute-force và Phishing mật khẩu. Trong thực tế có thể kết hợp cả hai (MFA: Cert + User/Pass/OTP).
8. **Hỏi: Khi nhân viên nghỉ việc hoặc mất máy tính, làm sao thu hồi quyền truy cập mà không phải cấp lại chứng chỉ cho toàn bộ công ty?**
   - *Đáp*: Thu hồi riêng chứng chỉ của nhân viên đó và sinh lại file **CRL (`crl.pem`)** cho OpenVPN kiểm tra qua chỉ thị `crl-verify`. Các nhân viên khác không bị ảnh hưởng và Server không cần khởi động lại.
9. **Hỏi: Làm sao bạn chứng minh được gói tin thực sự được mã hóa chứ không phải chỉ định tuyến bình thường?**
   - *Đáp*: Bắt gói tin bằng `tcpdump` đồng thời ở 2 điểm: trên card WAN (cổng UDP `1194`) chỉ thấy dữ liệu mã hóa ngẫu nhiên; trên giao diện `tun0` (sau khi Gateway giải mã) mới thấy nội dung HTTP `SecretVPN2026!`.
10. **Hỏi: Tại sao máy Windows không thể truy cập trực tiếp `10.10.20.10:8080` khi chưa bật VPN?**
    - *Đáp*: Thứ nhất, mạng `10.10.20.0/24` là mạng nội bộ cô lập nằm trong Linux Network Namespace `site-lan`, máy Windows không có route tới dải này. Thứ hai, ngay cả khi ai đó tự thêm route trỏ qua Gateway, chuỗi tường lửa `VPN_SITE_FW` trên Gateway cũng sẽ **DROP** mọi gói tin đi vào `veth-gw` nếu không xuất phát từ `tun0`.
11. **Hỏi: Split Tunneling là gì? Lab này đang cấu hình Split Tunneling hay Full Tunneling?**
    - *Đáp*: Lab đang dùng **Split Tunneling** (`push "route 10.10.20.0 255.255.255.0"`): chỉ lưu lượng vào mạng công ty mới đi qua VPN, lưu lượng Internet đi thẳng ra ngoài để tiết kiệm băng thông Gateway.
12. **Hỏi: Nếu muốn chuyển bài lab sang Full Tunneling để kiểm soát mọi truy cập Internet của nhân viên thì sửa dòng nào?**
    - *Đáp*: Trong `server.conf`, thay `push "route ..."` bằng `push "redirect-gateway def1 bypass-dhcp"` và thêm `NAT MASQUERADE` trên giao diện WAN của Ubuntu Gateway để các gói `10.8.0.0/24` đi được ra Internet.
13. **Hỏi: Tại sao trên VPN Gateway không cấu hình NAT giữa `tun0` (`10.8.0.x`) và `veth-gw` (`10.10.20.x`)?**
    - *Đáp*: Không NAT giúp máy chủ nội bộ nhìn thấy đúng IP VPN (`10.8.0.2`) của từng Client thay vì chỉ thấy IP Gateway (`10.10.20.1`), phục vụ **Audit Log / Truy vết sự cố** chính xác theo từng nhân viên.
14. **Hỏi: Chống Replay Attack trong OpenVPN hoạt động như thế nào?**
    - *Đáp*: Mỗi gói tin trong đường hầm đều gắn một **Packet ID** (số thứ tự tăng dần kết hợp Session ID). Bên nhận duy trì một **Sliding Window (cửa sổ trượt)**; nếu kẻ tấn công bắt lại gói tin cũ và gửi lại, Packet ID sẽ nằm ngoài cửa sổ hoặc bị trùng lặp -> Gói tin bị hủy ngay.
15. **Hỏi: So sánh ngắn gọn OpenVPN với WireGuard và IPsec?**
    - *Đáp*: **IPsec** chuẩn viễn thông, tích hợp sẵn trong OS/Router phần cứng nhưng cấu hình phức tạp và hay vướng NAT; **WireGuard** code rất gọn (~4000 dòng), hiệu năng cao nhất nhưng quản lý IP tĩnh và thiếu cơ chế cấp phát động/CRL linh hoạt như PKI; **OpenVPN** cân bằng tốt nhất cho Client-to-Site doanh nghiệp vì chạy linh hoạt qua UDP/TCP (vượt NAT/Firewall tốt) và hỗ trợ PKI/X.509/CRL rất mạnh.

---

## PHẦN 5: KIẾN TRÚC DOANH NGHIỆP VỪA (MANAGEMENT PLANE VS. DATA PLANE)

### 5.1. Tách biệt Management Plane (`:8443`) và Data Plane (`10.10.20.10:8080`)
- **Management Plane (`https://192.168.56.101:8443`)**: Cổng **VPN Admin Portal** dành riêng cho IT Security Admin quản lý hạ tầng PKI (cấp/thu hồi chứng chỉ), giám sát phiên kết nối, xem bộ đếm Firewall `VPN_SITE_FW` và nhật ký OpenVPN. Giao tiếp được bọc **HTTPS (TLS 1.2+)** bằng chứng chỉ ký bởi chính **TechCorp Root CA**.
- **Data Plane (`http://10.10.20.10:8080`)**: Cổng **TechCorp Intranet** chứa tài liệu mật, danh bạ, phiếu sự cố IT và Access Audit Log, nằm hoàn toàn trong vùng mạng cô lập `site-lan`. Người dùng bắt buộc phải đi qua đường hầm VPN đã giải mã (`tun0`) mới truy cập được.

### 5.2. Giải quyết lỗ hổng "Active Session" khi thu hồi chứng chỉ (CRL + Management Socket `kill`)
- **Vấn đề thực tế**: File CRL (`crl.pem`) chỉ được OpenVPN kiểm tra tại thời điểm **kết nối mới** hoặc **TLS renegotiation** (mặc định mỗi 3600 giây). Nếu kẻ gian đang giữ sẵn một phiên VPN kết nối trước khi bị thu hồi, chỉ cập nhật `crl.pem` thôi thì chúng vẫn dùng tiếp phiên đó được thêm tối đa gần 1 giờ!
- **Giải pháp trong đồ án**: Bật **OpenVPN Management Interface (`127.0.0.1:7505`)** chỉ lắng nghe nội bộ (`localhost`). Khi Admin bấm **"Thu hồi & Ngắt (Revoke & Kick)"** trên Web Portal, hệ thống thực hiện đồng thời 2 bước:
  1. Thu hồi chứng chỉ ở Easy-RSA và cập nhật `crl.pem` (chặn mọi kết nối mới).
  2. Gửi lệnh `kill <cn>` vào Management Socket để **cắt đứt ngay lập tức phiên đang hoạt động**.

### 5.3. Bảo mật lập trình Web & Chống tấn công trên Admin/Intranet Portal
- **Mật khẩu**: Băm bằng **PBKDF2-HMAC-SHA256** (200.000 vòng lặp + Salt ngẫu nhiên 16-byte) và so sánh an toàn bằng `hmac.compare_digest` (chống Timing Attack).
- **Session & CSRF**: Cookie `HttpOnly; SameSite=Lax` (kèm `Secure` trên HTTPS); mọi thao tác thay đổi trạng thái (`POST`) đều kiểm tra **CSRF Token** riêng cho từng phiên.
- **Chống Command Injection**: Tên định danh `cn` khi gọi `easyrsa` được kiểm tra chặt bằng Regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$` và gọi `subprocess.run([...], shell=False)` tuyệt đối không nối chuỗi shell.
- **Chống SQL Injection & XSS**: Mọi truy vấn SQLite đều dùng Parameterized Query (`?`) và toàn bộ dữ liệu hiển thị lên HTML đều được thoát ký tự bằng `html.escape()`.

### 5.4. Câu hỏi vấn đáp bổ sung cho mô hình Công ty vừa (#16 – #18)
16. **Hỏi: Tại sao khi thu hồi chứng chỉ trên CRL rồi, em vẫn phải kết nối vào OpenVPN Management Interface (`127.0.0.1:7505`) để gửi lệnh `kill`?**
    - *Đáp*: Vì `crl-verify` chỉ kiểm tra khi client bắt tay TLS mới hoặc renegotiate. Gửi lệnh `kill <cn>` qua Management Interface giúp **chấm dứt tức thời** phiên đang sống của thiết bị bị mất, bịt kín khoảng hở thời gian trước khi renegotiate.
17. **Hỏi: Cổng `7505` (OpenVPN Management) có nguy hiểm nếu lộ ra ngoài không? Em bảo vệ nó thế nào?**
    - *Đáp*: Rất nguy hiểm nếu lộ vì ai kết nối vào cũng có thể ngắt phiên người dùng. Em cấu hình `management 127.0.0.1 7505` để **chỉ bind trên loopback `localhost`**, không thể truy cập từ mạng ngoài hay từ VPN client, chỉ có `admin_server.py` chạy cục bộ trên Gateway mới gọi được.
18. **Hỏi: Nếu người dùng nhập `cn` chứa ký tự độc hại như `client3; rm -rf /` vào form cấp chứng chỉ trên Admin Web thì hệ thống xử lý thế nào?**
    - *Đáp*: Sẽ bị chặn ngay ở tầng kiểm tra đầu vào bằng Regex `^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$` (trả lỗi 400/thông báo từ chối). Ngoài ra backend gọi `subprocess.run` dưới dạng danh sách tham số (`shell=False`), nên không bao giờ xảy ra Command Injection.
