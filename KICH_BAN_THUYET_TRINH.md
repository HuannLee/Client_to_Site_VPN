# KỊCH BẢN LỜI NÓI THUYẾT TRÌNH & DEMO (8–10 PHÚT)
**Đề tài**: Xây dựng hệ thống Client-to-Site VPN cho doanh nghiệp vừa (TechCorp Enterprise)

---

## CHUẨN BỊ 1 PHÚT TRƯỚC KHI LÊN BẢNG
- VirtualBox: Restore Snapshot mới nhất → bật máy ảo `Ubuntu-VPN` chạy nền.
- OpenVPN GUI (Windows): Đang **Disconnected** (chưa bật VPN).
- Mở sẵn 3 cửa sổ:
  1. **PowerShell Windows**: `cd C:\DontTouchMe\Year_4_HK1\CyberSecurity\VPN`
  2. **PowerShell SSH Ubuntu**: `ssh vpnadmin@192.168.56.101`
  3. **Trình duyệt Chrome/Edge**: Tab 1 mở sẵn `https://192.168.56.101:8443`, Tab 2 để trống.

---

## PHẦN 1: MỞ ĐẦU & GIỚI THIỆU MÔ HÌNH (~1 phút)

**[LỜI NÓI]:**
> *"Em chào thầy ạ. Hôm nay em xin trình bày đồ án cuối kỳ với đề tài **Xây dựng hệ thống Client-to-Site VPN** theo mô hình thực tế của một doanh nghiệp vừa (TechCorp).*
>
> *Bài toán thực tế đặt ra là: công ty có hệ thống mạng nội bộ chứa tài liệu mật như báo cáo tài chính, bảng lương, danh bạ nhân sự. Hệ thống này **không được phép công khai ra Internet**, nhưng nhân viên làm việc từ xa vẫn cần truy cập an toàn. Do đó em xây dựng giải pháp **Client-to-Site VPN** dùng **OpenVPN** kết hợp hạ tầng khóa công khai **PKI/TLS**.*
>
> *Trong mô hình demo của em gồm 3 thành phần:*
> - *Thứ nhất, **máy Windows thật** đóng vai máy tính của nhân viên làm việc từ xa.*
> - *Thứ hai, **máy ảo Ubuntu** đóng vai **VPN Gateway** của công ty, vừa chạy dịch vụ OpenVPN (UDP 1194), tường lửa kiểm soát truy cập, vừa tích hợp **Cổng Quản trị VPN (HTTPS 8443)** cho IT Admin.*
> - *Thứ ba, phía sau Gateway là một **mạng nội bộ cô lập** (`10.10.20.0/24`) chứa **Cổng thông tin nội bộ TechCorp (`10.10.20.10:8080`)**."*

---

## PHẦN 2: CHỨNG MINH MẠNG NỘI BỘ BỊ CÔ LẬP KHI CHƯA CÓ VPN (~1 phút)

**[THAO TÁC — PowerShell Windows]:**
```powershell
powershell -ExecutionPolicy Bypass -File .\windows\demo_check.ps1
```

**[LỜI NÓI]:**
> *"Đầu tiên, khi máy nhân viên **chưa bật VPN**, em chạy script kiểm tra kết nối tới máy chủ nội bộ `10.10.20.10:8080`. Thầy có thể thấy toàn bộ đều báo **đỏ**: máy chưa có IP đường hầm `10.8.0.x`, không có đường định tuyến vào mạng công ty, lệnh Ping và truy cập Web nội bộ đều bị chặn hoàn toàn. Điều này chứng minh tài nguyên nội bộ đã được cô lập khỏi bên ngoài."*

---

## PHẦN 3: CỔNG QUẢN TRỊ VPN — CẤP CHỨNG CHỈ CHO NHÂN VIÊN (~1.5 phút)

**[THAO TÁC — Chrome Tab 1 (`https://192.168.56.101:8443`)]:**
- Bấm **Đăng nhập** (`admin` / `TechCorp@2026` đã điền sẵn).
- Chỉ nhanh qua tab **Tổng quan** → chuyển sang tab **Quản lý Chứng chỉ VPN**.
- Nhập tạo nhanh 1 nhân viên mới (vd: `minh.le` / `Lê Hoàng Minh` / `minh.le@techcorp.vn`) → bấm **Cấp chứng chỉ & Tạo tệp `.ovpn`**.

**[LỜI NÓI]:**
> *"Thay vì quản trị thủ công hoàn toàn bằng dòng lệnh, em xây dựng **Cổng Quản trị VPN** chạy trên giao thức **HTTPS** (chứng chỉ do chính Root CA nội bộ của công ty ký) để IT Admin vận hành như ở doanh nghiệp thật.*
>
> *Khi công ty có nhân viên mới cần làm việc từ xa, IT Admin vào mục **Quản lý Chứng chỉ VPN**, nhập thông tin nhân viên và bấm cấp phát. Hệ thống sẽ tự động gọi **Easy-RSA** tạo cặp khóa bất đối xứng **ECDSA P-256**, ký chứng chỉ X.509 bằng Root CA, đóng gói kèm khóa chống dò quét `tls-crypt` thành một tệp `.ovpn` duy nhất để tải về gửi cho nhân viên."*

---

## PHẦN 4: KẾT NỐI VPN & TRUY CẬP INTRANET CÔNG TY (~1.5 phút)

**[THAO TÁC]:**
1. Chuột phải biểu tượng **OpenVPN GUI** ở khay hệ thống → **`client1` → Connect** (chờ chuyển **xanh lá**).
2. Chạy lại trên **PowerShell Windows**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\windows\demo_check.ps1
   ```
3. Mở **Chrome Tab 2** → vào **`http://10.10.20.10:8080`** → bấm **Đăng nhập** (`nhanvien@techcorp.vn` / `SecretVPN2026!` đã điền sẵn).
4. Bấm lướt qua **Kho Tài liệu** (bấm *Xem* Báo cáo Tài chính), **Danh bạ Nhân sự**, và **Nhật ký Hoạt động**.

**[LỜI NÓI]:**
> *"Bây giờ em đóng vai nhân viên bật kết nối VPN bằng chứng chỉ `client1.ovpn`. Khi biểu tượng chuyển xanh lá, em chạy lại kiểm tra: cả 4 mục đều chuyển **xanh**, máy được cấp IP đường hầm **`10.8.0.2`** và tự động nhận route vào mạng nội bộ `10.10.20.0/24` theo cơ chế **Split Tunneling** — tức là chỉ lưu lượng vào công ty mới đi qua VPN để tiết kiệm băng thông Gateway.*
>
> *Lúc này em truy cập được vào **Cổng thông tin nội bộ TechCorp**, đăng nhập bằng tài khoản nhân viên, xem và tải được các tài liệu mật như Báo cáo Tài chính Quý 4.*
>
> *Một điểm thiết kế bảo mật nữa là ở mục **Nhật ký Hoạt động**: thầy thấy máy chủ nội bộ ghi nhận chính xác **địa chỉ IP `10.8.0.2`** của từng nhân viên chứ không bị ẩn sau IP của Gateway, vì em định tuyến Layer 3 thuần mà **không dùng NAT** để phục vụ truy vết sự cố (Audit)."*

---

## PHẦN 5: CHỨNG MINH MÃ HÓA ĐƯỜNG TRUYỀN — WAN VS `tun0` (~2 phút)

**[THAO TÁC — PowerShell SSH Ubuntu + Chrome Tab 2]:**
1. Gõ trên **SSH Ubuntu**:
   ```bash
   sudo bash ~/vpn-lab/scripts/04_verify_and_capture.sh capture-wan
   ```
   → Qua **Chrome Tab 2** (`10.10.20.10:8080`) bấm **Đăng xuất** rồi bấm **Đăng nhập** lại!
2. Gõ tiếp trên **SSH Ubuntu**:
   ```bash
   sudo bash ~/vpn-lab/scripts/04_verify_and_capture.sh capture-tun
   ```
   → Qua **Chrome Tab 2** bấm **Đăng xuất** rồi bấm **Đăng nhập** thêm 1 lần nữa!
3. Chạy 2 dòng chốt hạ trên **SSH Ubuntu**:
   ```bash
   strings /tmp/wan_encrypted.pcap | grep -i "SecretVPN\|TechCorp" || echo "[WAN] KHONG DOC DUOC -> Da ma hoa 100%!"
   strings /tmp/tun_decrypted.pcap | grep -i "SecretVPN\|TechCorp" | head -n 5
   ```

**[LỜI NÓI]:**
> *"Để chứng minh dữ liệu thực sự được mã hóa chứ không chỉ định tuyến thông thường, em bắt gói tin `tcpdump` tại 2 điểm khi nhân viên đăng nhập bằng mật khẩu `SecretVPN2026!`.*
> - *Điểm thứ nhất là trên card **WAN (UDP 1194)** — mô phỏng kẻ nghe lén ngoài Internet công cộng.*
> - *Điểm thứ hai là trên giao diện đường hầm **`tun0`** — bên trong VPN Gateway sau khi đã giải mã.*
>
> *Khi em lọc tìm chuỗi mật khẩu trên 2 tệp bắt gói tin: ở phía **WAN hoàn toàn không tìm thấy** vì dữ liệu đã bị mã hóa bằng **AES-256-GCM**; còn ở **`tun0`** sau khi giải mã tại Gateway thì dữ liệu gốc mới xuất hiện để chuyển tới Web nội bộ. Như vậy tính bí mật (**Confidentiality**) đã được đảm bảo tuyệt đối."*

---

## PHẦN 6: XỬ LÝ SỰ CỐ MẤT LAPTOP — THU HỒI CHỨNG CHỈ & NGẮT PHIÊN TỨC THỜI (~2 phút)

**[THAO TÁC]:**
1. Chuột phải OpenVPN GUI → **Disconnect `client1`** → **Connect `client2`** *(xanh lá)*.
2. Trên **Chrome Tab 2** (`10.10.20.10:8080`), vào mục **Hỗ trợ IT & Sự cố** → bấm nút đỏ **Điền nhanh: Báo mất laptop** → bấm **Gửi phiếu yêu cầu**.
3. Chuyển sang **Chrome Tab 1** (`https://192.168.56.101:8443`):
   - Tab **Tổng quan**: Chỉ vào bảng *Phiên VPN đang kết nối* thấy **`client2` đang trực tuyến**.
   - Tab **Quản lý Chứng chỉ VPN**: Bấm nút đỏ **Thu hồi & Ngắt** ngay dòng `client2` → xác nhận **OK**.
4. Chuyển sang tab **Tường lửa & Nhật ký** (kéo xuống xem OpenVPN log / Audit log) và thử **F5** lại Web nội bộ `10.10.20.10:8080` (bị mất kết nối!).
5. Thử bấm **Connect `client2`** lại → thất bại; bật lại **`client1`** → vẫn kết nối bình thường!

**[LỜI NÓI]:**
> *"Kịch bản cuối cùng là xử lý sự cố an ninh thực tế: giả sử nhân viên dùng tài khoản **`client2`** làm mất laptop công ty. Nhân viên báo sự cố khẩn cấp lên hệ thống hỗ trợ IT.*
>
> *Ngay lập tức, IT Admin mở **Cổng Quản trị VPN**, thấy `client2` vẫn đang kết nối trực tuyến, và bấm nút **Thu hồi & Ngắt**.*
>
> *Ở đây hệ thống xử lý đồng thời 2 lớp bảo mật:*
> - *Thứ nhất, thu hồi chứng chỉ trên Easy-RSA và cập nhật danh sách **CRL (`crl.pem`)** để chặn mọi nỗ lực kết nối mới của `client2`.*
> - *Thứ hai, kết nối vào **OpenVPN Management Interface (`127.0.0.1:7505`)** gửi lệnh `kill` để **ngắt đứt phiên đang sống ngay lập tức** — khắc phục lỗ hổng chờ hết hạn phiên của CRL truyền thống.*
>
> *Thầy thấy là trang nội bộ của `client2` lập tức mất kết nối, kết nối lại bị chặn ngay trong log, còn tài khoản `client1` của các nhân viên khác vẫn hoạt động hoàn toàn bình thường mà không cần khởi động lại Server."*

---

## PHẦN 7: KẾT LUẬN (~20 giây)

**[LỜI NÓI]:**
> *"Ngoài ra, trên Gateway em còn cấu hình chuỗi tường lửa **`VPN_SITE_FW`** theo nguyên tắc **Đặc quyền tối thiểu (Least Privilege)** — chỉ mở đúng cổng Web `8080` và `ICMP`, mọi cổng lạ đều bị ghi log và `DROP` (có thể xem bộ đếm trực tiếp ở tab **Tường lửa & Nhật ký**).*
>
> *Trên đây là toàn bộ phần trình bày và demo đồ án Client-to-Site VPN của em. Em cảm ơn thầy đã lắng nghe và rất mong nhận được câu hỏi góp ý của thầy ạ!"*
