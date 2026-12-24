#!/usr/bin/env python3
"""Cổng Thông tin Nội bộ TechCorp (TechCorp Enterprise Intranet Portal).

Zero-dependency Python 3 (stdlib only, Python 3.12-3.14 compatible) corporate intranet:
  - Preserves GET /api/secret for automated before/after VPN verification
  - Employee authentication (PBKDF2-HMAC-SHA256 + HttpOnly session + CSRF protection)
  - Corporate Dashboard, Confidential Document Repository, Employee Directory,
    IT Support & Security Incident Tickets, and Access Audit Log
"""

import argparse
import datetime
import hashlib
import hmac
import html
import http.cookies
import json
import pathlib
import secrets
import socket
import sqlite3
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def local_now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_server_ip() -> str:
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "10.10.20.10"


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256$200000${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_str, salt, hex_hash = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters_str)
        )
        return hmac.compare_digest(dk.hex(), hex_hash)
    except Exception:
        return False


class IntranetStore:
    """Thread-safe SQLite store and in-memory employee session manager."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        pathlib.Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.sessions: dict[str, dict] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS employees (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    title TEXT NOT NULL,
                    phone_ext TEXT NOT NULL,
                    role TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    vpn_cn TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    content TEXT NOT NULL,
                    uploaded_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tickets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    via_vpn INTEGER NOT NULL,
                    user_email TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    action TEXT NOT NULL
                );
                """
            )
            if conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0] == 0:
                seed_staff = [
                    ("admin@techcorp.vn", "Nguyễn Minh Quân", "Công nghệ thông tin & ATTT", "Trưởng phòng ATTT", "101", "IT-Admin", hash_password("Admin@2026"), "client1"),
                    ("ketoan@techcorp.vn", "Trần Thị Bình", "Kế toán - Tài chính", "Kế toán trưởng", "201", "Finance", hash_password("TechCorp@123"), "client2"),
                    ("nhanvien@techcorp.vn", "Nguyễn Văn An", "Kỹ thuật & Phần mềm", "Chuyên viên Hệ thống", "305", "Staff", hash_password("SecretVPN2026!"), "client1"),
                    ("giamdoc@techcorp.vn", "Lê Quốc Cường", "Ban Giám đốc", "Phó Giám đốc Kỹ thuật", "100", "Executive", hash_password("Exec@2026"), "giamdoc"),
                    ("nhansu@techcorp.vn", "Phạm Thu Hương", "Hành chính - Nhân sự", "Chuyên viên Nhân sự", "402", "HR", hash_password("Hr@2026"), "nhansu"),
                    ("kinhdoanh@techcorp.vn", "Đỗ Hoàng Nam", "Kinh doanh Doanh nghiệp", "Trưởng nhóm Kinh doanh", "501", "Sales", hash_password("Sales@2026"), "kinhdoanh"),
                ]
                conn.executemany(
                    "INSERT INTO employees (email, full_name, department, title, phone_ext, role, password_hash, vpn_cn) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    seed_staff,
                )
            else:
                # Idempotent migration for existing unaccented seeded rows
                emp_updates = [
                    ("Nguyễn Minh Quân", "Công nghệ thông tin & ATTT", "Trưởng phòng ATTT", "admin@techcorp.vn"),
                    ("Trần Thị Bình", "Kế toán - Tài chính", "Kế toán trưởng", "ketoan@techcorp.vn"),
                    ("Nguyễn Văn An", "Kỹ thuật & Phần mềm", "Chuyên viên Hệ thống", "nhanvien@techcorp.vn"),
                    ("Lê Quốc Cường", "Ban Giám đốc", "Phó Giám đốc Kỹ thuật", "giamdoc@techcorp.vn"),
                    ("Phạm Thu Hương", "Hành chính - Nhân sự", "Chuyên viên Nhân sự", "nhansu@techcorp.vn"),
                    ("Đỗ Hoàng Nam", "Kinh doanh Doanh nghiệp", "Trưởng nhóm Kinh doanh", "kinhdoanh@techcorp.vn"),
                ]
                conn.executemany(
                    "UPDATE employees SET full_name = ?, department = ?, title = ? WHERE email = ?",
                    emp_updates,
                )

            if conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0:
                now = local_now_str()
                seed_docs = [
                    (
                        "Bao_Cao_Tai_Chinh_Q4_2026.txt",
                        "Báo cáo Tài chính Nội bộ Quý 4/2026",
                        "Tài chính",
                        "TỐI MẬT",
                        "BÁO CÁO TÀI CHÍNH NỘI BỘ TECHCORP QUÝ 4/2026\n==========================================\nDoanh thu dự kiến: 42,8 tỷ VNĐ\nLợi nhuận ròng: 9,4 tỷ VNĐ\nMã lưu hành nội bộ: TC-FIN-2026-Q4\nLưu ý: Tài liệu bảo mật, chỉ lưu hành nội bộ công ty.\n",
                        "ketoan@techcorp.vn",
                        now,
                    ),
                    (
                        "Chinh_Sach_Bao_Mat_Cong_Ty.txt",
                        "Quy định Bảo mật Thông tin & Làm việc Từ xa TechCorp",
                        "An toàn thông tin",
                        "NỘI BỘ",
                        "QUY ĐỊNH BẢO MẬT THÔNG TIN TECHCORP\n1. Nhân viên làm việc từ xa phải sử dụng kết nối VPN được cấp phát riêng.\n2. Không chia sẻ tài khoản hoặc tập tin cấu hình truy cập cho bên thứ ba.\n3. Khi thất lạc thiết bị công ty, nhân viên phải báo ngay tại mục Hỗ trợ IT & Sự cố trong vòng 15 phút để bộ phận IT khóa quyền truy cập.\n",
                        "admin@techcorp.vn",
                        now,
                    ),
                    (
                        "Ke_Hoach_Ha_Tang_2026.txt",
                        "Kế hoạch Nâng cấp Hệ thống CNTT Năm 2026",
                        "Kỹ thuật",
                        "NỘI BỘ",
                        "KẾ HOẠCH HẠ TẦNG CÔNG NGHỆ THÔNG TIN 2026\n- Nâng cấp hệ thống lưu trữ dữ liệu tập trung cho khối Kế toán & Nhân sự.\n- Triển khai kiểm toán nhật ký truy cập định kỳ hàng quý.\n- Rà soát phân quyền nhân sự theo từng phòng ban.\n",
                        "admin@techcorp.vn",
                        now,
                    ),
                    (
                        "Bang_Luong_Khoi_Ky_Thuat_2026.txt",
                        "Dự thảo Bảng lương & Thưởng Tết Khối Kỹ thuật 2026",
                        "Nhân sự",
                        "TỐI MẬT",
                        "BẢNG LƯƠNG NỘI BỘ KHỐI KỸ THUẬT (BẢO MẬT)\n- Trưởng phòng ATTT: 48.000.000 VNĐ\n- Chuyên viên Hệ thống: 29.500.000 VNĐ\n- Kỹ sư Vận hành: 32.000.000 VNĐ\n",
                        "nhansu@techcorp.vn",
                        now,
                    ),
                ]
                conn.executemany(
                    "INSERT INTO documents (filename, title, category, classification, content, uploaded_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    seed_docs,
                )
            else:
                doc_updates = [
                    (
                        "Báo cáo Tài chính Nội bộ Quý 4/2026",
                        "Tài chính",
                        "TỐI MẬT",
                        "BÁO CÁO TÀI CHÍNH NỘI BỘ TECHCORP QUÝ 4/2026\n==========================================\nDoanh thu dự kiến: 42,8 tỷ VNĐ\nLợi nhuận ròng: 9,4 tỷ VNĐ\nMã lưu hành nội bộ: TC-FIN-2026-Q4\nLưu ý: Tài liệu bảo mật, chỉ lưu hành nội bộ công ty.\n",
                        "Bao_Cao_Tai_Chinh_Q4_2026.txt",
                    ),
                    (
                        "Quy định Bảo mật Thông tin & Làm việc Từ xa TechCorp",
                        "An toàn thông tin",
                        "NỘI BỘ",
                        "QUY ĐỊNH BẢO MẬT THÔNG TIN TECHCORP\n1. Nhân viên làm việc từ xa phải sử dụng kết nối VPN được cấp phát riêng.\n2. Không chia sẻ tài khoản hoặc tập tin cấu hình truy cập cho bên thứ ba.\n3. Khi thất lạc thiết bị công ty, nhân viên phải báo ngay tại mục Hỗ trợ IT & Sự cố trong vòng 15 phút để bộ phận IT khóa quyền truy cập.\n",
                        "Chinh_Sach_Bao_Mat_VPN_TechCorp.txt",
                    ),
                    (
                        "Kế hoạch Nâng cấp Hệ thống CNTT Năm 2026",
                        "Kỹ thuật",
                        "NỘI BỘ",
                        "KẾ HOẠCH HẠ TẦNG CÔNG NGHỆ THÔNG TIN 2026\n- Nâng cấp hệ thống lưu trữ dữ liệu tập trung cho khối Kế toán & Nhân sự.\n- Triển khai kiểm toán nhật ký truy cập định kỳ hàng quý.\n- Rà soát phân quyền nhân sự theo từng phòng ban.\n",
                        "So_Do_Ha_Tang_Server_Noi_Bo.txt",
                    ),
                    (
                        "Dự thảo Bảng lương & Thưởng Tết Khối Kỹ thuật 2026",
                        "Nhân sự",
                        "TỐI MẬT",
                        "BẢNG LƯƠNG NỘI BỘ KHỐI KỸ THUẬT (BẢO MẬT)\n- Trưởng phòng ATTT: 48.000.000 VNĐ\n- Chuyên viên Hệ thống: 29.500.000 VNĐ\n- Kỹ sư Vận hành: 32.000.000 VNĐ\n",
                        "Bang_Luong_Khoi_Ky_Thuat_2026.txt",
                    ),
                ]
                conn.executemany(
                    "UPDATE documents SET title = ?, category = ?, classification = ?, content = ? WHERE filename = ?",
                    doc_updates,
                )

            if conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == 0:
                now = local_now_str()
                seed_tickets = [
                    (
                        "Cấp quyền truy cập từ xa cho nhân sự mới phòng Kế toán",
                        "Trung bình",
                        "Cấp quyền truy cập",
                        "Đề nghị phòng IT cấp tài khoản truy cập hệ thống nội bộ cho nhân viên mới làm việc từ xa.",
                        "ketoan@techcorp.vn",
                        "10.8.0.2",
                        "Đã xử lý",
                        now,
                    ),
                    (
                        "Kiểm tra định kỳ an toàn hệ thống tháng 12",
                        "Cao",
                        "Bảo mật hệ thống",
                        "Rà soát nhật ký truy cập và danh sách tài khoản nhân sự trước kỳ kiểm toán cuối năm.",
                        "admin@techcorp.vn",
                        "10.8.0.2",
                        "Đang mở",
                        now,
                    ),
                ]
                conn.executemany(
                    "INSERT INTO tickets (title, priority, category, description, created_by, client_ip, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    seed_tickets,
                )
            else:
                conn.execute(
                    "UPDATE tickets SET title = ?, priority = ?, category = ?, description = ?, status = ? WHERE id = 1 AND title LIKE 'Cap tai khoan VPN%'",
                    (
                        "Cấp quyền truy cập từ xa cho nhân sự mới phòng Kế toán",
                        "Trung bình",
                        "Cấp quyền truy cập",
                        "Đề nghị phòng IT cấp tài khoản truy cập hệ thống nội bộ cho nhân viên mới làm việc từ xa.",
                        "Đã xử lý",
                    ),
                )
                conn.execute(
                    "UPDATE tickets SET title = ?, priority = ?, category = ?, description = ?, status = ? WHERE id = 2 AND title LIKE 'Kiem tra dinh ky Firewall%'",
                    (
                        "Kiểm tra định kỳ an toàn hệ thống tháng 12",
                        "Cao",
                        "Bảo mật hệ thống",
                        "Rà soát nhật ký truy cập và danh sách tài khoản nhân sự trước kỳ kiểm toán cuối năm.",
                        "Đang mở",
                    ),
                )
            conn.commit()

    def authenticate(self, email: str, password: str) -> sqlite3.Row | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM employees WHERE email = ?", (email,)).fetchone()
            if row and verify_password(password, row["password_hash"]):
                return row
            return None

    def create_session(self, emp: sqlite3.Row) -> str:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        with self._lock:
            self.sessions[sid] = {
                "email": emp["email"],
                "full_name": emp["full_name"],
                "department": emp["department"],
                "role": emp["role"],
                "vpn_cn": emp["vpn_cn"],
                "csrf": csrf,
                "created_at": datetime.datetime.now().timestamp(),
            }
        return sid

    def get_session(self, sid: str | None) -> dict | None:
        if not sid:
            return None
        with self._lock:
            sess = self.sessions.get(sid)
            if not sess:
                return None
            if datetime.datetime.now().timestamp() - sess["created_at"] > 8 * 3600:
                self.sessions.pop(sid, None)
                return None
            return sess

    def delete_session(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                self.sessions.pop(sid, None)

    def log_access(self, client_ip: str, user_email: str, method: str, path: str, action: str) -> None:
        via_vpn = 1 if client_ip.startswith("10.8.") else 0
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO access_logs (timestamp, client_ip, via_vpn, user_email, method, path, action) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (local_now_str(), client_ip, via_vpn, user_email, method, path, action),
            )
            conn.commit()

    def get_counts(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            return {
                "docs": conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
                "staff": conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0],
                "open_tickets": conn.execute("SELECT COUNT(*) FROM tickets WHERE status NOT IN ('Đã xử lý', 'Da xu ly')").fetchone()[0],
                "audits": conn.execute("SELECT COUNT(*) FROM access_logs").fetchone()[0],
            }

    def list_documents(self) -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT * FROM documents ORDER BY id DESC").fetchall()

    def get_document(self, doc_id: int) -> sqlite3.Row | None:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()

    def add_document(self, filename: str, title: str, category: str, classification: str, content: str, user_email: str) -> None:
        safe_name = "".join(c for c in filename if c.isalnum() or c in "._-") or "Tai_lieu_moi.txt"
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO documents (filename, title, category, classification, content, uploaded_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (safe_name, title, category, classification, content, user_email, local_now_str()),
            )
            conn.commit()

    def search_employees(self, q: str = "") -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            if not q:
                return conn.execute("SELECT * FROM employees ORDER BY id ASC").fetchall()
            like = f"%{q}%"
            return conn.execute(
                "SELECT * FROM employees WHERE full_name LIKE ? OR department LIKE ? OR email LIKE ? OR title LIKE ? ORDER BY id ASC",
                (like, like, like, like),
            ).fetchall()

    def list_tickets(self) -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT * FROM tickets ORDER BY id DESC").fetchall()

    def add_ticket(self, title: str, priority: str, category: str, description: str, user_email: str, client_ip: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO tickets (title, priority, category, description, created_by, client_ip, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (title, priority, category, description, user_email, client_ip, "Đang mở", local_now_str()),
            )
            conn.commit()

    def close_ticket(self, ticket_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE tickets SET status = 'Đã xử lý' WHERE id = ?", (ticket_id,))
            conn.commit()

    def list_access_logs(self, limit: int = 40) -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


class IntranetHandler(BaseHTTPRequestHandler):
    server_version = "TechCorpIntranet/2.1"

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _get_cookie_sid(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw)
            if "techcorp_sid" in c:
                return c["techcorp_sid"].value
        except Exception:
            pass
        return None

    def _current_session(self) -> dict | None:
        return self.server.store.get_session(self._get_cookie_sid())

    def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, text: str) -> None:
        self._send_bytes(status, "text/html; charset=utf-8", text.encode("utf-8"))

    def _redirect(self, location: str, set_cookie: str | None = None) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()

    def _read_post_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2 * 1024 * 1024:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}

    def _check_csrf(self, sess: dict, form: dict[str, str]) -> bool:
        token = form.get("csrf_token", "")
        return bool(token) and hmac.compare_digest(token, sess["csrf"])

    def _layout(self, title: str, active: str, sess: dict, content: str, flash: tuple[str, str] | None = None) -> str:
        nav_items = [
            ("/", "Trang chủ", "home"),
            ("/documents", "Kho Tài liệu", "docs"),
            ("/directory", "Danh bạ Nhân sự", "dir"),
            ("/tickets", "Hỗ trợ IT & Sự cố", "tickets"),
            ("/audit", "Nhật ký Hoạt động", "audit"),
        ]
        nav_html = "".join(
            f'<a href="{href}" class="nav-a {"active" if key == active else ""}">{label}</a>'
            for href, label, key in nav_items
        )
        flash_html = ""
        if flash:
            cls = "flash-ok" if flash[0] == "ok" else "flash-err"
            flash_html = f'<div class="flash {cls}">{html.escape(flash[1])}</div>'

        return f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — Cổng Nội bộ TechCorp</title>
  <style>
    :root {{ --bg:#f1f5f9; --navy:#0f172a; --card:#ffffff; --border:#cbd5e1; --text:#0f172a; --muted:#475569; --blue:#0284c7; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }}
    .topbar {{ background:var(--navy); color:#fff; padding:14px 28px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }}
    .brand {{ font-weight:800; font-size:1.15rem; color:#38bdf8; letter-spacing:0.02em; }}
    .nav {{ display:flex; gap:8px; flex-wrap:wrap; }}
    .nav-a {{ color:#cbd5e1; text-decoration:none; padding:7px 12px; border-radius:8px; font-size:0.9rem; font-weight:600; }}
    .nav-a:hover {{ background:#1e293b; color:#fff; }}
    .nav-a.active {{ background:#0284c7; color:#fff; }}
    .user-box {{ display:flex; align-items:center; gap:10px; font-size:0.86rem; }}
    .wrap {{ max-width:1080px; margin:26px auto; padding:0 20px; }}
    .grid-4 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:20px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:18px; box-shadow:0 1px 3px rgba(0,0,0,0.04); }}
    h1 {{ margin:0 0 18px; font-size:1.45rem; }}
    h2 {{ margin:0 0 12px; font-size:1.05rem; }}
    .kpi-t {{ font-size:0.8rem; color:var(--muted); text-transform:uppercase; font-weight:700; }}
    .kpi-v {{ font-size:1.7rem; font-weight:800; color:var(--blue); margin-top:4px; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
    th, td {{ text-align:left; padding:10px 8px; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
    th {{ color:var(--muted); font-weight:700; }}
    .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:0.75rem; font-weight:700; }}
    .b-red {{ background:#fee2e2; color:#991b1b; }}
    .b-blue {{ background:#e0f2fe; color:#075985; }}
    .b-green {{ background:#dcfce7; color:#166534; }}
    .b-amber {{ background:#fef3c7; color:#92400e; }}
    code {{ background:#e2e8f0; padding:2px 6px; border-radius:4px; font-size:0.85em; color:#0f172a; }}
    input, select, textarea {{ width:100%; padding:9px 11px; border:1px solid var(--border); border-radius:8px; margin-top:4px; font-family:inherit; }}
    label {{ display:block; font-size:0.86rem; font-weight:600; color:var(--muted); margin-bottom:12px; }}
    .btn {{ display:inline-block; padding:8px 14px; border-radius:8px; border:none; font-weight:700; font-size:0.85rem; cursor:pointer; text-decoration:none; }}
    .btn-primary {{ background:#0284c7; color:#fff; }}
    .btn-danger {{ background:#dc2626; color:#fff; }}
    .btn-light {{ background:#e2e8f0; color:#0f172a; }}
    .flash {{ padding:12px 16px; border-radius:10px; margin-bottom:16px; font-weight:600; }}
    .flash-ok {{ background:#dcfce7; border:1px solid #22c55e; color:#166534; }}
    .flash-err {{ background:#fee2e2; border:1px solid #ef4444; color:#991b1b; }}
    pre {{ background:#f8fafc; border:1px solid #e2e8f0; padding:12px; border-radius:8px; overflow-x:auto; font-size:0.84rem; }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">TECHCORP INTRANET</div>
    <nav class="nav">{nav_html}</nav>
    <div class="user-box">
      <span>{html.escape(sess['full_name'])} ({html.escape(sess['department'])})</span>
      <form method="POST" action="/logout" style="margin:0;">
        <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
        <button type="submit" class="btn btn-light">Đăng xuất</button>
      </form>
    </div>
  </header>
  <main class="wrap">
    <h1>{html.escape(title)}</h1>
    {flash_html}
    {content}
  </main>
</body>
</html>"""

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        client_ip = self._client_ip()
        store: IntranetStore = self.server.store

        if path == "/api/secret":
            payload = {
                "status": "authorized_via_site_lan",
                "client_ip": client_ip,
                "via_vpn_tunnel": client_ip.startswith("10.8."),
                "server_ip": self.server.server_address[0],
                "confidential_code": "TECHCORP-VPN-LAB-2026",
                "message": "Truy cập thành công mạng nội bộ công ty qua Client-to-Site VPN!",
                "timestamp": local_now_str(),
            }
            store.log_access(client_ip, "api-client", "GET", "/api/secret", "Kiểm tra kết nối nội bộ")
            self._send_bytes(
                200,
                "application/json; charset=utf-8",
                json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            return

        if path == "/login":
            if self._current_session():
                self._redirect("/")
                return
            err = qs.get("err", [""])[0]
            err_html = f'<div style="background:#fee2e2;color:#991b1b;padding:10px;border-radius:8px;margin-bottom:14px;font-size:0.88rem;">{html.escape(err)}</div>' if err else ""
            page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Đăng nhập — Cổng Thông tin Nội bộ TechCorp</title>
  <style>
    body {{ margin:0; font-family:system-ui,sans-serif; background:#0f172a; color:#0f172a; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:20px; }}
    .card {{ width:100%; max-width:410px; background:#fff; border-radius:14px; padding:30px; box-shadow:0 12px 30px rgba(0,0,0,0.3); }}
    h1 {{ margin:0 0 6px; font-size:1.35rem; color:#0f172a; }}
    .sub {{ color:#475569; font-size:0.88rem; margin:0 0 20px; }}
    label {{ display:block; font-size:0.85rem; font-weight:600; color:#334155; margin-bottom:14px; }}
    input {{ width:100%; box-sizing:border-box; padding:10px 12px; margin-top:5px; border:1px solid #cbd5e1; border-radius:8px; font-size:0.95rem; }}
    button {{ width:100%; padding:11px; border:none; border-radius:8px; background:#0284c7; color:#fff; font-weight:700; cursor:pointer; font-size:0.95rem; margin-top:4px; }}
    button:hover {{ background:#0369a1; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Cổng Thông tin Nội bộ TechCorp</h1>
    <p class="sub">Đăng nhập bằng tài khoản nhân viên công ty</p>
    {err_html}
    <form method="POST" action="/login">
      <label>Email công ty<input name="email" type="email" value="nhanvien@techcorp.vn" placeholder="ten.nhanvien@techcorp.vn" required autofocus></label>
      <label>Mật khẩu<input name="password" type="password" value="SecretVPN2026!" placeholder="Nhập mật khẩu" required></label>
      <button type="submit">Đăng nhập</button>
    </form>
  </div>
</body>
</html>"""
            self._send_html(200, page)
            return

        sess = self._current_session()
        if not sess:
            self._redirect("/login")
            return

        flash = None
        if "ok" in qs:
            flash = ("ok", qs["ok"][0])
        elif "err" in qs:
            flash = ("err", qs["err"][0])

        if path == "/" or path == "/index.html":
            store.log_access(client_ip, sess["email"], "GET", "/", "Xem Trang chủ")
            c = store.get_counts()
            content = f"""
            <div class="grid-4">
              <div class="card"><div class="kpi-t">Tài liệu Nội bộ</div><div class="kpi-v">{c['docs']}</div></div>
              <div class="card"><div class="kpi-t">Nhân sự Công ty</div><div class="kpi-v">{c['staff']}</div></div>
              <div class="card"><div class="kpi-t">Yêu cầu IT đang mở</div><div class="kpi-v">{c['open_tickets']}</div></div>
              <div class="card"><div class="kpi-t">Lượt ghi nhận Nhật ký</div><div class="kpi-v">{c['audits']}</div></div>
            </div>
            <div class="card">
              <h2>Thông báo Nội bộ Công ty</h2>
              <ul style="line-height:1.7;margin:0;padding-left:20px;">
                <li>Xin chào <strong>{html.escape(sess['full_name'])}</strong> ({html.escape(sess['department'])}). Chúc bạn một ngày làm việc hiệu quả.</li>
                <li><strong>Kho Tài liệu:</strong> Các báo cáo tài chính Quý 4/2026 và quy định nhân sự đã được cập nhật tại mục <a href="/documents">Kho Tài liệu</a>.</li>
                <li><strong>Hỗ trợ Kỹ thuật &amp; Bảo mật:</strong> Nếu gặp sự cố thiết bị hoặc thất lạc máy tính làm việc, vui lòng gửi yêu cầu ngay tại mục <a href="/tickets">Hỗ trợ IT &amp; Sự cố</a>.</li>
              </ul>
            </div>
            """
            self._send_html(200, self._layout("Bảng điều khiển Nội bộ", "home", sess, content, flash))
            return

        if path == "/documents":
            store.log_access(client_ip, sess["email"], "GET", "/documents", "Xem Kho Tài liệu")
            docs = store.list_documents()
            preview_id = int(qs.get("preview", ["0"])[0]) if qs.get("preview", ["0"])[0].isdigit() else 0
            preview_html = ""
            if preview_id:
                doc = store.get_document(preview_id)
                if doc:
                    preview_html = f"""
                    <div class="card" style="border-color:#0284c7;">
                      <h2>Xem nhanh: {html.escape(doc['title'])} (<code>{html.escape(doc['filename'])}</code>)</h2>
                      <pre>{html.escape(doc['content'])}</pre>
                      <a class="btn btn-primary" href="/documents/download?id={doc['id']}">Tải tài liệu xuống</a>
                    </div>"""

            rows = ""
            for d in docs:
                cls_badge = "b-red" if "MẬT" in d["classification"] or "MAT" in d["classification"] else "b-blue"
                rows += f"""<tr>
                  <td><strong>{html.escape(d['title'])}</strong><br><span style="color:#64748b;font-size:0.8rem;"><code>{html.escape(d['filename'])}</code></span></td>
                  <td>{html.escape(d['category'])}</td>
                  <td><span class="badge {cls_badge}">{html.escape(d['classification'])}</span></td>
                  <td>{html.escape(d['uploaded_by'])}<br><span style="color:#64748b;font-size:0.78rem;">{html.escape(d['created_at'])}</span></td>
                  <td>
                    <a class="btn btn-light" href="/documents?preview={d['id']}">Xem</a>
                    <a class="btn btn-primary" href="/documents/download?id={d['id']}">Tải về</a>
                  </td>
                </tr>"""

            content = f"""
            {preview_html}
            <div class="card">
              <h2>Danh sách Tài liệu Nội bộ Công ty</h2>
              <table>
                <thead><tr><th>Tiêu đề &amp; Tên tệp</th><th>Danh mục</th><th>Độ mật</th><th>Người đăng</th><th>Thao tác</th></tr></thead>
                <tbody>{rows}</tbody>
              </table>
            </div>
            <div class="card">
              <h2>+ Tải lên Tài liệu Nội bộ mới</h2>
              <form method="POST" action="/documents/upload">
                <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
                <label>Chọn tệp văn bản từ máy (tùy chọn .txt/.md/.csv) hoặc nhập nội dung bên dưới:
                  <input type="file" id="filePicker" accept=".txt,.md,.csv,.log,.json">
                </label>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;">
                  <label>Tên tệp *<input id="docFilename" name="filename" placeholder="vd: Bien_ban_hop.txt" required></label>
                  <label>Tiêu đề tài liệu *<input name="title" placeholder="vd: Biên bản họp giao ban tháng 12" required></label>
                  <label>Danh mục<select name="category"><option>An toàn thông tin</option><option>Tài chính</option><option>Kỹ thuật</option><option>Nhân sự</option></select></label>
                  <label>Mức độ bảo mật<select name="classification"><option>NỘI BỘ</option><option>TỐI MẬT</option></select></label>
                </div>
                <label>Nội dung tài liệu *<textarea id="docContent" name="content" rows="4" required placeholder="Nhập nội dung tài liệu nội bộ..."></textarea></label>
                <button type="submit" class="btn btn-primary">Lưu lên Kho Nội bộ</button>
              </form>
              <script>
                document.getElementById('filePicker').addEventListener('change', function(e) {{
                  const f = e.target.files[0];
                  if (!f) return;
                  document.getElementById('docFilename').value = f.name;
                  const r = new FileReader();
                  r.onload = function(ev) {{ document.getElementById('docContent').value = ev.target.result; }};
                  r.readAsText(f);
                }});
              </script>
            </div>
            """
            self._send_html(200, self._layout("Kho Tài liệu Nội bộ", "docs", sess, content, flash))
            return

        if path == "/documents/download":
            doc_id_str = qs.get("id", ["0"])[0]
            if not doc_id_str.isdigit():
                self._send_html(400, "Mã tài liệu không hợp lệ")
                return
            doc = store.get_document(int(doc_id_str))
            if not doc:
                self._send_html(404, "Không tìm thấy tài liệu")
                return
            store.log_access(client_ip, sess["email"], "GET", "/documents/download", f"Tải xuống {doc['filename']}")
            data = doc["content"].encode("utf-8")
            self._send_bytes(
                200,
                "text/plain; charset=utf-8",
                data,
                {"Content-Disposition": f'attachment; filename="{doc["filename"]}"'},
            )
            return

        if path == "/directory":
            q = qs.get("q", [""])[0].strip()
            store.log_access(client_ip, sess["email"], "GET", "/directory", f"Tra cứu Danh bạ '{q}'")
            staff = store.search_employees(q)
            rows = "".join(
                f"<tr><td><strong>{html.escape(s['full_name'])}</strong></td><td><code>{html.escape(s['email'])}</code></td><td>{html.escape(s['department'])}</td><td>{html.escape(s['title'])}</td><td><code>Máy lẻ {html.escape(s['phone_ext'])}</code></td></tr>"
                for s in staff
            ) or '<tr><td colspan="5">Không tìm thấy nhân sự phù hợp.</td></tr>'
            content = f"""
            <div class="card">
              <form method="GET" action="/directory" style="display:flex;gap:10px;margin-bottom:16px;">
                <input name="q" value="{html.escape(q)}" placeholder="Tìm theo họ tên, phòng ban, chức vụ hoặc email..." style="margin-top:0;">
                <button type="submit" class="btn btn-primary">Tìm kiếm</button>
              </form>
              <table>
                <thead><tr><th>Họ và tên</th><th>Email</th><th>Phòng ban</th><th>Chức vụ</th><th>Số nội bộ</th></tr></thead>
                <tbody>{rows}</tbody>
              </table>
            </div>
            """
            self._send_html(200, self._layout("Danh bạ Nhân sự", "dir", sess, content, flash))
            return

        if path == "/tickets":
            store.log_access(client_ip, sess["email"], "GET", "/tickets", "Xem Yêu cầu IT")
            tickets = store.list_tickets()
            rows = ""
            for t in tickets:
                is_closed = t["status"] in ("Đã xử lý", "Da xu ly")
                st_badge = "b-green" if is_closed else "b-amber"
                pr_badge = "b-red" if ("Khẩn" in t["priority"] or "Khan" in t["priority"] or t["priority"] == "Cao") else "b-blue"
                close_btn = (
                    f'<form method="POST" action="/tickets/close" style="margin:0;"><input type="hidden" name="csrf_token" value="{html.escape(sess["csrf"])}"><input type="hidden" name="id" value="{t["id"]}"><button class="btn btn-light" type="submit">Đánh dấu đã xử lý</button></form>'
                    if not is_closed
                    else '<span style="color:#64748b;">Hoàn tất</span>'
                )
                rows += f"""<tr>
                  <td>#{t['id']}</td>
                  <td><strong>{html.escape(t['title'])}</strong><br><span style="color:#475569;font-size:0.83rem;">{html.escape(t['description'])}</span></td>
                  <td><span class="badge {pr_badge}">{html.escape(t['priority'])}</span></td>
                  <td>{html.escape(t['created_by'])}<br><span style="color:#64748b;font-size:0.78rem;">{html.escape(t['created_at'])}</span></td>
                  <td><span class="badge {st_badge}">{html.escape(t['status'])}</span></td>
                  <td>{close_btn}</td>
                </tr>"""

            content = f"""
            <div class="card">
              <h2>+ Gửi Yêu cầu Hỗ trợ IT / Báo cáo Sự cố Bảo mật</h2>
              <form method="POST" action="/tickets/create">
                <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;">
                  <label>Tiêu đề yêu cầu *<input id="tkTitle" name="title" placeholder="vd: Báo mất laptop công ty - Khóa quyền truy cập gấp" required></label>
                  <label>Mức độ ưu tiên<select id="tkPrio" name="priority"><option>Trung bình</option><option>Cao</option><option>Khẩn cấp (Mất thiết bị)</option></select></label>
                  <label>Phân loại<select id="tkCat" name="category"><option>Sự cố Bảo mật / Thu hồi quyền</option><option>Cấp quyền truy cập</option><option>Hỗ trợ Hệ thống</option></select></label>
                </div>
                <label>Mô tả chi tiết *<textarea id="tkDesc" name="description" rows="3" required placeholder="Mô tả sự cố hoặc thông tin nhân viên cần hỗ trợ..."></textarea></label>
                <div style="display:flex;gap:10px;flex-wrap:wrap;">
                  <button type="submit" class="btn btn-primary">Gửi phiếu yêu cầu</button>
                  <button type="button" class="btn btn-danger" onclick="fillLostLaptop()">Điền nhanh: Báo mất laptop</button>
                </div>
              </form>
              <script>
                function fillLostLaptop() {{
                  document.getElementById('tkTitle').value = 'KHẨN CẤP: Thất lạc laptop công ty - Yêu cầu khóa quyền truy cập từ xa';
                  document.getElementById('tkPrio').value = 'Khẩn cấp (Mất thiết bị)';
                  document.getElementById('tkCat').value = 'Sự cố Bảo mật / Thu hồi quyền';
                  document.getElementById('tkDesc').value = 'Nhân viên làm thất lạc máy tính xách tay công ty (tài khoản client2). Đề nghị bộ phận IT thu hồi chứng chỉ và ngắt phiên truy cập ngay lập tức.';
                }}
              </script>
            </div>
            <div class="card">
              <h2>Danh sách Phiếu Yêu cầu &amp; Sự cố</h2>
              <table>
                <thead><tr><th>Mã</th><th>Nội dung</th><th>Ưu tiên</th><th>Người gửi</th><th>Trạng thái</th><th>Xử lý</th></tr></thead>
                <tbody>{rows}</tbody>
              </table>
            </div>
            """
            self._send_html(200, self._layout("Hỗ trợ IT & Sự cố Bảo mật", "tickets", sess, content, flash))
            return

        if path == "/audit":
            logs = store.list_access_logs(50)
            rows = ""
            for lg in logs:
                rows += f"<tr><td>{html.escape(lg['timestamp'])}</td><td><code>{html.escape(lg['client_ip'])}</code></td><td>{html.escape(lg['user_email'])}</td><td><code>{html.escape(lg['method'])} {html.escape(lg['path'])}</code></td><td>{html.escape(lg['action'])}</td></tr>"
            content = f"""
            <div class="card">
              <h2>Nhật ký Hoạt động Hệ thống Nội bộ</h2>
              <table>
                <thead><tr><th>Thời gian</th><th>Địa chỉ IP</th><th>Tài khoản</th><th>Đường dẫn</th><th>Hoạt động</th></tr></thead>
                <tbody>{rows}</tbody>
              </table>
            </div>
            """
            self._send_html(200, self._layout("Nhật ký Hoạt động", "audit", sess, content, flash))
            return

        self._send_html(404, "<h1>404 — Không tìm thấy trang</h1>")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        form = self._read_post_form()
        client_ip = self._client_ip()
        store: IntranetStore = self.server.store

        if path == "/login":
            email = form.get("email", "").strip()
            password = form.get("password", "")
            emp = store.authenticate(email, password)
            if not emp:
                store.log_access(client_ip, email or "unknown", "POST", "/login", "Đăng nhập thất bại")
                self._redirect("/login?err=" + urllib.parse.quote("Sai email hoặc mật khẩu."))
                return
            sid = store.create_session(emp)
            store.log_access(client_ip, emp["email"], "POST", "/login", "Đăng nhập thành công")
            self._redirect("/", set_cookie=f"techcorp_sid={sid}; Path=/; HttpOnly; SameSite=Lax")
            return

        sess = self._current_session()
        if not sess:
            self._redirect("/login")
            return

        if not self._check_csrf(sess, form):
            self._send_html(403, "<h1>403 — Phiên làm việc không hợp lệ (CSRF)</h1>")
            return

        if path == "/logout":
            store.log_access(client_ip, sess["email"], "POST", "/logout", "Đăng xuất")
            store.delete_session(self._get_cookie_sid())
            self._redirect("/login", set_cookie="techcorp_sid=; Path=/; Max-Age=0")
            return

        if path == "/documents/upload":
            filename = form.get("filename", "Tai_lieu.txt").strip()
            title = form.get("title", "").strip() or filename
            category = form.get("category", "An toàn thông tin").strip()
            classification = form.get("classification", "NỘI BỘ").strip()
            content = form.get("content", "")
            store.add_document(filename, title, category, classification, content, sess["email"])
            store.log_access(client_ip, sess["email"], "POST", "/documents/upload", f"Tải lên {filename}")
            self._redirect("/documents?ok=" + urllib.parse.quote(f"Đã lưu tài liệu '{title}' lên kho nội bộ."))
            return

        if path == "/tickets/create":
            title = form.get("title", "").strip()
            priority = form.get("priority", "Trung bình").strip()
            category = form.get("category", "Hỗ trợ Hệ thống").strip()
            description = form.get("description", "").strip()
            if not title:
                self._redirect("/tickets?err=" + urllib.parse.quote("Vui lòng nhập tiêu đề yêu cầu."))
                return
            store.add_ticket(title, priority, category, description, sess["email"], client_ip)
            store.log_access(client_ip, sess["email"], "POST", "/tickets/create", f"Tạo phiếu: {title}")
            self._redirect("/tickets?ok=" + urllib.parse.quote("Đã gửi phiếu yêu cầu tới bộ phận IT."))
            return

        if path == "/tickets/close":
            tid = form.get("id", "0")
            if tid.isdigit():
                store.close_ticket(int(tid))
                store.log_access(client_ip, sess["email"], "POST", "/tickets/close", f"Đóng phiếu #{tid}")
            self._redirect("/tickets?ok=" + urllib.parse.quote("Đã cập nhật trạng thái phiếu."))
            return

        self._send_html(404, "<h1>404 — Không tìm thấy trang</h1>")

    def log_message(self, format: str, *args) -> None:
        print(f"[{local_now_str()}] [INTRANET] {self.client_address[0]} - {format % args}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="TechCorp Enterprise Intranet Web Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind IP address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080)")
    parser.add_argument("--db", default="/var/lib/vpn-site/intranet.db", help="SQLite DB path")
    args = parser.parse_args()

    server = ReusableThreadingHTTPServer((args.host, args.port), IntranetHandler)
    server.store = IntranetStore(args.db)
    print(f"[TechCorp Intranet] Listening on http://{args.host}:{args.port} (local IP {get_server_ip()})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[TechCorp Intranet] Shutting down...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
