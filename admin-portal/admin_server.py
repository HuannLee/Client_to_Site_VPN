#!/usr/bin/env python3
"""Cổng Quản trị VPN TechCorp (TechCorp VPN Admin Console - HTTPS :8443).

Zero-dependency Python 3 (stdlib only, Python 3.12-3.14 compatible) web console
for mid-size enterprise Client-to-Site VPN administration:
  - HTTPS (TLS) signed by TechCorp Root CA
  - PBKDF2-HMAC-SHA256 admin authentication + HttpOnly cookies + CSRF tokens
  - Live OpenVPN Management Interface (127.0.0.1:7505) session monitoring & instant kill
  - Easy-RSA 3 PKI issuance (ECDSA P-256) & inline .ovpn profile generation
  - Instant Certificate Revocation (CRL update + active session kick)
  - Live iptables VPN_SITE_FW packet counters & OpenVPN/Admin audit logs
"""

import argparse
import datetime
import hashlib
import hmac
import html
import http.cookies
import json
import os
import pathlib
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CN_REGEX = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$")
RESERVED_CNS = {"server", "ca", "ta", "tc"}


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def utc_now_str() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def local_now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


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


class AdminStore:
    """Thread-safe SQLite store and in-memory session manager."""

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
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vpn_users (
                    cn TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    email TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT DEFAULT '',
                    revoke_reason TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                """
            )
            cur = conn.execute("SELECT COUNT(*) FROM admins WHERE username = ?", ("admin",))
            if cur.fetchone()[0] == 0:
                conn.execute(
                    "INSERT INTO admins (username, full_name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                    (
                        "admin",
                        "Quản trị viên Hệ thống",
                        hash_password("TechCorp@2026"),
                        "Quản trị tối cao",
                        local_now_str(),
                    ),
                )
            else:
                conn.execute(
                    "UPDATE admins SET full_name = ?, role = ? WHERE username = ? AND full_name = 'IT Security Administrator'",
                    ("Quản trị viên Hệ thống", "Quản trị tối cao", "admin"),
                )

            # Idempotent migration for old unaccented seeded VPN users
            conn.execute(
                "UPDATE vpn_users SET full_name = ?, department = ?, notes = ? WHERE cn = 'client1' AND full_name = 'Nguyen Van An'",
                ("Nguyễn Văn An", "Kỹ thuật & ATTT", "Thiết bị làm việc từ xa #1"),
            )
            conn.execute(
                "UPDATE vpn_users SET full_name = ?, department = ?, notes = ? WHERE cn = 'client2' AND full_name = 'Tran Thi Binh'",
                ("Trần Thị Bình", "Kế toán - Tài chính", "Thiết bị làm việc từ xa #2"),
            )
            conn.commit()

    def authenticate(self, username: str, password: str) -> sqlite3.Row | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM admins WHERE username = ?", (username,)
            ).fetchone()
            if row and verify_password(password, row["password_hash"]):
                return row
            return None

    def create_session(self, username: str, full_name: str, role: str) -> str:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        with self._lock:
            self.sessions[sid] = {
                "username": username,
                "full_name": full_name,
                "role": role,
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

    def log_audit(self, actor: str, client_ip: str, action: str, target: str, detail: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (timestamp, actor, client_ip, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (local_now_str(), actor, client_ip, action, target, detail),
            )
            conn.commit()

    def get_audit_logs(self, limit: int = 40) -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()

    def upsert_vpn_user(
        self,
        cn: str,
        full_name: str,
        department: str,
        email: str,
        notes: str,
        created_by: str,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vpn_users (cn, full_name, department, email, notes, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cn) DO UPDATE SET
                    full_name=excluded.full_name,
                    department=excluded.department,
                    email=excluded.email,
                    notes=excluded.notes
                """,
                (cn, full_name, department, email, notes, created_by, local_now_str()),
            )
            conn.commit()

    def sync_existing_cert(self, cn: str, is_revoked: bool) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT cn FROM vpn_users WHERE cn = ?", (cn,)).fetchone()
            if not row:
                default_names = {
                    "client1": ("Nguyễn Văn An", "Kỹ thuật & ATTT", "an.nguyen@techcorp.vn", "Thiết bị làm việc từ xa #1"),
                    "client2": ("Trần Thị Bình", "Kế toán - Tài chính", "binh.tran@techcorp.vn", "Thiết bị làm việc từ xa #2"),
                }
                full_name, dept, email, notes = default_names.get(
                    cn, (cn, "Nhân viên", f"{cn}@techcorp.vn", "Đồng bộ từ hệ thống PKI")
                )
                conn.execute(
                    """
                    INSERT INTO vpn_users (cn, full_name, department, email, notes, created_by, created_at, revoked_at, revoke_reason)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cn,
                        full_name,
                        dept,
                        email,
                        notes,
                        "system-pki",
                        local_now_str(),
                        local_now_str() if is_revoked else "",
                        "Đã thu hồi trên PKI" if is_revoked else "",
                    ),
                )
                conn.commit()

    def mark_revoked(self, cn: str, reason: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE vpn_users SET revoked_at = ?, revoke_reason = ? WHERE cn = ?",
                (local_now_str(), reason, cn),
            )
            conn.commit()

    def get_all_vpn_users(self) -> dict[str, dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM vpn_users ORDER BY created_at DESC").fetchall()
            return {r["cn"]: dict(r) for r in rows}


class VpnBackend:
    """Interfaces with Easy-RSA 3, OpenVPN Management Socket, iptables, and logs."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.easyrsa_dir = pathlib.Path(args.easyrsa_dir)
        self.ovpn_server_dir = pathlib.Path(args.ovpn_server_dir)
        self.clients_dir = pathlib.Path(args.clients_dir)
        self.mgmt_host = args.mgmt_host
        self.mgmt_port = args.mgmt_port
        self.server_wan_ip = args.server_wan_ip or self._detect_wan_ip()
        self.log_file = pathlib.Path("/var/log/openvpn/openvpn.log")
        self.status_file = pathlib.Path("/var/log/openvpn/openvpn-status.log")
        self._pki_lock = threading.Lock()

    def _detect_wan_ip(self) -> str:
        c1 = self.clients_dir / "client1.ovpn"
        if c1.exists():
            try:
                for line in c1.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("remote "):
                        parts = line.split()
                        if len(parts) >= 2:
                            return parts[1]
            except OSError:
                pass
        try:
            res = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    m = re.search(r"192\.168\.56\.\d+", line)
                    if m:
                        return m.group(0)
        except Exception:
            pass
        return "192.168.56.101"

    def parse_easyrsa_index(self) -> list[dict]:
        index_path = self.easyrsa_dir / "pki" / "index.txt"
        if not index_path.exists():
            return []
        entries: list[dict] = []
        for raw in index_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not raw.strip():
                continue
            parts = raw.split("\t")
            if len(parts) < 6:
                continue
            status, expiry, revoked_at, serial, _unknown, dn = parts[:6]
            m = re.search(r"/CN=([^/\s]+)", dn)
            cn = m.group(1) if m else dn
            if cn in RESERVED_CNS:
                continue
            entries.append(
                {
                    "status": status,
                    "expiry": expiry,
                    "revoked_at": revoked_at,
                    "serial": serial,
                    "cn": cn,
                }
            )
        return entries

    def query_mgmt(self, command: str) -> tuple[bool, str]:
        try:
            with socket.create_connection((self.mgmt_host, self.mgmt_port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                try:
                    sock.recv(4096)
                except socket.timeout:
                    pass
                sock.sendall((command + "\n").encode("utf-8"))
                chunks: list[bytes] = []
                while True:
                    try:
                        data = sock.recv(8192)
                        if not data:
                            break
                        chunks.append(data)
                        text = b"".join(chunks).decode("utf-8", errors="replace")
                        if "\nEND" in text or "SUCCESS:" in text or "ERROR:" in text:
                            break
                    except socket.timeout:
                        break
                sock.sendall(b"quit\n")
                return True, b"".join(chunks).decode("utf-8", errors="replace")
        except Exception as exc:
            return False, str(exc)

    def get_live_sessions(self) -> list[dict]:
        ok, raw = self.query_mgmt("status 2")
        sessions: list[dict] = []
        if ok and "CLIENT_LIST" in raw:
            for line in raw.splitlines():
                if line.startswith("CLIENT_LIST,"):
                    cols = line.split(",")
                    if len(cols) >= 8:
                        sessions.append(
                            {
                                "cn": cols[1],
                                "real_addr": cols[2],
                                "virtual_ip": cols[3],
                                "bytes_recv": int(cols[5]) if cols[5].isdigit() else 0,
                                "bytes_sent": int(cols[6]) if cols[6].isdigit() else 0,
                                "connected_since": cols[7],
                            }
                        )
            return sessions

        if self.status_file.exists():
            try:
                text = self.status_file.read_text(encoding="utf-8", errors="ignore")
                in_clients = False
                for line in text.splitlines():
                    if line.startswith("Common Name,Real Address"):
                        in_clients = True
                        continue
                    if line.startswith("ROUTING TABLE"):
                        break
                    if in_clients and "," in line:
                        cols = line.split(",")
                        if len(cols) >= 5:
                            sessions.append(
                                {
                                    "cn": cols[0],
                                    "real_addr": cols[1],
                                    "virtual_ip": "-",
                                    "bytes_recv": int(cols[2]) if cols[2].isdigit() else 0,
                                    "bytes_sent": int(cols[3]) if cols[3].isdigit() else 0,
                                    "connected_since": cols[4],
                                }
                            )
            except OSError:
                pass
        return sessions

    def get_service_status(self) -> dict:
        service_active = "unknown"
        tun_ip = "Chưa có"
        try:
            res = subprocess.run(
                ["systemctl", "is-active", "openvpn-server@server"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            service_active = res.stdout.strip() or "inactive"
        except Exception:
            service_active = "offline"

        try:
            res = subprocess.run(
                ["ip", "-4", "-br", "addr", "show", "tun0"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0 and res.stdout.strip():
                parts = res.stdout.split()
                if len(parts) >= 3:
                    tun_ip = parts[2]
        except Exception:
            pass

        return {
            "service_active": service_active,
            "tun_ip": tun_ip,
            "wan_ip": self.server_wan_ip,
        }

    def build_inline_ovpn(self, cn: str) -> tuple[bool, str]:
        if not CN_REGEX.match(cn) or cn in RESERVED_CNS:
            return False, "Tên định danh không hợp lệ."
        ca_crt = self.easyrsa_dir / "pki" / "ca.crt"
        cli_crt = self.easyrsa_dir / "pki" / "issued" / f"{cn}.crt"
        cli_key = self.easyrsa_dir / "pki" / "private" / f"{cn}.key"
        tc_key = self.ovpn_server_dir / "tc.key"
        for p in (ca_crt, cli_crt, cli_key, tc_key):
            if not p.exists():
                return False, f"Không tìm thấy tệp chứng chỉ: {p}"

        try:
            ca_pem = subprocess.run(
                ["openssl", "x509", "-in", str(ca_crt)],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            ).stdout.strip()
            cert_pem = subprocess.run(
                ["openssl", "x509", "-in", str(cli_crt)],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            ).stdout.strip()
            key_pem = cli_key.read_text(encoding="utf-8").strip()
            tc_pem = tc_key.read_text(encoding="utf-8").strip()
        except Exception as exc:
            return False, f"Lỗi đọc chứng chỉ: {exc}"

        ovpn = f"""client
dev tun
proto udp
remote {self.server_wan_ip} 1194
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
{ca_pem}
</ca>

<cert>
{cert_pem}
</cert>

<key>
{key_pem}
</key>

<tls-crypt>
{tc_pem}
</tls-crypt>
"""
        self.clients_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.clients_dir / f"{cn}.ovpn"
        out_path.write_text(ovpn, encoding="utf-8")
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        return True, ovpn

    def issue_client_cert(self, cn: str) -> tuple[bool, str]:
        if not CN_REGEX.match(cn) or cn.lower() in RESERVED_CNS:
            return False, "Tên định danh (CN) chỉ được chứa chữ cái, số, '.', '_', '-' (2-32 ký tự) và không trùng tên hệ thống."
        if not (self.easyrsa_dir / "easyrsa").exists():
            return False, f"Không tìm thấy Easy-RSA tại {self.easyrsa_dir}."

        with self._pki_lock:
            existing = {e["cn"] for e in self.parse_easyrsa_index()}
            if cn in existing or (self.easyrsa_dir / "pki" / "issued" / f"{cn}.crt").exists():
                return False, f"Chứng chỉ '{cn}' đã tồn tại trong hệ thống."

            env = os.environ.copy()
            env["EASYRSA_BATCH"] = "1"
            env["EASYRSA_ALGO"] = "ec"
            env["EASYRSA_CURVE"] = "prime256v1"
            try:
                res = subprocess.run(
                    ["./easyrsa", "--batch", "build-client-full", cn, "nopass"],
                    cwd=str(self.easyrsa_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if res.returncode != 0:
                    return False, f"Lỗi cấp chứng chỉ: {res.stderr.strip() or res.stdout.strip()}"
            except Exception as exc:
                return False, f"Lỗi thực thi Easy-RSA: {exc}"

            ok, ovpn_or_err = self.build_inline_ovpn(cn)
            if not ok:
                return False, ovpn_or_err
            return True, f"Đã cấp chứng chỉ và tạo tệp cấu hình '{cn}.ovpn' thành công."

    def revoke_and_kick(self, cn: str) -> tuple[bool, str]:
        if not CN_REGEX.match(cn) or cn.lower() in RESERVED_CNS:
            return False, "Tên định danh không hợp lệ."
        if not (self.easyrsa_dir / "easyrsa").exists():
            return False, f"Không tìm thấy Easy-RSA tại {self.easyrsa_dir}."

        with self._pki_lock:
            env = os.environ.copy()
            env["EASYRSA_BATCH"] = "1"
            try:
                res_rev = subprocess.run(
                    ["./easyrsa", "--batch", "revoke", cn],
                    cwd=str(self.easyrsa_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if res_rev.returncode != 0:
                    return False, f"Lỗi thu hồi chứng chỉ: {res_rev.stderr.strip() or res_rev.stdout.strip()}"

                res_crl = subprocess.run(
                    ["./easyrsa", "--batch", "gen-crl"],
                    cwd=str(self.easyrsa_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if res_crl.returncode != 0:
                    return False, f"Lỗi cập nhật danh sách thu hồi: {res_crl.stderr.strip() or res_crl.stdout.strip()}"

                src_crl = self.easyrsa_dir / "pki" / "crl.pem"
                dst_crl = self.ovpn_server_dir / "crl.pem"
                dst_crl.write_bytes(src_crl.read_bytes())
                os.chmod(dst_crl, 0o644)
            except Exception as exc:
                return False, f"Lỗi cập nhật CRL: {exc}"

        ok_kick, kick_msg = self.query_mgmt(f"kill {cn}")
        kick_note = (
            "Đã ngắt kết nối hiện tại ngay lập tức."
            if ok_kick
            else "Hiện không có phiên đang kết nối."
        )
        return True, f"Đã thu hồi chứng chỉ '{cn}' và cập nhật CRL thành công. {kick_note}"

    def get_firewall_rules(self) -> list[dict]:
        try:
            res = subprocess.run(
                ["iptables", "-L", "VPN_SITE_FW", "-v", "-n"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode != 0:
                return []
            rows: list[dict] = []
            for line in res.stdout.splitlines()[2:]:
                parts = line.split(None, 8)
                if len(parts) >= 8:
                    rows.append(
                        {
                            "pkts": parts[0],
                            "bytes": parts[1],
                            "target": parts[2],
                            "prot": parts[3],
                            "in_if": parts[5],
                            "out_if": parts[6],
                            "src": parts[7],
                            "dst": parts[8].split()[0] if len(parts) > 8 else "",
                            "extra": " ".join(parts[8].split()[1:]) if len(parts) > 8 else "",
                        }
                    )
            return rows
        except Exception:
            return []

    def get_ca_and_crl_info(self) -> dict:
        ca_text = "Không tìm thấy chứng chỉ gốc (Root CA)."
        crl_text = "Không tìm thấy danh sách thu hồi (CRL)."
        ca_file = self.ovpn_server_dir / "ca.crt"
        crl_file = self.ovpn_server_dir / "crl.pem"
        if ca_file.exists():
            try:
                ca_text = subprocess.run(
                    ["openssl", "x509", "-in", str(ca_file), "-noout", "-subject", "-issuer", "-dates", "-fingerprint", "-sha256"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).stdout.strip()
            except Exception as exc:
                ca_text = str(exc)
        if crl_file.exists():
            try:
                crl_text = subprocess.run(
                    ["openssl", "crl", "-in", str(crl_file), "-text", "-noout"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).stdout.strip()
            except Exception as exc:
                crl_text = str(exc)
        return {"ca_text": ca_text, "crl_text": crl_text}

    def get_openvpn_logs(self, max_lines: int = 60) -> list[str]:
        if not self.log_file.exists():
            return ["(Chưa có tệp nhật ký /var/log/openvpn/openvpn.log)"]
        try:
            lines = self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            return lines[-max_lines:]
        except OSError as exc:
            return [f"Không đọc được nhật ký: {exc}"]


def fmt_bytes(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024:
            return f"{num:.1f} {unit}" if unit != "B" else f"{num} B"
        num /= 1024
    return f"{num:.1f} TB"


class AdminPortalHandler(BaseHTTPRequestHandler):
    server_version = "TechCorpVPNAdmin/2.1"

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _get_cookie_sid(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
            if "vpn_admin_sid" in c:
                return c["vpn_admin_sid"].value
        except Exception:
            pass
        return None

    def _current_session(self) -> dict | None:
        return self.server.store.get_session(self._get_cookie_sid())

    def _send_html(self, status: int, body: str, extra_headers: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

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
            ("/", "Tổng quan", "overview"),
            ("/users", "Quản lý Chứng chỉ VPN", "users"),
            ("/pki", "Chứng chỉ gốc & Thu hồi", "pki"),
            ("/security", "Tường lửa & Nhật ký", "security"),
        ]
        nav_html = "".join(
            f'<a href="{href}" class="nav-link {"active" if key == active else ""}">{label}</a>'
            for href, label, key in nav_items
        )
        flash_html = ""
        if flash:
            kind, msg = flash
            cls = "flash-ok" if kind == "ok" else "flash-err"
            flash_html = f'<div class="flash {cls}">{html.escape(msg)}</div>'

        csrf = html.escape(sess["csrf"])
        admin_name = html.escape(sess["full_name"])
        return f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — Quản trị VPN TechCorp</title>
  <style>
    :root {{ --bg:#0b1120; --panel:#111827; --card:#1e293b; --border:#334155; --text:#f1f5f9; --muted:#94a3b8; --blue:#38bdf8; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); display:flex; min-height:100vh; }}
    .sidebar {{ width:250px; background:var(--panel); border-right:1px solid var(--border); padding:20px 16px; display:flex; flex-direction:column; gap:8px; flex-shrink:0; }}
    .brand {{ font-size:1.1rem; font-weight:800; color:var(--blue); padding:4px 8px 14px; border-bottom:1px solid var(--border); margin-bottom:8px; }}
    .brand small {{ display:block; color:var(--muted); font-weight:500; font-size:0.78rem; margin-top:3px; }}
    .nav-link {{ display:block; padding:10px 12px; border-radius:8px; color:#cbd5e1; text-decoration:none; font-size:0.92rem; font-weight:500; }}
    .nav-link:hover {{ background:#1e293b; color:#fff; }}
    .nav-link.active {{ background:#0284c7; color:#fff; font-weight:700; }}
    .sidebar-footer {{ margin-top:auto; padding-top:14px; border-top:1px solid var(--border); font-size:0.82rem; color:var(--muted); }}
    .main {{ flex:1; padding:28px 32px; overflow-x:auto; }}
    .topbar {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:22px; }}
    h1 {{ margin:0; font-size:1.45rem; }}
    h2 {{ margin:0 0 14px; font-size:1.05rem; color:#e2e8f0; }}
    .grid-4 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin-bottom:22px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }}
    .kpi-label {{ font-size:0.8rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }}
    .kpi-val {{ font-size:1.6rem; font-weight:800; margin-top:6px; }}
    .badge {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:0.75rem; font-weight:700; }}
    .b-green {{ background:#14532d; color:#86efac; }}
    .b-red {{ background:#7f1d1d; color:#fca5a5; }}
    .b-blue {{ background:#0c4a6e; color:#7dd3fc; }}
    .b-amber {{ background:#78350f; color:#fde68a; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
    th, td {{ text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:middle; }}
    th {{ color:var(--muted); font-weight:600; }}
    code, pre {{ background:#020617; color:#7dd3fc; border-radius:6px; font-family:ui-monospace,Consolas,monospace; }}
    code {{ padding:2px 6px; font-size:0.85em; }}
    pre {{ padding:14px; overflow-x:auto; font-size:0.82rem; line-height:1.45; border:1px solid var(--border); }}
    input, select {{ width:100%; padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:#0f172a; color:var(--text); margin-top:4px; }}
    label {{ display:block; font-size:0.84rem; color:#cbd5e1; margin-bottom:12px; }}
    .form-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; }}
    .btn {{ display:inline-block; padding:8px 14px; border-radius:8px; border:none; font-weight:600; font-size:0.84rem; cursor:pointer; text-decoration:none; }}
    .btn-primary {{ background:#0284c7; color:#fff; }}
    .btn-primary:hover {{ background:#0369a1; }}
    .btn-danger {{ background:#dc2626; color:#fff; }}
    .btn-danger:hover {{ background:#b91c1c; }}
    .btn-amber {{ background:#d97706; color:#fff; }}
    .btn-ghost {{ background:#334155; color:#f1f5f9; }}
    .flash {{ padding:12px 16px; border-radius:10px; margin-bottom:18px; font-weight:600; font-size:0.9rem; }}
    .flash-ok {{ background:#14532d; border:1px solid #22c55e; color:#dcfce7; }}
    .flash-err {{ background:#7f1d1d; border:1px solid #ef4444; color:#fee2e2; }}
    .actions {{ display:flex; gap:6px; flex-wrap:wrap; }}
  </style>
</head>
<body>
  <aside class="sidebar">
    <div class="brand">TechCorp VPN Admin<small>Quản trị truy cập từ xa</small></div>
    {nav_html}
    <div class="sidebar-footer">
      <div>Tài khoản: <strong>{admin_name}</strong></div>
      <form method="POST" action="/logout" style="margin-top:10px;">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button type="submit" class="btn btn-ghost" style="width:100%;">Đăng xuất</button>
      </form>
    </div>
  </aside>
  <main class="main">
    <div class="topbar">
      <h1>{html.escape(title)}</h1>
      <span class="badge b-blue">Hệ thống Bảo mật Nội bộ</span>
    </div>
    {flash_html}
    {content}
  </main>
</body>
</html>"""

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            payload = json.dumps({"status": "ok", "service": "techcorp-vpn-admin", "time": utc_now_str()}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/login":
            sess = self._current_session()
            if sess:
                self._redirect("/")
                return
            err = qs.get("err", [""])[0]
            err_html = f'<div style="background:#7f1d1d;color:#fee2e2;padding:10px;border-radius:8px;margin-bottom:14px;font-size:0.88rem;">{html.escape(err)}</div>' if err else ""
            login_page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Đăng nhập — Quản trị VPN TechCorp</title>
  <style>
    body {{ margin:0; font-family:system-ui,sans-serif; background:#0b1120; color:#f1f5f9; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:20px; }}
    .box {{ width:100%; max-width:400px; background:#1e293b; border:1px solid #334155; border-radius:14px; padding:28px; }}
    h1 {{ margin:0 0 6px; font-size:1.35rem; color:#38bdf8; }}
    p {{ margin:0 0 20px; color:#94a3b8; font-size:0.88rem; }}
    label {{ display:block; font-size:0.85rem; margin-bottom:14px; color:#cbd5e1; }}
    input {{ width:100%; box-sizing:border-box; padding:10px; margin-top:5px; border-radius:8px; border:1px solid #334155; background:#0f172a; color:#f8fafc; }}
    button {{ width:100%; padding:11px; border:none; border-radius:8px; background:#0284c7; color:#fff; font-weight:700; cursor:pointer; font-size:0.95rem; margin-top:4px; }}
    button:hover {{ background:#0369a1; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>Cổng Quản trị VPN TechCorp</h1>
    <p>Đăng nhập bằng tài khoản Quản trị viên Hệ thống</p>
    {err_html}
    <form method="POST" action="/login">
      <label>Tên đăng nhập<input name="username" value="admin" placeholder="Nhập tên đăng nhập" required autofocus></label>
      <label>Mật khẩu<input name="password" type="password" value="TechCorp@2026" placeholder="Nhập mật khẩu" required></label>
      <button type="submit">Đăng nhập</button>
    </form>
  </div>
</body>
</html>"""
            self._send_html(200, login_page)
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

        backend: VpnBackend = self.server.backend
        store: AdminStore = self.server.store

        pki_entries = backend.parse_easyrsa_index()
        for e in pki_entries:
            store.sync_existing_cert(e["cn"], e["status"] == "R")

        if path == "/":
            svc = backend.get_service_status()
            sessions = backend.get_live_sessions()
            fw_rules = backend.get_firewall_rules()
            active_cnt = sum(1 for e in pki_entries if e["status"] == "V")
            revoked_cnt = sum(1 for e in pki_entries if e["status"] == "R")
            drop_pkts = next((r["pkts"] for r in fw_rules if r["target"] == "DROP"), "0")

            sess_rows = ""
            for s in sessions:
                sess_rows += f"""<tr>
                  <td><strong>{html.escape(s['cn'])}</strong></td>
                  <td><code>{html.escape(s['real_addr'])}</code></td>
                  <td><code>{html.escape(s['virtual_ip'])}</code></td>
                  <td>{fmt_bytes(s['bytes_recv'])} / {fmt_bytes(s['bytes_sent'])}</td>
                  <td>{html.escape(s['connected_since'])}</td>
                  <td>
                    <form method="POST" action="/users/kick" style="display:inline;">
                      <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
                      <input type="hidden" name="cn" value="{html.escape(s['cn'])}">
                      <button type="submit" class="btn btn-amber">Ngắt kết nối</button>
                    </form>
                  </td>
                </tr>"""
            if not sess_rows:
                sess_rows = '<tr><td colspan="6" style="color:#94a3b8;">Hiện không có nhân viên nào đang kết nối VPN.</td></tr>'

            svc_badge = (
                '<span class="badge b-green">ĐANG HOẠT ĐỘNG</span>'
                if svc["service_active"] == "active"
                else f'<span class="badge b-amber">{html.escape(svc["service_active"].upper())}</span>'
            )
            content = f"""
            <div class="grid-4">
              <div class="card"><div class="kpi-label">Trạng thái Dịch vụ VPN</div><div class="kpi-val">{svc_badge}</div><div style="font-size:0.8rem;color:#94a3b8;margin-top:6px;">Giao diện ảo: <code>{html.escape(svc['tun_ip'])}</code></div></div>
              <div class="card"><div class="kpi-label">Phiên đang trực tuyến</div><div class="kpi-val" style="color:#38bdf8;">{len(sessions)}</div><div style="font-size:0.8rem;color:#94a3b8;margin-top:6px;">Cổng tiếp nhận: <code>{html.escape(svc['wan_ip'])}:1194</code></div></div>
              <div class="card"><div class="kpi-label">Chứng chỉ Hiệu lực / Thu hồi</div><div class="kpi-val"><span style="color:#22c55e;">{active_cnt}</span> / <span style="color:#ef4444;">{revoked_cnt}</span></div><div style="font-size:0.8rem;color:#94a3b8;margin-top:6px;">Chuẩn ECDSA P-256</div></div>
              <div class="card"><div class="kpi-label">Lưu lượng bị Tường lửa chặn</div><div class="kpi-val" style="color:#f59e0b;">{html.escape(str(drop_pkts))}</div><div style="font-size:0.8rem;color:#94a3b8;margin-top:6px;">Gói tin vi phạm chính sách</div></div>
            </div>

            <div class="card">
              <h2>Danh sách Phiên VPN đang kết nối</h2>
              <table>
                <thead><tr><th>Tên định danh</th><th>IP Nguồn</th><th>IP Nội bộ cấp phát</th><th>Nhận / Gửi</th><th>Thời điểm kết nối</th><th>Thao tác</th></tr></thead>
                <tbody>{sess_rows}</tbody>
              </table>
            </div>

            <div class="card">
              <h2>Chính sách Mã hóa &amp; Bảo mật Đường truyền</h2>
              <table>
                <tbody>
                  <tr><th>Kênh điều khiển &amp; Xác thực</th><td><code>TLS 1.2+</code> xác thực hai chiều (Chứng chỉ số ECDSA <code>prime256v1</code> + ECDHE)</td></tr>
                  <tr><th>Bảo vệ bắt tay kết nối</th><td><code>tls-crypt</code> (Mã hóa và xác thực gói tin điều khiển, chống dò quét cổng)</td></tr>
                  <tr><th>Mã hóa dữ liệu</th><td><code>AES-256-GCM</code> kết hợp kiểm tra toàn vẹn <code>SHA256</code></td></tr>
                  <tr><th>Phạm vi định tuyến</th><td>Chỉ định tuyến mạng nội bộ công ty (<code>10.10.20.0/24</code>)</td></tr>
                  <tr><th>Thu hồi quyền truy cập</th><td>Kiểm tra danh sách thu hồi <code>CRL</code> và ngắt phiên trực tiếp khi phát hiện mất thiết bị</td></tr>
                </tbody>
              </table>
            </div>
            """
            self._send_html(200, self._layout("Tổng quan Hệ thống VPN", "overview", sess, content, flash))
            return

        if path == "/users":
            db_users = store.get_all_vpn_users()
            live_cns = {s["cn"]: s for s in backend.get_live_sessions()}
            rows_html = ""
            for e in pki_entries:
                cn = e["cn"]
                u = db_users.get(cn, {})
                is_rev = e["status"] == "R"
                online = live_cns.get(cn)
                status_badge = '<span class="badge b-red">ĐÃ THU HỒI</span>' if is_rev else '<span class="badge b-green">HOẠT ĐỘNG</span>'
                if online and not is_rev:
                    status_badge += f' <span class="badge b-blue">TRỰC TUYẾN ({html.escape(online["virtual_ip"])})</span>'

                if is_rev:
                    action_cell = '<span style="color:#94a3b8;font-size:0.82rem;">Đã vô hiệu hóa</span>'
                else:
                    action_cell = f"""
                    <div class="actions">
                      <a class="btn btn-primary" href="/users/download?cn={urllib.parse.quote(cn)}">Tải tệp .ovpn</a>
                      <form method="POST" action="/users/revoke" onsubmit="return confirm('Xác nhận thu hồi chứng chỉ của {html.escape(cn)} và ngắt kết nối ngay lập tức?');">
                        <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
                        <input type="hidden" name="cn" value="{html.escape(cn)}">
                        <input type="hidden" name="reason" value="Thu hồi bởi Quản trị viên">
                        <button type="submit" class="btn btn-danger">Thu hồi &amp; Ngắt</button>
                      </form>
                    </div>"""

                rows_html += f"""<tr>
                  <td><strong>{html.escape(cn)}</strong></td>
                  <td>{html.escape(u.get('full_name', cn))}<br><span style="color:#94a3b8;font-size:0.78rem;">{html.escape(u.get('email', ''))}</span></td>
                  <td>{html.escape(u.get('department', '-'))}</td>
                  <td><code>{html.escape(e['serial'])}</code></td>
                  <td>{status_badge}</td>
                  <td>{action_cell}</td>
                </tr>"""

            if not rows_html:
                rows_html = '<tr><td colspan="6" style="color:#94a3b8;">Chưa có chứng chỉ nhân viên nào được cấp phát.</td></tr>'

            content = f"""
            <div class="card">
              <h2>+ Cấp chứng chỉ VPN mới cho Nhân viên</h2>
              <form method="POST" action="/users/create">
                <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}">
                <div class="form-grid">
                  <label>Tên định danh (Common Name) *
                    <input name="cn" placeholder="vd: minh.le" pattern="[a-zA-Z0-9][a-zA-Z0-9._-]{{1,31}}" required>
                  </label>
                  <label>Họ và tên nhân viên *
                    <input name="full_name" placeholder="vd: Lê Hoàng Minh" required>
                  </label>
                  <label>Phòng ban
                    <select name="department">
                      <option>Kỹ thuật &amp; ATTT</option>
                      <option>Kế toán - Tài chính</option>
                      <option>Kinh doanh</option>
                      <option>Nhân sự</option>
                      <option>Ban Giám đốc</option>
                    </select>
                  </label>
                  <label>Email công ty
                    <input name="email" type="email" placeholder="minh.le@techcorp.vn" required>
                  </label>
                </div>
                <label>Ghi chú / Thiết bị cấp phát
                  <input name="notes" placeholder="vd: Laptop Dell Latitude - Làm việc từ xa">
                </label>
                <button type="submit" class="btn btn-primary">Cấp chứng chỉ &amp; Tạo tệp .ovpn</button>
              </form>
            </div>

            <div class="card">
              <h2>Danh sách Chứng chỉ VPN Nhân viên</h2>
              <table>
                <thead><tr><th>Định danh</th><th>Nhân viên</th><th>Phòng ban</th><th>Số sê-ri</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>
                <tbody>{rows_html}</tbody>
              </table>
            </div>
            """
            self._send_html(200, self._layout("Quản lý Chứng chỉ VPN", "users", sess, content, flash))
            return

        if path == "/users/download":
            cn = qs.get("cn", [""])[0]
            ok, ovpn_or_err = backend.build_inline_ovpn(cn)
            if not ok:
                self._redirect("/users?err=" + urllib.parse.quote(ovpn_or_err))
                return
            data = ovpn_or_err.encode("utf-8")
            store.log_audit(sess["username"], self._client_ip(), "TẢI TỆP CẤU HÌNH", cn, f"Tải xuống tệp {cn}.ovpn")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-openvpn-profile")
            self.send_header("Content-Disposition", f'attachment; filename="{cn}.ovpn"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/pki":
            info = backend.get_ca_and_crl_info()
            content = f"""
            <div class="card">
              <h2>Thông tin Chứng chỉ gốc (TechCorp Root CA)</h2>
              <pre>{html.escape(info['ca_text'])}</pre>
            </div>
            <div class="card">
              <h2>Danh sách Chứng chỉ đã thu hồi — CRL</h2>
              <pre>{html.escape(info['crl_text'])}</pre>
            </div>
            """
            self._send_html(200, self._layout("Chứng chỉ gốc & Danh sách Thu hồi", "pki", sess, content, flash))
            return

        if path == "/security":
            fw_rules = backend.get_firewall_rules()
            fw_rows = ""
            for r in fw_rules:
                t_cls = "b-green" if r["target"] == "ACCEPT" else ("b-red" if r["target"] == "DROP" else "b-amber")
                fw_rows += f"""<tr>
                  <td><strong>{html.escape(r['pkts'])}</strong></td>
                  <td>{html.escape(r['bytes'])}</td>
                  <td><span class="badge {t_cls}">{html.escape(r['target'])}</span></td>
                  <td><code>{html.escape(r['prot'])}</code></td>
                  <td><code>{html.escape(r['in_if'])}</code> &rarr; <code>{html.escape(r['out_if'])}</code></td>
                  <td><code>{html.escape(r['dst'])}</code> {html.escape(r['extra'])}</td>
                </tr>"""
            if not fw_rows:
                fw_rows = '<tr><td colspan="6" style="color:#94a3b8;">Chưa có dữ liệu bộ đếm tường lửa.</td></tr>'

            logs = backend.get_openvpn_logs(50)
            log_text = "\n".join(logs)
            audits = store.get_audit_logs(30)
            audit_rows = "".join(
                f"<tr><td>{html.escape(a['timestamp'])}</td><td>{html.escape(a['actor'])}</td><td><code>{html.escape(a['client_ip'])}</code></td><td><span class='badge b-blue'>{html.escape(a['action'])}</span></td><td><strong>{html.escape(a['target'])}</strong></td><td>{html.escape(a['detail'])}</td></tr>"
                for a in audits
            ) or '<tr><td colspan="6" style="color:#94a3b8;">Chưa có nhật ký quản trị.</td></tr>'

            content = f"""
            <div class="card">
              <h2>Bảng Quy tắc Tường lửa Kiểm soát Truy cập (<code>VPN_SITE_FW</code>)</h2>
              <table>
                <thead><tr><th>Số gói tin</th><th>Dung lượng</th><th>Chính sách</th><th>Giao thức</th><th>Hướng lưu lượng</th><th>Đích &amp; Điều kiện</th></tr></thead>
                <tbody>{fw_rows}</tbody>
              </table>
            </div>
            <div class="card">
              <h2>Nhật ký Hoạt động Quản trị viên</h2>
              <table>
                <thead><tr><th>Thời gian</th><th>Quản trị viên</th><th>Địa chỉ IP</th><th>Thao tác</th><th>Đối tượng</th><th>Chi tiết</th></tr></thead>
                <tbody>{audit_rows}</tbody>
              </table>
            </div>
            <div class="card">
              <h2>Nhật ký Dịch vụ OpenVPN (50 dòng gần nhất)</h2>
              <pre>{html.escape(log_text)}</pre>
            </div>
            """
            self._send_html(200, self._layout("Tường lửa & Nhật ký Hệ thống", "security", sess, content, flash))
            return

        self._send_html(404, "<h1>404 — Không tìm thấy trang</h1>")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        form = self._read_post_form()
        store: AdminStore = self.server.store
        backend: VpnBackend = self.server.backend

        if path == "/login":
            username = form.get("username", "").strip()
            password = form.get("password", "")
            admin = store.authenticate(username, password)
            if not admin:
                store.log_audit(username or "unknown", self._client_ip(), "ĐĂNG NHẬP THẤT BẠI", "admin-portal", "Sai tài khoản hoặc mật khẩu")
                self._redirect("/login?err=" + urllib.parse.quote("Sai tên đăng nhập hoặc mật khẩu."))
                return
            sid = store.create_session(admin["username"], admin["full_name"], admin["role"])
            store.log_audit(admin["username"], self._client_ip(), "ĐĂNG NHẬP", "admin-portal", "Đăng nhập thành công")
            sec_flag = "; Secure" if self.server.use_tls else ""
            self._redirect("/", set_cookie=f"vpn_admin_sid={sid}; Path=/; HttpOnly; SameSite=Lax{sec_flag}")
            return

        sess = self._current_session()
        if not sess:
            self._redirect("/login")
            return

        if not self._check_csrf(sess, form):
            self._send_html(403, "<h1>403 — Phiên làm việc không hợp lệ (CSRF)</h1>")
            return

        if path == "/logout":
            store.delete_session(self._get_cookie_sid())
            self._redirect("/login", set_cookie="vpn_admin_sid=; Path=/; Max-Age=0")
            return

        if path == "/users/create":
            cn = form.get("cn", "").strip()
            full_name = form.get("full_name", "").strip() or cn
            department = form.get("department", "Kỹ thuật & ATTT").strip()
            email = form.get("email", "").strip() or f"{cn}@techcorp.vn"
            notes = form.get("notes", "").strip()
            ok, msg = backend.issue_client_cert(cn)
            if not ok:
                store.log_audit(sess["username"], self._client_ip(), "CẤP CHỨNG CHỈ LỖI", cn, msg)
                self._redirect("/users?err=" + urllib.parse.quote(msg))
                return
            store.upsert_vpn_user(cn, full_name, department, email, notes, sess["username"])
            store.log_audit(sess["username"], self._client_ip(), "CẤP CHỨNG CHỈ", cn, f"Cấp chứng chỉ cho {full_name} ({department})")
            self._redirect("/users?ok=" + urllib.parse.quote(msg))
            return

        if path == "/users/revoke":
            cn = form.get("cn", "").strip()
            reason = form.get("reason", "Thu hồi bởi Quản trị viên").strip()
            ok, msg = backend.revoke_and_kick(cn)
            if not ok:
                store.log_audit(sess["username"], self._client_ip(), "THU HỒI LỖI", cn, msg)
                self._redirect("/users?err=" + urllib.parse.quote(msg))
                return
            store.mark_revoked(cn, reason)
            store.log_audit(sess["username"], self._client_ip(), "THU HỒI & NGẮT PHIÊN", cn, msg)
            self._redirect("/users?ok=" + urllib.parse.quote(msg))
            return

        if path == "/users/kick":
            cn = form.get("cn", "").strip()
            if not CN_REGEX.match(cn):
                self._redirect("/?err=" + urllib.parse.quote("Tên định danh không hợp lệ."))
                return
            ok, resp = backend.query_mgmt(f"kill {cn}")
            store.log_audit(sess["username"], self._client_ip(), "NGẮT PHIÊN VPN", cn, resp.strip())
            if ok:
                self._redirect("/?ok=" + urllib.parse.quote(f"Đã ngắt phiên kết nối của '{cn}'."))
            else:
                self._redirect("/?err=" + urllib.parse.quote(f"Không thể kết nối dịch vụ quản lý phiên: {resp}"))
            return

        self._send_html(404, "<h1>404 — Không tìm thấy trang</h1>")

    def log_message(self, format: str, *args) -> None:
        print(f"[{local_now_str()}] [ADMIN] {self.client_address[0]} - {format % args}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="TechCorp VPN Admin Management Portal")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", default="/etc/vpn-admin/admin.crt")
    parser.add_argument("--key", default="/etc/vpn-admin/admin.key")
    parser.add_argument("--db", default="/var/lib/vpn-admin/vpn_admin.db")
    parser.add_argument("--easyrsa-dir", default="/etc/openvpn/easy-rsa")
    parser.add_argument("--ovpn-server-dir", default="/etc/openvpn/server")
    parser.add_argument("--clients-dir", default="/root/vpn-clients")
    parser.add_argument("--mgmt-host", default="127.0.0.1")
    parser.add_argument("--mgmt-port", type=int, default=7505)
    parser.add_argument("--server-wan-ip", default="")
    parser.add_argument("--no-tls", action="store_true", help="Run plain HTTP (for local testing only)")
    args = parser.parse_args()

    server = ReusableThreadingHTTPServer((args.host, args.port), AdminPortalHandler)
    server.store = AdminStore(args.db)
    server.backend = VpnBackend(args)
    server.use_tls = not args.no_tls

    if not args.no_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        proto = "https"
    else:
        proto = "http"

    print(f"[TechCorp VPN Admin] Listening on {proto}://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[TechCorp VPN Admin] Shutting down...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
