#!/usr/bin/env python3
"""TechCorp Internal Site (Private Corporate LAN 10.10.20.10:8080).

Zero-dependency Python 3 HTTP server used to demonstrate Client-to-Site VPN
connectivity, source-IP visibility over an un-NATted tun0 tunnel, and
plaintext vs. encrypted traffic inspection with tcpdump/Wireshark.
"""

import argparse
import datetime
import html
import json
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def get_server_ip() -> str:
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "10.10.20.10"


class IntranetHandler(BaseHTTPRequestHandler):
    """Handles internal corporate dashboard, secret API, and login test form."""

    server_version = "TechCorpIntranet/1.0"

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        client_ip = self.client_address[0]
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if parsed.path == "/api/secret":
            payload = {
                "status": "authorized_via_site_lan",
                "client_ip": client_ip,
                "via_vpn_tunnel": client_ip.startswith("10.8."),
                "server_ip": self.server.server_address[0],
                "confidential_code": "TECHCORP-VPN-LAB-2026",
                "message": "Truy cap thanh cong mang noi bo cong ty qua Client-to-Site VPN!",
                "timestamp": now_str,
            }
            self._send_bytes(
                200,
                "application/json; charset=utf-8",
                json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            return

        if parsed.path == "/" or parsed.path == "/index.html":
            is_vpn = client_ip.startswith("10.8.")
            badge_bg = "#dcfce7" if is_vpn else "#fef3c7"
            badge_fg = "#166534" if is_vpn else "#92400e"
            badge_text = (
                "Connected via Encrypted OpenVPN Tunnel (tun0)"
                if is_vpn
                else "Local / Direct Site LAN Access"
            )
            server_host = self.server.server_address[0]
            server_port = self.server.server_address[1]

            page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TechCorp Internal Site — Private LAN 10.10.20.10</title>
  <style>
    :root {{ --bg: #0f172a; --card: #1e293b; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --border: #334155; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
    .wrap {{ max-width: 920px; margin: 32px auto; padding: 0 20px; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
    .badge {{ background: {badge_bg}; color: {badge_fg}; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 0.85rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }}
    h1 {{ margin: 0; font-size: 1.5rem; color: var(--accent); }}
    h2 {{ margin-top: 0; font-size: 1.1rem; color: #e2e8f0; }}
    .kv {{ display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px dashed var(--border); font-size: 0.92rem; }}
    .kv:last-child {{ border-bottom: none; }}
    code {{ background: #020617; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; }}
    input {{ width: 100%; box-sizing: border-box; padding: 10px; margin: 6px 0 14px; border-radius: 8px; border: 1px solid var(--border); background: #0f172a; color: var(--text); }}
    button {{ background: #0284c7; color: #fff; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 600; cursor: pointer; }}
    button:hover {{ background: #0369a1; }}
    .note {{ color: var(--muted); font-size: 0.85rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>TechCorp Internal Site (Private Corporate LAN)</h1>
        <div class="note">He thong mang noi bo — Khong cong khai ra Internet (Isolated Site LAN)</div>
      </div>
      <div class="badge">{html.escape(badge_text)}</div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Thong tin ket noi (Connection Telemetry)</h2>
        <div class="kv"><span>Client Source IP:</span><code>{html.escape(client_ip)}</code></div>
        <div class="kv"><span>Site Server IP:</span><code>{html.escape(server_host)}:{server_port}</code></div>
        <div class="kv"><span>Tunnel Status:</span><code>{"VPN Tunnel (tun0)" if is_vpn else "Direct / Local"}</code></div>
        <div class="kv"><span>Server Time:</span><code>{html.escape(now_str)}</code></div>
      </div>

      <div class="card">
        <h2>Tai nguyen noi bo (Confidential Resources)</h2>
        <table>
          <thead><tr><th>Dich vu</th><th>Dia chi</th><th>Trang thai</th></tr></thead>
          <tbody>
            <tr><td>HR &amp; Payroll DB</td><td><code>10.10.20.10</code></td><td>Online (Internal)</td></tr>
            <tr><td>Secret API</td><td><code>/api/secret</code></td><td>Protected by VPN</td></tr>
            <tr><td>Firewall Policy</td><td><code>VPN_SITE_FW</code></td><td>Least Privilege</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Demo kiem chung ma hoa duong truyen (Encryption Proof Form)</h2>
      <p class="note">
        Form nay gui du lieu qua HTTP thuong ben trong mang noi bo (<code>10.10.20.10:8080</code>).
        Khi demo, hay mo <code>tcpdump</code> tren giao dien WAN (cong UDP 1194) va giao dien <code>tun0</code>
        de chung minh du lieu nhay cam bi ma hoa hoan toan tren Internet/WAN, chi giai ma khi toi VPN Gateway.
      </p>
      <form method="POST" action="/login-test">
        <label for="username">Ten dang nhap noi bo (Username):</label>
        <input id="username" name="username" type="text" value="admin" required>
        <label for="secret_note">Thong diep / Mat khau thu nghiem (Secret Payload):</label>
        <input id="secret_note" name="secret_note" type="text" value="SecretVPN2026!" required>
        <button type="submit">Gui du lieu qua VPN Tunnel</button>
      </form>
    </div>
  </div>
</body>
</html>"""
            self._send_bytes(200, "text/html; charset=utf-8", page.encode("utf-8"))
            return

        self._send_bytes(
            404,
            "application/json; charset=utf-8",
            json.dumps({"error": "Not Found", "path": parsed.path}).encode("utf-8"),
        )

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/login-test":
            self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw_body)
        username = form.get("username", ["(empty)"])[0]
        secret_note = form.get("secret_note", ["(empty)"])[0]
        client_ip = self.client_address[0]
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        resp_html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>TechCorp — Ket qua gui du lieu qua VPN</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 40px 20px; }}
    .box {{ max-width: 640px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; }}
    code {{ background: #020617; padding: 3px 8px; border-radius: 4px; color: #38bdf8; }}
    a {{ color: #38bdf8; text-decoration: none; }}
  </style>
</head>
<body>
  <div class="box">
    <h2>Server noi bo da nhan du lieu thanh cong!</h2>
    <p><strong>Client IP:</strong> <code>{html.escape(client_ip)}</code></p>
    <p><strong>Username:</strong> <code>{html.escape(username)}</code></p>
    <p><strong>Secret Payload:</strong> <code>{html.escape(secret_note)}</code></p>
    <p><strong>Timestamp:</strong> <code>{html.escape(now_str)}</code></p>
    <p><a href="/">&larr; Quay lai trang chu Intranet</a></p>
  </div>
</body>
</html>"""
        self._send_bytes(200, "text/html; charset=utf-8", resp_html.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{timestamp}] {self.client_address[0]} - {format % args}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="TechCorp Internal Site Web Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind IP address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="Listen port (default: 8080)")
    args = parser.parse_args()

    server = ReusableThreadingHTTPServer((args.host, args.port), IntranetHandler)
    print(f"[TechCorp Intranet] Listening on http://{args.host}:{args.port} (local IP {get_server_ip()})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[TechCorp Intranet] Shutting down...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
