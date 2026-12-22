import json
import secrets
import ssl
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()


class Port8443Handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if self.path == "/me":
            cookie_header = self.headers.get("Cookie", "")
            cookies = SimpleCookie()
            cookies.load(cookie_header)
            session_id = (
                cookies["session_id"].value if "session_id" in cookies else None
            )

            with SESSIONS_LOCK:
                user = SESSIONS.get(session_id)

            if user:
                body = json.dumps({"user": user}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(401)
                self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path == "/login":
            content_length = int(self.headers.get("Content-Length", 0))
            raw_body = self.rfile.read(content_length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
                user = data.get("user")
                password = data.get("password")
            except Exception:
                self.send_response(400)
                self.end_headers()
                return

            if isinstance(user, str) and password == "netsec":
                token = secrets.token_hex(16)
                with SESSIONS_LOCK:
                    SESSIONS[token] = user
                self.send_response(200)
                self.send_header(
                    "Set-Cookie", f"session_id={token}; Secure; HttpOnly; Path=/"
                )
                self.end_headers()
            else:
                self.send_response(401)
                self.end_headers()
            return

        self.send_response(404)
        self.end_headers()


class Port8444Handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/whoami":
            cert = self.connection.getpeercert()
            cn = ""
            if cert and "subject" in cert:
                for rdn in cert["subject"]:
                    for key, value in rdn:
                        if key == "commonName":
                            cn = value
                            break
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(cn.encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()


def run_port_8443():
    server = ThreadingHTTPServer(("0.0.0.0", 8443), Port8443Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("HTTPS server (TLS + Session) listening on 0.0.0.0:8443...")
    server.serve_forever()


def run_port_8444():
    server = ThreadingHTTPServer(("0.0.0.0", 8444), Port8444Handler)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    ctx.load_verify_locations(cafile="ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("mTLS server listening on 0.0.0.0:8444...")
    server.serve_forever()


if __name__ == "__main__":
    t1 = threading.Thread(target=run_port_8443, daemon=True)
    t2 = threading.Thread(target=run_port_8444, daemon=True)
    t1.start()
    t2.start()
    try:
        t1.join()
        t2.join()
    except KeyboardInterrupt:
        print("\nServers stopped.")
