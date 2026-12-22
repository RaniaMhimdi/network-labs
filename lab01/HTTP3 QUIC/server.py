import asyncio
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, H3Event
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent


# ==========================================
# 1. Serveur HTTPS classique (TCP port 4433)
# ==========================================
class TCPHttpsHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_common_headers(self, status_code, content_type="text/plain"):
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self._send_common_headers(200)
            self.wfile.write(b"OK over TCP")
            return

        if self.path == "/proto":
            self._send_common_headers(200)
            self.wfile.write(b"HTTP/1.1")
            return

        self._send_common_headers(404)

    def do_POST(self):
        if self.path == "/hash":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            digest = hashlib.sha256(body).hexdigest()
            self._send_common_headers(200)
            self.wfile.write(digest.encode("utf-8"))
            return

        self._send_common_headers(404)


def run_tcp_server():
    server = ThreadingHTTPServer(("0.0.0.0", 4433), TCPHttpsHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("HTTPS server (TCP) listening on 0.0.0.0:4433...")
    server.serve_forever()


# ==========================================
# 2. Serveur HTTP/3 QUIC (UDP port 4433)
# ==========================================
class Http3ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        # Stocke les requêtes parallèles par stream_id : {stream_id: {"method": ..., "path": ..., "body": bytearray()}}
        self._streams = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        if self._http is None:
            self._http = H3Connection(self._quic)

        for http_event in self._http.handle_event(event):
            self.http_event_received(http_event)

    def http_event_received(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            headers = dict(event.headers)
            method = headers.get(b":method", b"").decode("utf-8")
            path = headers.get(b":path", b"").decode("utf-8")

            self._streams[event.stream_id] = {
                "method": method,
                "path": path,
                "body": bytearray(),
            }

            if event.stream_ended:
                self._process_request(event.stream_id)

        elif isinstance(event, DataReceived):
            if event.stream_id in self._streams:
                self._streams[event.stream_id]["body"].extend(event.data)

            if event.stream_ended:
                self._process_request(event.stream_id)

    def _process_request(self, stream_id: int) -> None:
        req = self._streams.pop(stream_id, None)
        if not req:
            return

        method = req["method"]
        path = req["path"]
        body = bytes(req["body"])

        if method == "GET" and path == "/":
            self._send_response(stream_id, 200, b"OK over HTTP/3")
        elif method == "GET" and path == "/proto":
            self._send_response(stream_id, 200, b"HTTP/3")
        elif method == "POST" and path == "/hash":
            digest = hashlib.sha256(body).hexdigest().encode("utf-8")
            self._send_response(stream_id, 200, digest)
        else:
            self._send_response(stream_id, 404, b"Not Found")

    def _send_response(self, stream_id: int, status: int, data: bytes) -> None:
        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", str(status).encode("utf-8")),
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(data)).encode("utf-8")),
            ],
        )
        self._http.send_data(stream_id=stream_id, data=data, end_stream=True)
        self.transmit()


async def run_quic_server():
    configuration = QuicConfiguration(
        alpn_protocols=H3_ALPN,
        is_client=False,
        max_datagram_frame_size=65536,
    )
    configuration.load_cert_chain("cert.pem", "key.pem")

    print("HTTP/3 server (QUIC/UDP) listening on 0.0.0.0:4433...")
    await serve(
        host="0.0.0.0",
        port=4433,
        configuration=configuration,
        create_protocol=Http3ServerProtocol,
    )
    await asyncio.Future()  # Maintient le serveur actif indéfiniment


if __name__ == "__main__":
    tcp_thread = threading.Thread(target=run_tcp_server, daemon=True)
    tcp_thread.start()

    try:
        asyncio.run(run_quic_server())
    except KeyboardInterrupt:
        print("\nServers stopped.")
