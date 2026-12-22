import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAST_TOKEN = ""
TOKEN_LOCK = threading.Lock()


class OnionBackendHandler(BaseHTTPRequestHandler):

  def log_message(self, format, *args):
    pass

  def do_GET(self):
    if self.path == "/":
      self.send_response(200)
      self.send_header("Content-Type", "text/plain")
      self.end_headers()
      self.wfile.write(b"Onion service online")
      return

    if self.path == "/claim":
      with TOKEN_LOCK:
        token_bytes = LAST_TOKEN.encode("utf-8")
      self.send_response(200)
      self.send_header("Content-Type", "text/plain")
      self.send_header("Content-Length", str(len(token_bytes)))
      self.end_headers()
      self.wfile.write(token_bytes)
      return

    self.send_response(404)
    self.end_headers()

  def do_POST(self):
    global LAST_TOKEN
    if self.path == "/claim":
      content_length = int(self.headers.get("Content-Length", 0))
      body = self.rfile.read(content_length).decode("utf-8")
      with TOKEN_LOCK:
        LAST_TOKEN = body
      self.send_response(200)
      self.send_header("Content-Type", "text/plain")
      self.end_headers()
      self.wfile.write(b"OK")
      return

    self.send_response(404)
    self.end_headers()


if __name__ == "__main__":
  server = ThreadingHTTPServer(("0.0.0.0", 8090), OnionBackendHandler)
  print("Backend server listening on 0.0.0.0:8090...")
  try:
    server.serve_forever()
  except KeyboardInterrupt:
    print("\nServer stopped.")
