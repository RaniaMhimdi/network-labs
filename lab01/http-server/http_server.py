from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import json
import threading

HOST = "0.0.0.0"
PORT = 8080

notes = {}
next_id = 1
lock = threading.Lock()


class MyHandler(BaseHTTPRequestHandler):

    def send_json(self, status, data):
        response = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # GET /
        if path == "/":
            self.send_json(200, {"message": "Mini API"})

        # GET /echo?msg=Hello
        elif path == "/echo":
            params = parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]
            self.send_json(200, {"msg": msg})

        # GET /notes non autorisé -> 405
        elif path == "/notes":
            self.send_json(405, {"error": "Method Not Allowed"})

        # GET /notes/id
        elif path.startswith("/notes/"):
            note_id = path[7:]

            if not note_id.isdigit():
                self.send_json(404, {"error": "Not found"})
                return

            note_id = int(note_id)

            with lock:
                note = notes.get(note_id)

            if note is None:
                self.send_json(404, {"error": "Not found"})
            else:
                self.send_json(200, note)

        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        global next_id

        path = urlparse(self.path).path

        # POST /notes/id non autorisé -> 405
        if path.startswith("/notes/"):
            self.send_json(405, {"error": "Method Not Allowed"})
            return

        if path != "/notes":
            self.send_json(404, {"error": "Not found"})
            return

        content_type = self.headers.get("Content-Type", "")
        content_type = content_type.split(";")[0].strip().lower()

        if content_type != "application/json":
            self.send_json(415, {"error": "Unsupported Media Type"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            data = json.loads(body)

            if not isinstance(data, dict):
                raise ValueError()

            text = data.get("text")

            if not isinstance(text, str):
                raise ValueError()

        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "Bad Request"})
            return

        with lock:
            note_id = next_id
            next_id += 1
            notes[note_id] = {
                "id": note_id,
                "text": text
            }

        self.send_json(201, {"id": note_id})

    def do_DELETE(self):
        path = urlparse(self.path).path

        # DELETE /notes non autorisé -> 405
        if path == "/notes":
            self.send_json(405, {"error": "Method Not Allowed"})
            return

        if path.startswith("/notes/"):
            note_id = path[7:]

            if not note_id.isdigit():
                self.send_json(404, {"error": "Not found"})
                return

            note_id = int(note_id)

            with lock:
                if note_id not in notes:
                    self.send_json(404, {"error": "Not found"})
                    return
                del notes[note_id]

            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        else:
            self.send_json(404, {"error": "Not found"})

    def do_PUT(self):
        self.handle_unsupported_method()

    def do_PATCH(self):
        self.handle_unsupported_method()

    def handle_unsupported_method(self):
        path = urlparse(self.path).path

        if path == "/notes" or path.startswith("/notes/"):
            self.send_json(405, {"error": "Method Not Allowed"})
        else:
            self.send_json(404, {"error": "Not found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), MyHandler)
    print("HTTP server listening on port 8080...")
    server.serve_forever()
