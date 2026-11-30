import sys
import ssl
import io
import time
import socketserver
from functools import partial
from http.server import (
    ThreadingHTTPServer,
    SimpleHTTPRequestHandler,
    BaseHTTPRequestHandler
)

mode = sys.argv[1]
HOST = "10.77.0.20"

class TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            raw = self.rfile.readline(257)
            if len(raw) > 256 or not raw.endswith(b"\n"):
                self.wfile.write(b"ERROR: Invalid length\n")
                return
            msg = raw.decode("utf-8").strip()
            if not msg or not msg.isprintable():
                self.wfile.write(b"ERROR: Invalid input\n")
                return
            self.wfile.write(
                ("SERVER: " + msg.upper() + "\n").encode()
            )
        except (TimeoutError, UnicodeError, OSError):
            pass

class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class StreamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        from PIL import Image, ImageDraw

        self.send_response(200)
        self.send_header(
            "Content-Type",
            "multipart/x-mixed-replace; boundary=frame"
        )
        self.end_headers()

        try:
            for n in range(300):
                img = Image.new("RGB", (480, 270), "#162638")
                draw = ImageDraw.Draw(img)
                draw.text((20, 20), "Zealand - Local Stream",
                          fill="white")
                draw.text((20, 50), f"Frame: {n}", fill="white")
                x = (n * 7) % 420
                draw.rectangle((x, 120, x+60, 180), fill="orange")
                buf = io.BytesIO()
                img.save(buf, format="JPEG")
                frame = buf.getvalue()
                self.wfile.write(
                    b"--frame\r\nContent-Type: image/jpeg\r\n"
                    + f"Content-Length: {len(frame)}\r\n\r\n".encode()
                    + frame + b"\r\n"
                )
                self.wfile.flush()
                time.sleep(0.2)
        except (BrokenPipeError, ConnectionResetError):
            pass

handler = partial(
    SimpleHTTPRequestHandler,
    directory="/public/www"
)

if mode == "tcp":
    TCPServer((HOST, 9000), TCPHandler).serve_forever()

elif mode == "http":
    ThreadingHTTPServer((HOST, 8000), handler).serve_forever()

elif mode == "tls":
    server = ThreadingHTTPServer((HOST, 8443), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        "/public/server.crt", "/private/server.key"
    )
    server.socket = context.wrap_socket(
        server.socket, server_side=True
    )
    server.serve_forever()

elif mode == "stream":
    ThreadingHTTPServer(
        (HOST, 8080), StreamHandler
    ).serve_forever()
