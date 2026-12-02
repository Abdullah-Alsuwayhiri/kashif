"""Kashif PDF service (Full edition only): POST /pdf with an HTML document, get the PDF printed by headless
Chromium. It listens on the internal compose network only; the document must be self-contained (no network)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright

MAX = 20 * 1024 * 1024


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == '/healthz' else 404)
        self.end_headers()
        self.wfile.write(b'ok')

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        if self.path != '/pdf' or not 0 < n <= MAX:
            self.send_response(400)
            self.end_headers()
            return
        html = self.rfile.read(n).decode('utf-8', 'replace')
        with sync_playwright() as p:
            b = p.chromium.launch(args=['--no-sandbox'])
            try:
                ctx = b.new_context(java_script_enabled=False)
                ctx.route('**/*', lambda route: route.abort())  # self-contained documents only
                page = ctx.new_page()
                page.set_content(html, wait_until='load')
                pdf = page.pdf(
                    format='A4',
                    print_background=True,
                    margin={'top': '14mm', 'bottom': '14mm', 'left': '12mm', 'right': '12mm'},
                )
            finally:
                b.close()
        self.send_response(200)
        self.send_header('Content-Type', 'application/pdf')
        self.send_header('Content-Length', str(len(pdf)))
        self.end_headers()
        self.wfile.write(pdf)

    def log_message(self, *a):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 9000), H).serve_forever()
