"""Small local HTTP layer using only Python's standard library."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, parse_qs
from pathlib import Path
import hashlib
import hmac
import secrets
import json
import re
import threading
import mimetypes

_local = threading.local()


class Proxy:
    def __init__(self, name):
        self.name = name

    def __getattr__(self, key):
        return getattr(getattr(_local, self.name), key)

    def __getitem__(self, key):
        return getattr(_local, self.name)[key]


request = Proxy('request')
session = Proxy('session')


def generate_password_hash(password):
    salt = secrets.token_hex(16)

    digest = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt.encode(),
        240000
    ).hex()

    return salt + ':' + digest


def check_password_hash(stored, password):
    salt, digest = stored.split(':', 1)

    actual = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt.encode(),
        240000
    ).hex()

    return hmac.compare_digest(actual, digest)


class Request:
    def __init__(self, args, body):
        self.args = args
        self.body = body

    def get_json(self, silent=True):
        try:
            value = json.loads(self.body)
            return value if isinstance(value, dict) else {}

        except (ValueError, UnicodeError):
            return None


class Response:
    def __init__(
        self,
        body,
        content_type='application/json; charset=utf-8'
    ):
        self.body = body
        self.content_type = content_type


def jsonify(value=None, **kw):
    return Response(
        json.dumps(
            kw if kw else value,
            ensure_ascii=False
        ).encode('utf-8')
    )


def send_from_directory(directory, filename):
    file = Path(directory) / filename

    return Response(
        file.read_bytes(),
        (
            mimetypes.guess_type(str(file))[0]
            or 'application/octet-stream'
        ) + '; charset=utf-8'
    )


class LocalApp:

    def __init__(self):
        self.routes = []
        self.errors = {}
        self.sessions = {}

    def route(self, method, path):

        def register(fn):
            pattern = re.sub(
                r'<int:(\w+)>',
                r'(?P<\1>[0-9]+)',
                path
            )

            self.routes.append(
                (method, re.compile('^' + pattern + '$'), fn)
            )

            return fn

        return register

    def get(self, path):
        return self.route('GET', path)

    def post(self, path):
        return self.route('POST', path)

    def errorhandler(self, kind):

        def register(fn):
            self.errors[kind] = fn
            return fn

        return register

    def run(self, host='127.0.0.1', port=5000, **kwargs):

        app = self

        class Handler(BaseHTTPRequestHandler):

            def do_GET(self):
                self.dispatch('GET')

            def do_POST(self):
                self.dispatch('POST')

            def dispatch(self, method):

                url = urlsplit(self.path)

                cookie = SimpleCookie()

                try:
                    cookie.load(self.headers.get('Cookie', ''))
                except Exception:
                    pass

                old_token = (
                    cookie['otelos'].value
                    if 'otelos' in cookie
                    else ''
                )

                original = app.sessions.get(old_token, {})
                _local.session = dict(original)

                try:

                    size = int(
                        self.headers.get('Content-Length', '0')
                    )

                    if size < 0 or size > 65536:
                        self.send_error(413)
                        return

                    # Render ve localhost isteklerine izin ver

                    allowed_origins = (
                        None,
                        'http://' + self.headers.get('Host', ''),
                        'https://' + self.headers.get('Host', ''),
                        'https://otelos.onrender.com'
                    )

                    if (
                        method == 'POST'
                        and self.headers.get('Origin')
                        not in allowed_origins
                    ):

                        result = jsonify(
                            hata='Geçersiz istek kaynağı.'
                        ), 403

                    else:

                        _local.request = Request(
                            {
                                k: v[-1]
                                for k, v in parse_qs(url.query).items()
                            },
                            self.rfile.read(size) if size else b''
                        )

                        result = None

                        for verb, pattern, fn in app.routes:

                            match = pattern.fullmatch(url.path)

                            if verb == method and match:

                                result = fn(
                                    **{
                                        k: int(v)
                                        for k, v in
                                        match.groupdict().items()
                                    }
                                )

                                break

                        if result is None:
                            result = app.errors[404](None)

                except Exception as exc:

                    handler = next(
                        (
                            fn
                            for kind, fn in app.errors.items()
                            if isinstance(kind, type)
                            and isinstance(exc, kind)
                        ),
                        None
                    )

                    if handler:
                        result = handler(exc)

                    else:
                        import traceback

                        traceback.print_exc()

                        result = jsonify(
                            hata='Sunucu hatası.'
                        ), 500

                response, status = (
                    result
                    if isinstance(result, tuple)
                    else (result, 200)
                )

                self.send_response(status)

                self.send_header(
                    'Content-Type',
                    response.content_type
                )

                self.send_header(
                    'Content-Length',
                    str(len(response.body))
                )

                self.send_header(
                    'Cache-Control',
                    'no-store'
                )

                self.send_header(
                    'X-Content-Type-Options',
                    'nosniff'
                )

                # HTTPS bağlantısında güvenli çerez kullan

                is_https = (
                    self.headers.get(
                        'X-Forwarded-Proto', ''
                    ).lower() == 'https'
                    or self.headers.get('Origin', '') ==
                    'https://otelos.onrender.com'
                )

                secure = '; Secure' if is_https else ''

                # Giriş işlemi

                if url.path == '/api/login' and status == 200:

                    app.sessions.pop(old_token, None)

                    token = secrets.token_urlsafe(32)

                    app.sessions[token] = dict(_local.session)

                    self.send_header(
                        'Set-Cookie',
                        f'otelos={token}; HttpOnly; '
                        f'SameSite=Lax; Path=/{secure}'
                    )

                # Çıkış işlemi

                elif url.path == '/api/logout' and status == 200:

                    app.sessions.pop(old_token, None)

                    self.send_header(
                        'Set-Cookie',
                        'otelos=; HttpOnly; SameSite=Lax; '
                        f'Path=/; Max-Age=0{secure}'
                    )

                self.end_headers()
                self.wfile.write(response.body)

        print(f'OtelOS: http://{host}:{port}', flush=True)

        try:
            ThreadingHTTPServer(
                (host, port),
                Handler
            ).serve_forever()

        except KeyboardInterrupt:
            pass
