#!/usr/bin/env python3
"""Port Maritime Dictionary web application server."""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import json
import mimetypes
import posixpath
import secrets
import ssl
import sys
import threading
import time
import unicodedata
import urllib.parse
from collections import OrderedDict, deque
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PUBLIC_DIR = ROOT / "public"
DATA_FILE = ROOT / "data" / "entries.csv"
CERT_DIR = ROOT / "cert"
SESSION_COOKIE = "pmd_sid"
SESSION_TTL_SECONDS = 8 * 60 * 60
TOKEN_TTL_SECONDS = 30 * 60
MAX_PAGE_SIZE = 150
BOT_MARKERS = (
    "bot",
    "crawler",
    "spider",
    "scrapy",
    "curl",
    "wget",
    "python-requests",
    "httpie",
)


def normalize_text(value: str | None) -> str:
    text = unicodedata.normalize("NFD", value or "")
    text = "".join(char for char in text if unicodedata.category(char) != "Mn")
    return text.replace("đ", "d").replace("Đ", "D").lower()


def get_initial(value: str | None) -> str:
    normalized = normalize_text(value).strip()
    if not normalized:
        return "#"
    first = normalized[0].upper()
    return first if "A" <= first <= "Z" else "#"


def load_entries(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        entries = []
        for row in reader:
            entry = {
                "id": row.get("id", ""),
                "en": row.get("en", ""),
                "vi": row.get("vi", ""),
                "enDefinition": row.get("enDefinition", ""),
                "viDefinition": row.get("viDefinition", ""),
                "topic": row.get("topic", ""),
            }
            entry["_enKey"] = normalize_text(entry["en"])
            entry["_viKey"] = normalize_text(entry["vi"])
            entry["_alphaEn"] = get_initial(entry["en"])
            entry["_alphaVi"] = get_initial(entry["vi"])
            entry["_searchable"] = normalize_text(
                " | ".join(
                    [
                        entry["en"],
                        entry["vi"],
                        entry["enDefinition"],
                        entry["viDefinition"],
                        entry["topic"],
                    ]
                )
            )
            entries.append(entry)
    return entries


def public_entry(entry: dict[str, str], *, detail: bool = False) -> dict[str, str]:
    payload = {
        "id": entry["id"],
        "en": entry["en"],
        "vi": entry["vi"],
        "topic": entry["topic"],
    }
    if detail:
        payload["enDefinition"] = entry["enDefinition"]
        payload["viDefinition"] = entry["viDefinition"]
    return payload


def score_entry(entry: dict[str, str], query: str, mode: str) -> int:
    if not query:
        return 0
    primary = entry["_viKey"] if mode == "vi-en" else entry["_enKey"]
    secondary = entry["_enKey"] if mode == "vi-en" else entry["_viKey"]
    if primary == query:
        return 140
    if primary.startswith(query):
        return 110
    if query in primary:
        return 90
    if secondary.startswith(query):
        return 68
    if query in secondary:
        return 52
    if query in entry["_searchable"]:
        return 28
    return -1


def safe_int(value: str | None, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value or default)
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


class RateLimiter:
    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            events = self._events.setdefault(key, deque())
            cutoff = now - window_seconds
            while events and events[0] < cutoff:
                events.popleft()
            if len(events) >= limit:
                return False
            events.append(now)
            return True


class SessionStore:
    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)
        self._sessions: dict[str, dict[str, object]] = {}
        self._lock = threading.Lock()

    def create(self, ip: str, user_agent: str) -> tuple[str, str]:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._sessions[sid] = {
                "ip": ip,
                "ua": user_agent,
                "created": now,
                "last": now,
            }
        return sid, self.make_token(sid, user_agent)

    def make_token(self, sid: str, user_agent: str) -> str:
        expires = int(time.time() + TOKEN_TTL_SECONDS)
        ua_digest = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:24]
        message = f"{sid}:{expires}:{ua_digest}".encode("utf-8")
        signature = hmac.new(self._secret, message, hashlib.sha256).digest()
        encoded_sig = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
        return f"{expires}.{encoded_sig}"

    def verify(self, sid: str, token: str, ip: str, user_agent: str) -> bool:
        now = time.time()
        with self._lock:
            session = self._sessions.get(sid)
            if not session:
                return False
            if now - float(session["created"]) > SESSION_TTL_SECONDS:
                self._sessions.pop(sid, None)
                return False
            if session.get("ua") != user_agent:
                return False
            session["last"] = now

        try:
            expires_raw, signature = token.split(".", 1)
            expires = int(expires_raw)
        except (ValueError, AttributeError):
            return False
        if expires < int(now):
            return False

        expected = self.make_token_for_expiry(sid, user_agent, expires)
        return hmac.compare_digest(expected, token)

    def make_token_for_expiry(self, sid: str, user_agent: str, expires: int) -> str:
        ua_digest = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:24]
        message = f"{sid}:{expires}:{ua_digest}".encode("utf-8")
        signature = hmac.new(self._secret, message, hashlib.sha256).digest()
        encoded_sig = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
        return f"{expires}.{encoded_sig}"


class DictionaryHandler(SimpleHTTPRequestHandler):
    server_version = "PortMaritimeDictionary/1.0"
    public_dir = PUBLIC_DIR
    entries: list[dict[str, str]] = []
    entry_by_id: dict[str, dict[str, str]] = {}
    topic_counts: list[dict[str, object]] = []
    sessions = SessionStore()
    limiter = RateLimiter()

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, directory=str(self.public_dir), **kwargs)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
        if getattr(self.server, "is_https", False):
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        super().end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/session":
            self.handle_session()
            return
        if path.startswith("/api/"):
            if not self.require_api_auth(path):
                return
            if path == "/api/config":
                self.send_json({"total": len(self.entries), "topicCounts": self.topic_counts})
            elif path == "/api/search":
                self.handle_search(parsed.query)
            elif path.startswith("/api/entries/"):
                entry_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                self.handle_entry(entry_id)
            elif path == "/api/summaries":
                self.handle_summaries(parsed.query)
            else:
                self.send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
            return
        if path == "/robots.txt":
            self.send_text("User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8")
            return
        super().do_GET()

    def translate_path(self, path: str) -> str:
        parsed_path = urllib.parse.urlparse(path).path
        if parsed_path == "/":
            parsed_path = "/index.html"
        normalized = posixpath.normpath(urllib.parse.unquote(parsed_path)).lstrip("/")
        target = (self.public_dir / normalized).resolve()
        public_root = self.public_dir.resolve()
        try:
            target.relative_to(public_root)
        except ValueError:
            target = public_root / "index.html"
        if not target.exists() and "." not in target.name:
            target = public_root / "index.html"
        return str(target)

    def handle_session(self) -> None:
        ip = self.client_address[0]
        user_agent = self.headers.get("User-Agent", "")
        if self.is_bad_user_agent(user_agent):
            self.send_json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        if not self.limiter.allow(f"session:{ip}", 30, 60):
            self.send_json({"error": "rate_limited"}, HTTPStatus.TOO_MANY_REQUESTS)
            return
        sid, token = self.sessions.create(ip, user_agent)
        secure = "; Secure" if getattr(self.server, "is_https", False) else ""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Set-Cookie",
            f"{SESSION_COOKIE}={sid}; Path=/; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict{secure}",
        )
        body = json.dumps({"token": token}, ensure_ascii=False).encode("utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_search(self, query_string: str) -> None:
        params = urllib.parse.parse_qs(query_string)
        mode = params.get("mode", ["vi-en"])[0]
        if mode not in {"vi-en", "en-vi"}:
            mode = "vi-en"
        query = normalize_text(params.get("q", [""])[0].strip())
        alpha = params.get("alpha", ["ALL"])[0]
        topic = params.get("topic", ["ALL"])[0]
        offset = safe_int(params.get("offset", ["0"])[0], 0, 0, len(self.entries))
        limit = safe_int(params.get("limit", [str(MAX_PAGE_SIZE)])[0], MAX_PAGE_SIZE, 1, MAX_PAGE_SIZE)

        results: list[tuple[int, dict[str, str]]] = []
        for entry in self.entries:
            if topic != "ALL" and entry["topic"] != topic:
                continue
            entry_alpha = entry["_alphaVi"] if mode == "vi-en" else entry["_alphaEn"]
            if alpha != "ALL" and entry_alpha != alpha:
                continue
            score = score_entry(entry, query, mode)
            if score < 0:
                continue
            results.append((score, entry))

        if query:
            results.sort(
                key=lambda item: (
                    -item[0],
                    item[1]["_viKey"] if mode == "vi-en" else item[1]["_enKey"],
                    item[1]["id"],
                )
            )
        else:
            results.sort(key=lambda item: (item[1]["_viKey"] if mode == "vi-en" else item[1]["_enKey"], item[1]["id"]))

        total = len(results)
        page = results[offset : offset + limit]
        self.send_json(
            {
                "total": total,
                "offset": offset,
                "limit": limit,
                "hasMore": offset + limit < total,
                "entries": [public_entry(entry) for _, entry in page],
            }
        )

    def handle_entry(self, entry_id: str) -> None:
        entry = self.entry_by_id.get(entry_id)
        if not entry:
            self.send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
            return
        self.send_json({"entry": public_entry(entry, detail=True)})

    def handle_summaries(self, query_string: str) -> None:
        params = urllib.parse.parse_qs(query_string)
        raw_ids = params.get("ids", [""])[0]
        ids = [item.strip() for item in raw_ids.split(",") if item.strip()][:20]
        entries = [public_entry(self.entry_by_id[item]) for item in ids if item in self.entry_by_id]
        self.send_json({"entries": entries})

    def require_api_auth(self, path: str) -> bool:
        ip = self.client_address[0]
        user_agent = self.headers.get("User-Agent", "")
        if self.is_bad_user_agent(user_agent):
            self.send_json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return False
        if not self.is_same_origin():
            self.send_json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return False
        if self.headers.get("X-Requested-With") != "PortMaritimeDictionary":
            self.send_json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return False

        sid = self.get_cookie(SESSION_COOKIE)
        token = self.headers.get("X-App-Token", "")
        if not sid or not token or not self.sessions.verify(sid, token, ip, user_agent):
            self.send_json({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return False

        if not self.limiter.allow(f"api-ip:{ip}", 360, 60):
            self.send_json({"error": "rate_limited"}, HTTPStatus.TOO_MANY_REQUESTS)
            return False
        bucket = "entry" if path.startswith("/api/entries/") else path.rsplit("/", 1)[-1]
        minute_limit = {"search": 90, "entry": 160, "summaries": 80, "config": 60}.get(bucket, 60)
        hour_limit = {"search": 900, "entry": 1400, "summaries": 500, "config": 300}.get(bucket, 300)
        if not self.limiter.allow(f"api:{sid}:{bucket}:m", minute_limit, 60):
            self.send_json({"error": "rate_limited"}, HTTPStatus.TOO_MANY_REQUESTS)
            return False
        if not self.limiter.allow(f"api:{sid}:{bucket}:h", hour_limit, 3600):
            self.send_json({"error": "rate_limited"}, HTTPStatus.TOO_MANY_REQUESTS)
            return False
        return True

    def is_same_origin(self) -> bool:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).netloc != host:
            return False
        referer = self.headers.get("Referer")
        if referer and urllib.parse.urlparse(referer).netloc != host:
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site and fetch_site not in {"same-origin", "none"}:
            return False
        return True

    @staticmethod
    def is_bad_user_agent(user_agent: str) -> bool:
        lowered = user_agent.lower()
        return not lowered or any(marker in lowered for marker in BOT_MARKERS)

    def get_cookie(self, name: str) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        cookie.load(raw_cookie)
        value = cookie.get(name)
        return value.value if value else None

    def send_json(self, payload: object, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, text: str, content_type: str) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    is_https = False


def build_topic_counts(entries: list[dict[str, str]]) -> list[dict[str, object]]:
    counts: OrderedDict[str, int] = OrderedDict()
    for entry in entries:
        counts[entry["topic"]] = counts.get(entry["topic"], 0) + 1
    return [{"topic": topic, "count": count} for topic, count in counts.items()]


def configure_handler(data_file: Path, public_dir: Path) -> None:
    entries = load_entries(data_file)
    DictionaryHandler.public_dir = public_dir
    DictionaryHandler.entries = entries
    DictionaryHandler.entry_by_id = {entry["id"]: entry for entry in entries}
    DictionaryHandler.topic_counts = build_topic_counts(entries)


def find_cert_files(cert_dir: Path, cert_file: str | None, key_file: str | None) -> tuple[Path, Path] | None:
    cert_path = Path(cert_file) if cert_file else cert_dir / "cert.pem"
    key_path = Path(key_file) if key_file else cert_dir / "key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the Port Maritime Dictionary web app.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--public-dir", type=Path, default=PUBLIC_DIR)
    parser.add_argument("--data-file", type=Path, default=DATA_FILE)
    parser.add_argument("--cert-dir", type=Path, default=CERT_DIR)
    parser.add_argument("--cert-file")
    parser.add_argument("--key-file")
    parser.add_argument("--https-only", action="store_true")
    args = parser.parse_args()

    if not args.public_dir.exists():
        print(f"Missing public directory: {args.public_dir}", file=sys.stderr)
        return 2
    if not args.data_file.exists():
        print(f"Missing data file: {args.data_file}", file=sys.stderr)
        return 2

    mimetypes.add_type("text/html; charset=utf-8", ".html")
    configure_handler(args.data_file, args.public_dir)
    server = AppServer((args.host, args.port), DictionaryHandler)

    cert_pair = find_cert_files(args.cert_dir, args.cert_file, args.key_file)
    if cert_pair:
        cert_path, key_path = cert_pair
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.is_https = True
        scheme = "https"
    elif args.https_only:
        print("HTTPS requested, but cert.pem/key.pem were not found.", file=sys.stderr)
        return 2
    else:
        scheme = "http"

    print(f"Loaded {len(DictionaryHandler.entries)} dictionary entries")
    print(f"Serving {args.public_dir} at {scheme}://{args.host}:{args.port}")
    if scheme == "http":
        print("Add cert/cert.pem and cert/key.pem to enable HTTPS automatically.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
