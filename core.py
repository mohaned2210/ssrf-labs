"""Shared runtime for the collection: HTTP plumbing, chrome, and the virtual
network that every product's server-side fetcher talks to.

Nothing here reaches the real internet. Hostnames resolve through VNET, and
"internal" services are Python callables, so a fetch of
http://169.254.169.254/latest/meta-data/ behaves the way it does on an EC2 box
without any of it leaving the machine.
"""

import base64
import hashlib
import hmac
import html
import json
import os
import random
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, quote, unquote, urlencode

HOST = os.environ.get("AC_HOST", "127.0.0.1.nip.io")
BIND = os.environ.get("AC_BIND", "127.0.0.1")
PASSWORD = os.environ.get("AC_PASSWORD", "Passw0rd!2026")

STATE = {}
FIXED = {}
SESSIONS = {}
_LOCAL = threading.local()

HUB_PORT = 8300
OAST_PORT = 8320
OAST_ZONE = "oast.pingwire.test"


# --------------------------------------------------------------- primitives

def now():
    return time.time()


def iso(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else now()))


def short_date(ts):
    return time.strftime("%d %b %Y", time.gmtime(ts))


def stamp(ts):
    return time.strftime("%d %b %Y, %H:%M", time.gmtime(ts))


def ago(ts):
    d = max(0, int(now() - ts))
    if d < 60:
        return "just now"
    if d < 3600:
        return str(d // 60) + " min ago"
    if d < 86400:
        return str(d // 3600) + " hours ago"
    if d < 86400 * 30:
        return str(d // 86400) + " days ago"
    return short_date(ts)


def esc(s):
    return html.escape("" if s is None else str(s), quote=True)


def uid8():
    return secrets.token_hex(4)


def uuid4():
    b = secrets.token_bytes(16)
    h = b.hex()
    return "-".join([h[:8], h[8:12], h[12:16], h[16:20], h[20:]])


def initials(name):
    parts = [p for p in re.split(r"\s+", (name or "?").strip()) if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def sign(key, msg):
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def sizeof(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f TB" % n


def db(key):
    return STATE[key]


def fixed(key):
    return bool(FIXED.get(key))


# ------------------------------------------------------------ request/reply

class Req:
    def __init__(self, method, raw_path, headers, body, client):
        self.method = method
        self.raw_path = raw_path
        head, _, qs = raw_path.partition("?")
        self.path = head
        self.qs_raw = qs
        self.qs = parse_qs(qs, keep_blank_values=True)
        self.headers = headers
        self.body = body or b""
        self.client = client
        self.cookies = {}
        for part in (headers.get("cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                self.cookies[k] = unquote(v)

    def q(self, name, default=""):
        v = self.qs.get(name)
        return v[0] if v else default

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    @property
    def form(self):
        return {k: v[0] for k, v in parse_qs(self.text, keep_blank_values=True).items()}

    @property
    def json(self):
        try:
            return json.loads(self.text or "{}")
        except Exception:
            return {}

    def f(self, name, default=""):
        return self.form.get(name, default)

    def data(self):
        ctype = (self.headers.get("content-type") or "").lower()
        if "json" in ctype:
            d = self.json
            return d if isinstance(d, dict) else {}
        return self.form


BINARY_CTYPES = ("image/", "application/octet-stream", "font/", "audio/", "video/")


class Resp:
    def __init__(self, status=200, body=b"", ctype="text/html; charset=utf-8", headers=None):
        self.status = status
        if isinstance(body, str):
            # binary payloads travel through the virtual network as latin-1
            # strings so their byte values survive the round trip
            if ctype.startswith(BINARY_CTYPES):
                try:
                    body = body.encode("latin-1")
                except UnicodeEncodeError:
                    body = body.encode("utf-8")
            else:
                body = body.encode("utf-8")
        self.body = body
        self.ctype = ctype
        self.headers = list(headers or [])

    def cookie(self, name, value, path="/", http_only=True, max_age=None):
        bits = [name + "=" + quote(value), "Path=" + path, "SameSite=Lax"]
        if http_only:
            bits.append("HttpOnly")
        if max_age is not None:
            bits.append("Max-Age=" + str(max_age))
        self.headers.append(("Set-Cookie", "; ".join(bits)))
        return self

    def header(self, k, v):
        self.headers.append((k, v))
        return self


def html_resp(body, status=200):
    return Resp(status, body)


def json_resp(obj, status=200, headers=None):
    return Resp(status, json.dumps(obj, indent=1), "application/json; charset=utf-8", headers)


def text_resp(body, status=200, ctype="text/plain; charset=utf-8"):
    return Resp(status, body, ctype)


def redirect(location, status=302):
    return Resp(status, b"", "text/html; charset=utf-8", [("Location", location)])


# ------------------------------------------------------------------ hosting

def set_request_host(h):
    _LOCAL.host = h


def request_host():
    return getattr(_LOCAL, "host", None) or HOST


def base_host():
    h = request_host()
    return h.split(":")[0] or HOST


def url_for(key_or_port, path="/"):
    port = key_or_port if isinstance(key_or_port, int) else PORTS.get(key_or_port, HUB_PORT)
    return "http://%s:%d%s" % (base_host(), port, path)


PORTS = {}


# ----------------------------------------------------------------- sessions

def start_session(resp, key, uid, cookie):
    sid = secrets.token_hex(16)
    SESSIONS.setdefault(key, {})[sid] = uid
    resp.cookie(cookie, sid)
    return resp


def session_uid(req, key, cookie):
    sid = req.cookies.get(cookie)
    return SESSIONS.get(key, {}).get(sid) if sid else None


def end_session(req, resp, cookie):
    for k, tbl in SESSIONS.items():
        sid = req.cookies.get(cookie)
        if sid and sid in tbl:
            del tbl[sid]
    resp.cookie(cookie, "", max_age=0)
    return resp


def drop_sessions(key):
    SESSIONS[key] = {}


# =====================================================================
# Virtual network
# =====================================================================
#
# resolve() mimics a real resolver: it accepts every spelling of an address
# that inet_aton()/getaddrinfo() accepts, which is exactly the gap a
# string-matching blocklist falls through.

_OCTET = r"(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)"


def _num(tok):
    t = (tok or "").strip()
    if not t:
        return None
    try:
        if t[:2].lower() == "0x":
            return int(t, 16)
        if len(t) > 1 and t[0] == "0":
            return int(t, 8)
        return int(t, 10)
    except ValueError:
        return None


def canon_ip(s):
    """Normalise any IPv4 spelling (dotted, decimal, octal, hex, short form)
    or IPv4-mapped IPv6 literal to a dotted quad. None if it is not a literal."""
    if s is None:
        return None
    t = s.strip()
    if t.startswith("[") and t.endswith("]"):
        t = t[1:-1]
    if ":" in t:
        return _canon_v6(t)
    if not re.fullmatch(r"%s(?:\.%s)*" % (_OCTET, _OCTET), t):
        return None
    parts = [_num(p) for p in t.split(".")]
    if any(p is None for p in parts) or len(parts) > 4:
        return None
    n = 0
    for p in parts[:-1]:
        if p > 255:
            return None
        n = (n << 8) | p
    tail = parts[-1]
    span = 8 * (4 - (len(parts) - 1))
    if tail >= (1 << span):
        return None
    n = (n << span) | tail
    return "%d.%d.%d.%d" % ((n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255)


def _canon_v6(t):
    low = t.lower()
    if low in ("::1", "0:0:0:0:0:0:0:1"):
        return "127.0.0.1"
    m = re.fullmatch(r"::ffff:(\d+\.\d+\.\d+\.\d+)", low)
    if m:
        return canon_ip(m.group(1))
    m = re.fullmatch(r"::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})", low)
    if m:
        n = (int(m.group(1), 16) << 16) | int(m.group(2), 16)
        return "%d.%d.%d.%d" % ((n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255)
    return None


def is_private(ip):
    """True for anything a server-side fetcher has no business reaching."""
    if not ip:
        return False
    try:
        o = [int(x) for x in ip.split(".")]
    except ValueError:
        return False
    if len(o) != 4:
        return False
    if o[0] in (0, 10, 127):
        return True
    if o[0] == 172 and 16 <= o[1] <= 31:
        return True
    if o[0] == 192 and o[1] == 168:
        return True
    if o[0] == 169 and o[1] == 254:
        return True
    if o[0] == 100 and 64 <= o[1] <= 127:
        return True
    return False


class DNSError(Exception):
    pass


PUBLIC_DNS = {
    "localhost": "127.0.0.1",
    "google.com": "142.250.185.78",
    "www.google.com": "142.250.185.78",
    "example.com": "93.184.216.34",
    "gravatar.com": "192.0.73.2",
    "cdn.jsdelivr.net": "151.101.1.229",
}

# Ports that accept a connection and then say nothing. A fetcher with no
# timeout sits here until its own patience runs out.
PUBLIC_BLACKHOLE = {("142.250.185.78", 28), ("142.250.185.78", 8443),
                    ("93.184.216.34", 25), ("93.184.216.34", 28)}

REBIND_RE = re.compile(r"^([0-9a-f]{8})\.([0-9a-f]{8})\.rbndr\.us$", re.I)

RESOLVE_LOG = []


def _hex_to_ip(h):
    n = int(h, 16)
    return "%d.%d.%d.%d" % ((n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255)


def resolve(host, net=None):
    """One DNS lookup. Deliberately uncached: a rebinding name answers
    differently every time it is asked, which is the whole trick."""
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    lit = canon_ip(h)
    if lit:
        return lit
    m = REBIND_RE.match(h)
    if m:
        ip = _hex_to_ip(random.choice([m.group(1), m.group(2)]))
        RESOLVE_LOG.append((now(), h, ip))
        if len(RESOLVE_LOG) > 300:
            del RESOLVE_LOG[:100]
        return ip
    if h.endswith("." + OAST_ZONE) or h == OAST_ZONE:
        oast_record(h, "DNS", "", {})
        return "203.0.113.44"
    hosts = (net or {}).get("hosts", {})
    if h in hosts:
        return hosts[h]
    if h in PUBLIC_DNS:
        return PUBLIC_DNS[h]
    raise DNSError("Name or service not known: " + str(host))


# ----------------------------------------------------------- the OAST server

OAST = {"sessions": {}, "hits": []}
_OAST_LOCK = threading.Lock()


def oast_new():
    sid = secrets.token_hex(7)
    with _OAST_LOCK:
        OAST["sessions"][sid] = {"id": sid, "created": now(), "mode": "200",
                                 "location": "", "delay": 0,
                                 "body": "pingwire listener ready"}
    return sid


def oast_session(sid):
    return OAST["sessions"].get(sid)


def _oast_id(host):
    h = (host or "").lower()
    if h.endswith("." + OAST_ZONE):
        return h[: -(len(OAST_ZONE) + 1)].split(".")[-1]
    return ""


def oast_record(host, proto, path, headers, source=""):
    sid = _oast_id(host)
    with _OAST_LOCK:
        OAST["hits"].append({
            "id": uid8(), "sid": sid, "host": host, "proto": proto, "path": path,
            "ts": now(), "source": source,
            "headers": dict(headers or {}),
        })
        if len(OAST["hits"]) > 400:
            del OAST["hits"][:100]


def oast_hits(sid=None):
    with _OAST_LOCK:
        return [h for h in reversed(OAST["hits"]) if not sid or h["sid"] == sid]


# ------------------------------------------------------------- the fetcher

class Fetch:
    def __init__(self):
        self.ok = False
        self.status = 0
        self.body = ""
        self.ctype = "text/plain"
        self.error = ""            # dns | refused | timeout | scheme | blocked | redirect
        self.detail = ""
        self.ip = ""
        self.host = ""
        self.port = 0
        self.scheme = ""
        self.url = ""
        self.elapsed = 0.0
        self.hops = []
        self.resp_headers = {}

    def as_dict(self):
        return {"ok": self.ok, "status": self.status, "ip": self.ip, "host": self.host,
                "port": self.port, "error": self.error, "detail": self.detail,
                "elapsed_ms": int(self.elapsed * 1000), "hops": self.hops}


def split_url(url):
    """Pull a URL apart the way a permissive client does. Returns
    (scheme, host, port, path); host lowercased, brackets stripped."""
    u = (url or "").strip()
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):", u)
    scheme = m.group(1).lower() if m else ""
    rest = u[len(scheme) + 1:] if scheme else u
    if rest.startswith("//"):
        rest = rest[2:]
    if scheme == "file":
        return scheme, "", 0, rest if rest.startswith("/") else "/" + rest
    authority, sep, path = rest.partition("/")
    path = ("/" + path) if sep else "/"
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    port = 0
    if authority.startswith("["):
        hostpart, _, tail = authority.partition("]")
        host = hostpart[1:]
        if tail.startswith(":"):
            port = _num(tail[1:]) or 0
    else:
        host, _, p = authority.partition(":")
        if p:
            port = _num(p) or 0
    if not port:
        port = {"https": 443, "http": 80, "ftp": 21, "sftp": 22, "gopher": 70,
                "dict": 2628, "redis": 6379}.get(scheme, 80)
    return scheme, host.lower(), port, path or "/"


DEFAULT_SCHEMES = ("http", "https")


def vfetch(url, net=None, timeout=8.0, max_redirects=0, on_hop=None,
           headers=None, allow_schemes=DEFAULT_SCHEMES, source="", method="GET",
           pin=None):
    """One server-side request against the virtual network.

    on_hop(url, host, ip, index) is the caller's validation: return a string to
    block that hop, None to allow it. WHICH hops it is called for is the
    caller's choice - and that choice is the subject of several products here.

    pin forces the connection to an address the caller already resolved and
    approved, so no second lookup happens. Without it every hop resolves afresh,
    which is what a normal HTTP client does.
    """
    net = net or {}
    f = Fetch()
    t0 = time.time()
    seen = []
    cur = url
    for hop in range(max_redirects + 1):
        scheme, host, port, path = split_url(cur)
        if not scheme:
            scheme = "http"
        f.url, f.scheme, f.host, f.port = cur, scheme, host, port
        seen.append(cur)
        f.hops = list(seen)
        if scheme not in allow_schemes:
            f.error = "scheme"
            f.detail = "unsupported protocol scheme: " + (scheme or "(none)")
            f.elapsed = time.time() - t0
            return f
        if scheme == "file":
            body = (net.get("files") or {}).get(path)
            if body is None:
                f.error = "refused"
                f.detail = "No such file or directory: " + path
            else:
                f.ok, f.status, f.body, f.ctype = True, 200, body, "text/plain"
            f.elapsed = time.time() - t0
            return f
        if pin and hop == 0:
            ip = pin
        else:
            try:
                ip = resolve(host, net)
            except DNSError as e:
                f.error, f.detail = "dns", str(e)
                f.elapsed = time.time() - t0
                return f
        f.ip = ip
        if on_hop:
            reason = on_hop(cur, host, ip, hop)
            if reason:
                f.error, f.detail = "blocked", reason
                f.elapsed = time.time() - t0
                return f
        st, ctype, body, rhdrs = _serve(net, host, ip, port, path, headers or {},
                                        scheme, source, timeout, method)
        if st == -1:
            f.error = "refused"
            f.detail = "connection refused: %s:%d" % (ip, port)
            f.elapsed = time.time() - t0
            return f
        if st == -2:
            time.sleep(min(timeout, 30.0))
            f.error = "timeout"
            f.detail = "connection to %s:%d timed out" % (host, port)
            f.elapsed = time.time() - t0
            return f
        f.status, f.ctype, f.body, f.resp_headers = st, ctype, body, rhdrs
        if st in (301, 302, 303, 307, 308) and rhdrs.get("Location"):
            if hop < max_redirects:
                cur = _absolutise(rhdrs["Location"], scheme, host, port)
                continue
            f.error = "redirect"
            f.detail = "redirect not followed: " + rhdrs["Location"]
            f.elapsed = time.time() - t0
            return f
        f.ok = 200 <= st < 300
        f.elapsed = time.time() - t0
        return f
    f.error, f.detail = "redirect", "too many redirects"
    f.elapsed = time.time() - t0
    return f


def _absolutise(loc, scheme, host, port):
    if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", loc):
        return loc
    if loc.startswith("//"):
        return scheme + ":" + loc
    netloc = host if port in (80, 443) else "%s:%d" % (host, port)
    return "%s://%s%s" % (scheme, netloc, loc if loc.startswith("/") else "/" + loc)


GOOGLE_BODY = ("<!doctype html><html><head><title>Google</title></head><body>"
               "<img alt=\"Google\" src=\"/images/branding/logo.png\">"
               "<form action=\"/search\"><input name=\"q\"></form>"
               "</body></html>")

EXAMPLE_BODY = ("<!doctype html><html><head><title>Example Domain</title></head>"
                "<body><h1>Example Domain</h1><p>This domain is for use in "
                "illustrative examples in documents.</p></body></html>")


def _serve(net, host, ip, port, path, headers, scheme, source, timeout, method):
    """Dispatch to whatever listens on ip:port inside this product's estate,
    or to the shared public / collaborator surface."""
    if host.endswith("." + OAST_ZONE) or host == OAST_ZONE:
        oast_record(host, scheme.upper(), path, headers, source)
        s = OAST["sessions"].get(_oast_id(host))
        if not s:
            return 404, "text/plain", "unknown listener id", {}
        if s.get("delay"):
            time.sleep(min(float(s["delay"]), timeout))
        if s["mode"] in ("301", "302", "303", "307") and s.get("location"):
            return int(s["mode"]), "text/html", "", {"Location": s["location"]}
        if s["mode"] == "500":
            return 500, "text/plain", "listener: forced error", {}
        return 200, "text/plain", s.get("body", ""), {}

    key = "%s:%d" % (ip, port)
    svc = (net.get("services") or {}).get(key)
    if svc:
        out = svc(path, headers, method)
        if isinstance(out, tuple) and len(out) == 4:
            return out
        st, ctype, body = out
        return st, ctype, body, {}
    if (ip, port) in PUBLIC_BLACKHOLE or key in set(net.get("blackhole") or []):
        return -2, "", "", {}
    if ip == "142.250.185.78" and port in (80, 443):
        return 200, "text/html", GOOGLE_BODY, {}
    if ip == "93.184.216.34" and port in (80, 443):
        return 200, "text/html", EXAMPLE_BODY, {}
    return -1, "", "", {}


# =====================================================================
# Chrome
# =====================================================================

THEMES = {
    "ravelin":   dict(accent="#7c5cff", bg="#12101c", surface="#1b1830", text="#eae6ff",
                      muted="#9a92c4", border="#2e2a4a", radius="10px", dark=True,
                      font="'Inter',-apple-system,'Segoe UI',sans-serif"),
    "verado":    dict(accent="#0d9488", bg="#f2f6f5", surface="#ffffff", text="#0f2b28",
                      muted="#5d7b77", border="#d3e2df", radius="14px", dark=False,
                      font="'Inter','Segoe UI',Roboto,sans-serif"),
    "lumen":     dict(accent="#1e3a8a", bg="#eef1f7", surface="#ffffff", text="#111a33",
                      muted="#5a6788", border="#ccd5e6", radius="4px", dark=False,
                      font="'IBM Plex Sans','Segoe UI',sans-serif"),
    "pixhaven":  dict(accent="#f4712c", bg="#fffaf5", surface="#ffffff", text="#2c1d13",
                      muted="#8a7566", border="#f0dfd1", radius="18px", dark=False,
                      font="'Nunito','Segoe UI',sans-serif"),
    "corvid":    dict(accent="#00d38a", bg="#0b0f0d", surface="#121815", text="#d8f5e8",
                      muted="#6f8f82", border="#20302a", radius="2px", dark=True,
                      font="'JetBrains Mono','Consolas',monospace"),
    "sentry":    dict(accent="#22c55e", bg="#0d1117", surface="#161b22", text="#e6edf3",
                      muted="#8b949e", border="#26303b", radius="6px", dark=True,
                      font="'Roboto Mono','Consolas',monospace"),
    "gambit":    dict(accent="#7a5c3e", bg="#f6f2ea", surface="#fffdf8", text="#2b2318",
                      muted="#7d6b57", border="#e0d6c4", radius="3px", dark=False,
                      font="Georgia,'Iowan Old Style',serif"),
    "brightpath": dict(accent="#8b5cf6", bg="#f7f5ff", surface="#ffffff", text="#241a45",
                      muted="#6f6592", border="#e3ddf7", radius="16px", dark=False,
                      font="'Poppins','Segoe UI',sans-serif"),
    "payloop":   dict(accent="#c8a24a", bg="#0f172a", surface="#182338", text="#e8eefb",
                      muted="#93a3bf", border="#2a3855", radius="5px", dark=True,
                      font="'Source Serif 4',Georgia,serif"),
    "novasynth": dict(accent="#19e6c1", bg="#07070a", surface="#101018", text="#e9ecf5",
                      muted="#7c8296", border="#1d1d2b", radius="12px", dark=True,
                      font="'Space Grotesk','Segoe UI',sans-serif"),
    "tessel":    dict(accent="#4f46e5", bg="#f5f5fb", surface="#ffffff", text="#1a1a2e",
                      muted="#63637d", border="#e0e0ee", radius="8px", dark=False,
                      font="'Inter','Segoe UI',sans-serif"),
    "pingwire":  dict(accent="#ff4d6d", bg="#131316", surface="#1c1c21", text="#f0f0f4",
                      muted="#8f8f9c", border="#2c2c34", radius="6px", dark=True,
                      font="'IBM Plex Mono','Consolas',monospace"),
    "hub":       dict(accent="#2563eb", bg="#f6f7f9", surface="#ffffff", text="#111827",
                      muted="#6b7280", border="#e5e7eb", radius="8px", dark=False,
                      font="'Inter','Segoe UI',sans-serif"),
}

BASE_CSS = """
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);
 font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
h1{font-size:22px;margin:0 0 14px;font-weight:650;letter-spacing:-.01em}
h2{font-size:16px;margin:22px 0 10px;font-weight:600}
h3{font-size:13px;margin:16px 0 8px;font-weight:600;color:var(--muted);
 text-transform:uppercase;letter-spacing:.06em}
p{margin:0 0 10px}
code,pre{font-family:'JetBrains Mono','Consolas',monospace;font-size:12.5px}
pre{background:var(--codebg);border:1px solid var(--border);border-radius:var(--radius);
 padding:12px 14px;overflow-x:auto;margin:0 0 12px;white-space:pre-wrap;word-break:break-word}
.wrap{max-width:1080px;margin:0 auto;padding:24px 20px 60px}
.narrow{max-width:420px;margin:8vh auto;padding:0 20px}
.wide{max-width:1240px;margin:0 auto;padding:24px 20px 60px}
.card{background:var(--surface);border:1px solid var(--border);
 border-radius:var(--radius);margin:0 0 16px}
.card-h{padding:12px 16px;border-bottom:1px solid var(--border);font-weight:600;
 display:flex;align-items:center;gap:10px}
.card-b{padding:16px}
.grid{display:grid;gap:16px}
.g2{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.g3{grid-template-columns:repeat(auto-fit,minmax(230px,1fr))}
.g4{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.flex{display:flex;align-items:center;gap:10px}
.between{display:flex;align-items:center;justify-content:space-between;gap:12px}
.grow{flex:1}
.small{font-size:12.5px;color:var(--muted)}
.tiny{font-size:11.5px;color:var(--muted)}
.mono{font-family:'JetBrains Mono','Consolas',monospace}
.right{text-align:right}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;
 color:var(--muted);font-weight:600;padding:9px 14px;border-bottom:1px solid var(--border)}
td{padding:11px 14px;border-bottom:1px solid var(--border);vertical-align:middle}
tr:last-child td{border-bottom:none}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;
 background:var(--accent);color:#fff;border:1px solid transparent;
 border-radius:var(--radius);padding:8px 15px;font-size:13.5px;font-weight:560;
 cursor:pointer;font-family:inherit}
.btn:hover{filter:brightness(1.08);text-decoration:none}
.btn.ghost{background:transparent;color:var(--text);border-color:var(--border)}
.btn.danger{background:#dc2626}
.btn.wide{width:100%}
.btn.sm{padding:5px 11px;font-size:12.5px}
.input,select,textarea{width:100%;background:var(--inputbg);color:var(--text);
 border:1px solid var(--border);border-radius:var(--radius);padding:9px 11px;
 font-size:13.5px;font-family:inherit}
textarea{font-family:'JetBrains Mono','Consolas',monospace;font-size:12.5px}
.input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:-1px}
.field{margin:0 0 13px}
.field label{display:block;font-size:12.5px;font-weight:560;margin:0 0 5px;color:var(--muted)}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;
 font-weight:600;background:var(--chip);color:var(--muted)}
.badge.ok{background:rgba(34,197,94,.15);color:#22c55e}
.badge.warn{background:rgba(245,158,11,.15);color:#d97706}
.badge.err{background:rgba(220,38,38,.15);color:#ef4444}
.badge.info{background:rgba(37,99,235,.15);color:#3b82f6}
.alert{padding:10px 14px;border-radius:var(--radius);margin:0 0 14px;font-size:13.5px;
 border:1px solid var(--border);background:var(--chip)}
.alert.err{border-color:rgba(220,38,38,.4);background:rgba(220,38,38,.1);color:#ef4444}
.alert.ok{border-color:rgba(34,197,94,.4);background:rgba(34,197,94,.1);color:#16a34a}
.avatar{width:30px;height:30px;border-radius:999px;background:var(--accent);color:#fff;
 display:inline-flex;align-items:center;justify-content:center;font-size:11.5px;
 font-weight:650;flex:none}
.topbar{display:flex;align-items:center;gap:18px;padding:0 22px;height:54px;
 background:var(--surface);border-bottom:1px solid var(--border)}
.tb-brand{display:flex;align-items:center;gap:9px;font-weight:680;color:var(--text);
 font-size:15px;letter-spacing:-.01em}
.tb-brand:hover{text-decoration:none}
.logo{width:26px;height:26px;border-radius:6px;background:var(--accent);color:#fff;
 display:inline-flex;align-items:center;justify-content:center;font-weight:700;font-size:14px}
.tb-nav{display:flex;gap:2px}
.tb-nav a{padding:6px 12px;border-radius:var(--radius);color:var(--muted);font-weight:530}
.tb-nav a:hover{background:var(--chip);text-decoration:none}
.tb-nav a.on{color:var(--text);background:var(--chip)}
.side{display:flex;min-height:100vh}
.side-nav{width:212px;flex:none;background:var(--surface);
 border-right:1px solid var(--border);padding:16px 12px}
.side-nav a{display:block;padding:7px 11px;border-radius:var(--radius);
 color:var(--muted);margin:1px 0;font-weight:530}
.side-nav a:hover{background:var(--chip);text-decoration:none}
.side-nav a.on{background:var(--chip);color:var(--text)}
.side-main{flex:1;min-width:0}
.stat{padding:14px 16px}
.stat .v{font-size:24px;font-weight:680;letter-spacing:-.02em}
.stat .k{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.dot{width:8px;height:8px;border-radius:999px;display:inline-block;flex:none}
.empty{padding:36px;text-align:center;color:var(--muted)}
hr{border:none;border-top:1px solid var(--border);margin:18px 0}
"""


def page(mod, title, body, head=""):
    t = THEMES.get(getattr(mod, "THEME", "hub"), THEMES["hub"])
    chip = "rgba(255,255,255,.07)" if t["dark"] else "rgba(15,23,42,.05)"
    codebg = "rgba(255,255,255,.04)" if t["dark"] else "rgba(15,23,42,.035)"
    inputbg = "rgba(255,255,255,.05)" if t["dark"] else "#fff"
    vars_css = (":root{--accent:%s;--bg:%s;--surface:%s;--text:%s;--muted:%s;"
                "--border:%s;--radius:%s;--font:%s;--chip:%s;--codebg:%s;--inputbg:%s}"
                % (t["accent"], t["bg"], t["surface"], t["text"], t["muted"],
                   t["border"], t["radius"], t["font"], chip, codebg, inputbg))
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>" + esc(title) + "</title><style>" + vars_css + BASE_CSS
            + "</style>" + head + "</head><body>" + body + "</body></html>")


def top_shell(mod, me, active, nav, inner, head="", right=""):
    links = "".join("<a class=\"" + ("on" if h == active else "") + "\" href=\"" + h
                    + "\">" + l + "</a>" for h, l in nav)
    user = ""
    if me:
        user = ("<div class=\"flex\"><div class=\"avatar\">" + esc(initials(me.get("name")))
                + "</div><span class=\"small\">" + esc(me.get("name", "")) + "</span>"
                + "<a class=\"small\" href=\"/logout\">Sign out</a></div>")
    return ("<div class=\"topbar\"><a class=\"tb-brand\" href=\"/\"><div class=\"logo\">"
            + esc(mod.NAME[0]) + "</div>" + esc(mod.NAME) + "</a>"
            "<div class=\"tb-nav\">" + links + "</div><div class=\"grow\"></div>"
            + right + user + "</div><div class=\"wrap\">" + inner + "</div>")


def not_found(mod, msg="The page you were looking for could not be found."):
    body = ("<div class=\"narrow\" style=\"text-align:center\"><h1>404</h1>"
            "<p class=\"small\">" + esc(msg) + "</p>"
            "<p><a href=\"/\">Back to " + esc(mod.NAME) + "</a></p></div>")
    return html_resp(page(mod, "Not found - " + mod.NAME, body), 404)


def forbidden(mod, msg="You do not have permission to view this page."):
    body = ("<div class=\"narrow\" style=\"text-align:center\"><h1>403</h1>"
            "<p class=\"small\">" + esc(msg) + "</p>"
            "<p><a href=\"/\">Back to " + esc(mod.NAME) + "</a></p></div>")
    return html_resp(page(mod, "Forbidden - " + mod.NAME, body), 403)


def server_error(mod, msg="Something went wrong on our end."):
    body = ("<div class=\"narrow\" style=\"text-align:center\"><h1>500</h1>"
            "<p class=\"small\">" + esc(msg) + "</p></div>")
    return html_resp(page(mod, "Error - " + mod.NAME, body), 500)


# =====================================================================
# The hidden write-up surface
# =====================================================================

LAB_CSS = """<style>
body{background:#0e1116;color:#dde3ea}
.lab{max-width:900px;margin:0 auto;padding:30px 22px 80px}
.lab h1{font-size:24px;margin:0 0 6px}
.lab h2{font-size:15px;margin:30px 0 10px;color:#7dd3fc;text-transform:uppercase;
 letter-spacing:.08em;font-weight:600}
.lab pre{background:#05070a;border:1px solid #202834;color:#c8d3e0;padding:13px 15px;
 border-radius:6px;white-space:pre-wrap;word-break:break-word;font-size:12.5px}
.lab table{background:#141a22;border:1px solid #202834;border-radius:6px;overflow:hidden}
.lab th,.lab td{border-color:#202834;color:#dde3ea}
.lab ol{padding-left:20px;margin:0 0 12px}
.lab ol li{margin:0 0 9px}
.lab .meta{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 18px}
.lab .pill{border:1px solid #2b3644;border-radius:999px;padding:3px 11px;font-size:12px;
 color:#93a3b8}
.lab .pill.sev{border-color:#7f1d1d;background:#2a0f0f;color:#fca5a5}
.lab .bar{display:flex;gap:8px;margin:26px 0 0;padding:16px 0 0;border-top:1px solid #202834}
.lab .lbl{color:#93a3b8;font-size:12px;margin:0 0 5px;text-transform:uppercase;
 letter-spacing:.06em}
.lab a{color:#7dd3fc}
.lab .btn{background:#1f6feb;border:none;color:#fff;padding:8px 14px;border-radius:6px;
 cursor:pointer;font-size:13px;font-family:inherit}
.lab .btn.g{background:#21262d;border:1px solid #30363d}
</style>"""


def _lab_html(mod, sol):
    S = []
    A = S.append
    sev = esc(sol.get("severity", "high")).upper()
    A("<div class=\"lab\"><h1>" + esc(mod.NAME) + "</h1>")
    A("<p style=\"font-size:16px;margin:0 0 14px\">" + esc(sol.get("title", "")) + "</p>")
    A("<div class=\"meta\"><span class=\"pill sev\">" + sev + "</span>")
    A("<span class=\"pill\">" + esc(sol.get("cwe", "")) + "</span>")
    A("<span class=\"pill\">port " + str(mod.PORT) + "</span>")
    A("<span class=\"pill\">patched: " + ("yes" if fixed(mod.KEY) else "no") + "</span></div>")

    src = sol.get("source", "")
    if src:
        srcs = src if isinstance(src, (list, tuple)) else [src]
        A("<h2>Source</h2><ul style=\"margin:0 0 12px;padding-left:20px\">")
        for s in srcs:
            A("<li><a href=\"" + esc(s) + "\">" + esc(s) + "</a></li>")
        A("</ul>")

    accts = sol.get("accounts") or []
    if accts:
        A("<h2>Accounts</h2><table><tr><th>Sign in as</th><th>Password</th><th>Role</th></tr>")
        for row in accts:
            if len(row) == 3:
                login, pw, role = row
            else:
                login, role = row
                pw = PASSWORD
            A("<tr><td class=\"mono\">" + esc(login) + "</td><td class=\"mono\">"
              + esc(pw) + "</td><td>" + esc(role) + "</td></tr>")
        A("</table>")

    A("<h2>Root cause</h2><div>" + sol.get("root_cause", "") + "</div>")

    if sol.get("code"):
        A("<h2>The code</h2><pre>" + esc(sol["code"]) + "</pre>")

    if sol.get("steps"):
        A("<h2>Walkthrough</h2><ol>")
        for s in sol["steps"]:
            A("<li>" + s + "</li>")
        A("</ol>")

    if sol.get("requests"):
        A("<h2>Requests</h2>")
        for label, body in sol["requests"]:
            A("<div class=\"lbl\">" + esc(label) + "</div><pre>" + esc(body) + "</pre>")

    if sol.get("impact"):
        A("<h2>Impact</h2><div>" + sol["impact"] + "</div>")
    if sol.get("fix"):
        A("<h2>Fix</h2><div>" + sol["fix"] + "</div>")

    A("<div class=\"bar\">"
      "<form method=\"post\" action=\"/__lab/patch\"><button class=\"btn\">"
      + ("Re-open the hole" if fixed(mod.KEY) else "Apply the patch") +
      "</button></form>"
      "<form method=\"post\" action=\"/__lab/reset\"><button class=\"btn g\">"
      "Reset data</button></form>"
      "<a class=\"btn g\" style=\"text-decoration:none\" href=\"http://" + esc(base_host())
      + ":" + str(HUB_PORT) + "/\">All services</a></div></div>")
    return "".join(S)


def lab_routes(mod, req):
    """Served before the product's own router. Nothing in the product links here."""
    if req.path == "/__lab" and req.method == "GET":
        sol = getattr(mod, "SOLUTION", {})
        return html_resp(page(mod, mod.NAME + " - notes", _lab_html(mod, sol), LAB_CSS))
    if req.path == "/__lab/patch" and req.method == "POST":
        FIXED[mod.KEY] = not FIXED.get(mod.KEY)
        return redirect("/__lab")
    if req.path == "/__lab/reset" and req.method == "POST":
        STATE[mod.KEY] = mod.seed()
        drop_sessions(mod.KEY)
        return redirect("/__lab")
    if req.path == "/__lab/status":
        return json_resp({"key": mod.KEY, "name": mod.NAME, "port": mod.PORT,
                          "fixed": fixed(mod.KEY)})
    return None


# ------------------------------------------------- cloud metadata services

def aws_imds(role, creds, user_data="", extra=None):
    """An IMDSv1 endpoint: no token, no headers, answers anyone who asks."""
    tree = {
        "/latest/meta-data/": "ami-id\nhostname\niam/\ninstance-id\ninstance-type\n"
                              "local-ipv4\nmac\nplacement/\npublic-ipv4\nsecurity-groups\n",
        "/latest/meta-data/iam/": "info\nsecurity-credentials/\n",
        "/latest/meta-data/iam/security-credentials/": role,
        "/latest/meta-data/iam/security-credentials/" + role: json.dumps(creds, indent=2),
        "/latest/user-data": user_data,
        "/latest/": "dynamic\nmeta-data\nuser-data\n",
        "/": "1.0\n2007-01-19\nlatest\n",
    }
    tree.update(extra or {})

    def handler(path, headers, method):
        p = path.split("?")[0]
        if p in tree:
            body = tree[p]
            ctype = "application/json" if body.strip().startswith("{") else "text/plain"
            return 200, ctype, body
        return 404, "text/plain", "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n" \
                                  "<Error><Code>404 - Not Found</Code></Error>"
    return handler


def azure_imds(token, extra=None):
    """Azure IMDS. Refuses anything without Metadata: true, which is why the
    header matters as much as the URL."""
    inst = {"compute": {"name": "gpt-actions-exec-07", "location": "westus3",
                        "resourceGroupName": "rg-actions-prod",
                        "subscriptionId": "8f2a1c04-93de-4f61-b0aa-2c7d5e19a4b1",
                        "vmSize": "Standard_D8s_v5"},
            "network": {"interface": [{"ipv4": {"ipAddress": [
                {"privateIpAddress": "10.61.4.22", "publicIpAddress": ""}]}}]}}
    tree = {"/metadata/instance": json.dumps(inst, indent=2),
            "/metadata/identity/oauth2/token": json.dumps(token, indent=2)}
    tree.update(extra or {})

    def handler(path, headers, method):
        p = path.split("?")[0]
        h = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
        if h.get("metadata") != "true":
            return 400, "application/json", json.dumps({
                "error": "invalid_request",
                "error_description": "Required metadata header not specified or not "
                                     "correct. Please include Metadata: true.",
            }, indent=2)
        if p in tree:
            return 200, "application/json", tree[p]
        return 404, "application/json", json.dumps({"error": "not_found"})
    return handler


# A real 1x1 JPEG, carried as latin-1 so handlers can stay string-based.
JPEG_PIXEL = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRof"
    "Hh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAHwAA"
    "AQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQR"
    "BRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RF"
    "RkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ip"
    "qrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/9oACAEB"
    "AAA/APn+iiiigD//2Q==").decode("latin-1")


def image_service(prefix="/", suffixes=(".jpg", ".jpeg", ".png", ".webp"),
                  miss=(404, "application/xml", "<Error><Code>NoSuchKey</Code></Error>")):
    """An object store that answers with a real image for anything that looks
    like one under `prefix`."""
    def handler(path, headers, method):
        p = path.split("?")[0]
        if p.startswith(prefix) and p.endswith(suffixes):
            return 200, "image/jpeg", JPEG_PIXEL
        return miss
    return handler


def static_service(routes, server="nginx", not_found_body="404 Not Found"):
    """A plain internal HTTP service: dict of path -> (status, ctype, body)
    or path -> body."""
    def handler(path, headers, method):
        p = path.split("?")[0]
        hit = routes.get(p)
        if hit is None:
            return 404, "text/html", not_found_body
        if isinstance(hit, tuple):
            return hit
        ctype = "application/json" if str(hit).strip()[:1] in "{[" else "text/html"
        return 200, ctype, hit
    return handler
