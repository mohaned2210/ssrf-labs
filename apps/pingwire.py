"""Pingwire - out-of-band interaction listener and redirector.

The attacker's kit, not a target. Mints a hostname under oast.pingwire.test,
logs every DNS and HTTP interaction, and lets the response be shaped (302 to
anywhere, arbitrary delay, forced error) so redirect-based filter bypasses can
be built without owning a domain.
"""

import core
from core import esc, html_resp, json_resp, redirect

KEY = "pingwire"
NAME = "Pingwire"
PORT = core.OAST_PORT
THEME = "pingwire"
SERVER = "Caddy"
TAGLINE = "out-of-band listener and redirector"


def seed():
    return {"default": core.oast_new()}


def _db():
    return core.db(KEY)


SOLUTION = {
    "title": "Tooling, not a target - the listener the other services are pointed at.",
    "severity": "info",
    "cwe": "n/a",
    "source": "https://github.com/projectdiscovery/interactsh",
    "accounts": [],
    "root_cause": "<p>Pingwire stands in for Burp Collaborator / interactsh / "
                  "ssrf.cvssadvisor.com. Any hostname under "
                  "<code>oast.pingwire.test</code> resolves inside the virtual network "
                  "to 203.0.113.44 and is answered by this service, so a fetch made by "
                  "one of the products shows up here as a DNS lookup, an HTTP request, "
                  "or both.</p>"
                  "<p>The response mode matters as much as the log. Setting it to "
                  "<code>302</code> with a Location turns your listener into a "
                  "redirector, which is how three of these products get exploited.</p>",
    "code": "",
    "steps": [],
    "requests": [],
    "impact": "",
    "fix": "",
}

HEAD = """<style>
.pw-head{border-bottom:1px solid var(--border);padding:16px 22px;display:flex;
 align-items:center;gap:12px}
.pw-dot{width:9px;height:9px;border-radius:999px;background:#ff4d6d;
 box-shadow:0 0 10px #ff4d6d}
.pw-host{background:#000;border:1px solid var(--border);border-radius:6px;
 padding:12px 15px;font-size:15px;color:#ff4d6d;word-break:break-all;margin:0 0 14px}
.hit{border:1px solid var(--border);border-radius:6px;margin:0 0 8px;background:#000}
.hit-h{padding:9px 13px;display:flex;gap:10px;align-items:center;font-size:12.5px}
.hit-b{padding:0 13px 11px;font-size:11.5px;color:#8f8f9c;white-space:pre-wrap}
.tag{padding:1px 8px;border-radius:3px;font-size:11px;font-weight:700}
.tag.dns{background:#1e3a5f;color:#7dd3fc}
.tag.http{background:#3f2d1a;color:#fbbf24}
</style>"""


def _shell(inner, title="Pingwire"):
    body = ("<div class=\"pw-head\"><div class=\"pw-dot\"></div>"
            "<b style=\"font-size:15px;letter-spacing:.02em\">PINGWIRE</b>"
            "<span class=\"small\">out-of-band interaction listener</span>"
            "<div class=\"grow\"></div>"
            "<a class=\"small\" href=\"/\">Listener</a>"
            "<a class=\"small\" href=\"/log\">Full log</a></div>"
            "<div class=\"wrap\">" + inner + "</div>")
    return html_resp(core.page(_M, title, body, HEAD))


def _hit_rows(hits):
    if not hits:
        return ("<div class=\"empty\">No interactions yet. Point a service at the "
                "hostname above and requests will appear here.</div>")
    out = []
    for h in hits[:60]:
        tag = "dns" if h["proto"] == "DNS" else "http"
        out.append("<div class=\"hit\"><div class=\"hit-h\">"
                   "<span class=\"tag " + tag + "\">" + esc(h["proto"]) + "</span>"
                   "<span class=\"mono\">" + esc(h["host"] + h["path"]) + "</span>"
                   "<div class=\"grow\"></div>"
                   "<span class=\"tiny\">" + esc(core.stamp(h["ts"])) + "</span></div>")
        if h["headers"]:
            lines = "\n".join(k + ": " + v for k, v in sorted(h["headers"].items())
                              if k in ("user-agent", "accept", "metadata", "x-forwarded-for",
                                       "authorization", "host"))
            if lines:
                out.append("<div class=\"hit-b\">" + esc(lines) + "</div>")
        out.append("</div>")
    return "".join(out)


def handle(req):
    db = _db()
    sid = req.q("id") or req.cookies.get("pw_listener") or db["default"]
    s = core.oast_session(sid)
    if not s:
        sid = db["default"]
        s = core.oast_session(sid)

    if req.path == "/new" and req.method == "POST":
        new = core.oast_new()
        r = redirect("/")
        r.cookie("pw_listener", new)
        return r

    if req.path == "/config" and req.method == "POST":
        d = req.data()
        s["mode"] = d.get("mode", "200")
        s["location"] = (d.get("location") or "").strip()
        try:
            s["delay"] = max(0.0, min(60.0, float(d.get("delay") or 0)))
        except ValueError:
            s["delay"] = 0
        s["body"] = d.get("body", "")
        r = redirect("/")
        r.cookie("pw_listener", sid)
        return r

    if req.path == "/api/hits":
        return json_resp([{k: v for k, v in h.items() if k != "headers"}
                          for h in core.oast_hits(req.q("id") or None)])

    if req.path == "/api/new" and req.method == "POST":
        return json_resp({"id": core.oast_new()})

    if req.path == "/api/config" and req.method == "POST":
        d = req.data()
        t = core.oast_session(d.get("id") or sid)
        if not t:
            return json_resp({"error": "unknown listener"}, 404)
        for k in ("mode", "location", "body"):
            if k in d:
                t[k] = d[k]
        if "delay" in d:
            try:
                t["delay"] = max(0.0, min(60.0, float(d["delay"])))
            except (TypeError, ValueError):
                pass
        return json_resp(t)

    if req.path == "/log":
        inner = ("<h1>Interaction log</h1><p class=\"small\">Every listener, newest "
                 "first.</p>" + _hit_rows(core.oast_hits()))
        return _shell(inner, "Log - Pingwire")

    if req.path == "/":
        host = sid + "." + core.OAST_ZONE
        hits = core.oast_hits(sid)
        opts = "".join("<option value=\"" + m + "\"" +
                       (" selected" if s["mode"] == m else "") + ">" + label + "</option>"
                       for m, label in [("200", "200 OK"), ("301", "301 Moved"),
                                        ("302", "302 Found"), ("303", "303 See Other"),
                                        ("307", "307 Temporary Redirect"),
                                        ("500", "500 Server Error")])
        inner = ("<h1>Your listener</h1>"
                 "<div class=\"pw-host\">" + esc(host) + "</div>"
                 "<div class=\"flex\" style=\"margin:0 0 20px\">"
                 "<form method=\"post\" action=\"/new\">"
                 "<button class=\"btn sm ghost\">New listener</button></form>"
                 "<span class=\"tiny\">resolves to 203.0.113.44 &middot; "
                 "any label works: <span class=\"mono\">probe." + esc(host)
                 + "</span></span></div>"
                 "<div class=\"grid g2\">"
                 "<div class=\"card\"><div class=\"card-h\">Response</div>"
                 "<div class=\"card-b\"><form method=\"post\" action=\"/config\">"
                 "<div class=\"field\"><label>Status</label>"
                 "<select name=\"mode\">" + opts + "</select></div>"
                 "<div class=\"field\"><label>Location (for 30x)</label>"
                 "<input class=\"input mono\" name=\"location\" value=\""
                 + esc(s["location"]) + "\" placeholder=\"http://169.254.169.254/\"></div>"
                 "<div class=\"field\"><label>Delay (seconds)</label>"
                 "<input class=\"input\" name=\"delay\" value=\"" + esc(s["delay"])
                 + "\"></div>"
                 "<div class=\"field\"><label>Body</label>"
                 "<textarea name=\"body\" rows=\"3\">" + esc(s["body"]) + "</textarea></div>"
                 "<button class=\"btn\">Save</button></form></div></div>"
                 "<div class=\"card\"><div class=\"card-h\">Interactions "
                 "<span class=\"badge\">" + str(len(hits)) + "</span></div>"
                 "<div class=\"card-b\">" + _hit_rows(hits) + "</div></div>"
                 "</div>")
        r = _shell(inner)
        r.cookie("pw_listener", sid)
        return r

    return None


class _M:
    KEY = KEY
    NAME = NAME
    THEME = THEME
    PORT = PORT
