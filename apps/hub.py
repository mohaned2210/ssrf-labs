"""Directory of everything the stack is running. Keep this one off camera."""

import importlib

import core
from core import esc, html_resp

KEY = "hub"
NAME = "Services"
PORT = core.HUB_PORT
THEME = "hub"
SERVER = "nginx"
TAGLINE = "directory"

ORDER = ["ravelin", "verado", "lumen", "pixhaven", "corvid", "sentrywatch",
         "gambitfish", "brightpath", "payloop", "novasynth", "tessel"]

SOLUTION = {
    "title": "Directory page. The write-ups live on each product's own port.",
    "severity": "info",
    "cwe": "n/a",
    "source": "",
    "accounts": [],
    "root_cause": "<p>Nothing to find here.</p>",
    "code": "", "steps": [], "requests": [], "impact": "", "fix": "",
}


def seed():
    return {}


HEAD = """<style>
.svc{display:flex;align-items:center;gap:14px;padding:13px 16px;
 border-bottom:1px solid var(--border)}
.svc:last-child{border-bottom:none}
.svc .p{font-family:'JetBrains Mono',monospace;color:var(--muted);width:46px;flex:none}
.svc .n{font-weight:600;width:170px;flex:none}
.svc .t{color:var(--muted);flex:1}
</style>"""


def handle(req):
    if req.path != "/":
        return None
    rows = []
    for name in ORDER:
        try:
            m = importlib.import_module("apps." + name)
        except Exception:
            continue
        state = ("<span class=\"badge ok\">patched</span>" if core.fixed(m.KEY)
                 else "<span class=\"badge\">shipped</span>")
        rows.append("<div class=\"svc\"><span class=\"p\">" + str(m.PORT) + "</span>"
                    "<span class=\"n\"><a href=\"" + core.url_for(m.PORT, "/") + "\">"
                    + esc(m.NAME) + "</a></span>"
                    "<span class=\"t\">" + esc(m.TAGLINE) + "</span>" + state + "</div>")
    pw = importlib.import_module("apps.pingwire")
    body = ("<div class=\"wrap\" style=\"max-width:840px\">"
            "<h1>Running services</h1>"
            "<p class=\"small\">Shared password for every seeded account: "
            "<code>" + esc(core.PASSWORD) + "</code></p>"
            "<div class=\"card\">" + "".join(rows) + "</div>"
            "<h2>Tooling</h2><div class=\"card\"><div class=\"svc\">"
            "<span class=\"p\">" + str(pw.PORT) + "</span>"
            "<span class=\"n\"><a href=\"" + core.url_for(pw.PORT, "/") + "\">"
            + esc(pw.NAME) + "</a></span>"
            "<span class=\"t\">" + esc(pw.TAGLINE) + "</span></div></div>"
            "<p class=\"tiny\">Notes for each service are at "
            "<code>/__lab</code> on its own port.</p></div>")
    return html_resp(core.page(_M, "Services", body, HEAD))


class _M:
    KEY = KEY
    NAME = NAME
    THEME = THEME
    PORT = PORT
