# SSRF Labs

Eleven standalone web applications, each one carrying a single **Server-Side Request
Forgery** defect taken from a real disclosed bug bounty report.

They are built to look like products, not exercises. Nothing on any screen says
"lab", there are no hints and no difficulty ratings, because in the wild nothing is
labelled either. The point is to practise noticing a bug in an application that looks
completely ordinary.

Every lab ships **both** the vulnerable and the fixed code path behind a toggle, so you
can watch the same request succeed and then be refused.

> ⚠️ **These applications are deliberately vulnerable.** Everything binds to
> `127.0.0.1` only. Do not expose them to a network, do not run them on a shared or
> production machine, and do not put them on the internet.

---

## Contents

- [Requirements](#requirements)
- [Install and run — Windows](#install-and-run--windows)
- [Install and run — Kali / Linux / macOS](#install-and-run--kali--linux--macos)
- [First five minutes](#first-five-minutes)
- [The labs](#the-labs)
- [Logins](#logins)
- [Pingwire — your out-of-band listener](#pingwire--your-out-of-band-listener)
- [Solutions and the patch toggle](#solutions-and-the-patch-toggle)
- [Using Burp Suite](#using-burp-suite)
- [How it works under the hood](#how-it-works-under-the-hood)
- [Troubleshooting](#troubleshooting)
- [Source reports](#source-reports)

---

## Requirements

**Python 3.9 or newer. That is all.**

No `pip install`, no `requirements.txt`, no database, no Docker, no Node. Everything
uses the Python standard library. Nothing in these labs ever contacts the real internet
— the "internal network" they attack is simulated inside the process.

---

## Install and run — Windows

Python is not installed by default on Windows. Get it from
[python.org/downloads](https://www.python.org/downloads/) and **tick "Add python.exe to
PATH"** in the installer.

Open PowerShell:

```powershell
git clone https://github.com/YOUR-USERNAME/ssrf-labs.git
```

```powershell
cd ssrf-labs
```

```powershell
py -3 run.py
```

If `py` is not recognised, use `python run.py` instead.

Leave that window open — it is the server. Press `Ctrl+C` to stop everything.

Then open <http://127.0.0.1.nip.io:8300> in your browser.

---

## Install and run — Kali / Linux / macOS

Python 3 is already installed on Kali and on most Linux distributions.

```bash
git clone https://github.com/YOUR-USERNAME/ssrf-labs.git
```

```bash
cd ssrf-labs
```

```bash
python3 run.py
```

Leave that terminal open. Press `Ctrl+C` to stop.

To run it in the background instead:

```bash
python3 run.py > /tmp/ssrf-labs.log 2>&1 &
```

And to stop it later:

```bash
pkill -f "python3 run.py"
```

Then open <http://127.0.0.1.nip.io:8300>.

---

## First five minutes

1. Start the server and open the directory page: <http://127.0.0.1.nip.io:8300>
2. Open **Pingwire** at <http://127.0.0.1.nip.io:8320> and keep it in a second tab.
   Most labs need it, and three of them need it configured as a redirector.
3. Pick a lab from the table below and open its port.
4. Log in with the address from the [Logins](#logins) table and the password
   `Passw0rd!2026`.
5. Find the feature that makes the server fetch a URL, and start there.

Want to check the stack is working before you begin? This one needs no login and should
print AWS credentials:

```bash
curl -s "http://127.0.0.1.nip.io:8302/proxy.stream?origin=http://169.254.169.254/latest/meta-data/iam/security-credentials/verado-media-prod"
```

---

## The labs

| Port | Product | What kind of product | The defect, in one line |
|---|---|---|---|
| 8301 | Ravelin Analytics | Product analytics | The destination is resolved once to check it and again to fetch it, and the range list forgot `169.254.0.0/16` |
| 8302 | Verado Courier | Courier operations | A fetch-by-URL media proxy with no validation and no login required, plus an undocumented older twin |
| 8303 | Lumen Front Desk | Visitor management | The guard runs on the URL you submit; the redirect it returns is followed unchecked |
| 8304 | Pixhaven | Image hosting | No restriction on the URL scheme — `file://` and `gopher://` reach the fetcher |
| 8305 | Corvid Sandbox | Forgotten dev tooling | A decommissioned test harness still answering, and a DNS pingback that is not yet a finding |
| 8306 | Sentrywatch | Uptime monitoring | The blocklist matches how you spell the address, not the address; the result is a port scanner |
| 8307 | Gambitfish | Open source chess server | An unauthenticated public endpoint whose SSRF sink is a parameter nobody greps for |
| 8308 | Brightpath Learn | Online courses | One certificate field is unescaped, and the thing that renders the PDF is a browser |
| 8309 | Payloop | Payments | The fetch runs on the request worker with no timeout — four requests take the site down |
| 8310 | Novasynth Studio | AI assistant builder | An https-only allowlist beaten by a 302, then the required header smuggled in as an API key |
| 8311 | Tessel | Team workspace | Redirects **are** re-validated — against a list of strings that IPv6-mapped and octal are not on |

Two support services:

| Port | What it is |
|---|---|
| **8300** | Directory of everything running |
| **8320** | **Pingwire** — your out-of-band listener and redirector. Not a target. |

---

## Logins

**Every account on every service uses the same password:**

```
Passw0rd!2026
```

That is deliberate — you should not have to look up credentials while moving between
labs. Passwords never appear anywhere in the applications themselves.

| Port | Sign in as | Note |
|---|---|---|
| 8301 | `i.novak@ravelin.io` | |
| 8302 | `d.okonkwo@verado.io` | the bug needs no login |
| 8303 | `r.mensah@lumendesk.com` | |
| 8304 | `hana.suzuki@mailbox.test` | |
| 8305 | — | everything is unauthenticated |
| 8306 | `ops@northwind-robotics.test` | |
| 8307 | `kaspar@mailbox.test` | the bug needs no login |
| 8308 | `a.tarek@mailbox.test` | |
| 8309 | `f.aluko@brayford-civils.test` | |
| 8310 | `v.arden@mailbox.test` | |
| 8311 | `j.okafor@vireolabs.test` | |

To change the password for every service at once, set `AC_PASSWORD` before starting.

---

## Pingwire — your out-of-band listener

<http://127.0.0.1.nip.io:8320>

Most SSRF work needs somewhere to receive a request you caused, so this collection ships
its own. It stands in for Burp Collaborator, interactsh or webhook.site — but offline,
and with one extra feature those do not always give you: **you control the response**.

- Any hostname under `<id>.oast.pingwire.test` is answered by Pingwire
- **DNS lookups and HTTP requests are logged separately** — which turns out to be the
  entire lesson of the Corvid lab
- The response can be set to 200, a 301/302/303/307 redirect to any URL you like, a
  forced 500, an arbitrary delay, or any body

Setting it to redirect is how three of these labs are solved. From a script:

```bash
curl -s -XPOST http://127.0.0.1.nip.io:8320/api/new
```

```bash
curl -s -XPOST http://127.0.0.1.nip.io:8320/api/config -H 'Content-Type: application/json' -d '{"id":"YOURID","mode":"302","location":"http://169.254.169.254/latest/meta-data/"}'
```

```bash
curl -s "http://127.0.0.1.nip.io:8320/api/hits?id=YOURID"
```

---

## Solutions and the patch toggle

**Try the lab first.** When you want the answer, every product serves its own write-up
at `/__lab` on its own port — for example <http://127.0.0.1.nip.io:8301/__lab>.

Nothing in any application links to it or hints that it exists, so you will not stumble
into a spoiler.

Each write-up contains the accounts, the root cause in plain English, the offending
lines of code, a step-by-step walkthrough written the way a hunter would actually work
(the observation that makes it findable, then the attempt that fails, then the one that
works), paste-ready HTTP requests, the impact, and the fix.

| Route | What it does |
|---|---|
| `GET /__lab` | The write-up |
| `POST /__lab/patch` | Switch between the vulnerable and fixed code path |
| `POST /__lab/reset` | Reseed that product and drop its sessions |
| `GET /__lab/status` | JSON, for scripting |

The patch toggle is the most useful part. Fix the app, replay your exact request, and
watch it be refused — then toggle back. No restart needed. Both branches live side by
side in the source, so the difference between them *is* the lesson.

---

## Using Burp Suite

Two things will save you time.

**Use `127.0.0.1.nip.io`, never `localhost` or `127.0.0.1`.** Browsers bypass the proxy
for loopback literals, so Burp will not see your traffic. `127.0.0.1.nip.io` is a public
DNS name that resolves to `127.0.0.1`, which keeps the proxy in the path.

**Every service here is plain HTTP.** Nothing terminates TLS. If a Repeater tab is set
to HTTPS you will get `Unsupported or unrecognized SSL message` — the protocol is a
per-tab setting in Burp and it is not part of the request text, so it is easy to miss.
Turn HTTPS **off**.

Some of these labs cannot be driven from the address bar and need Repeater or `curl`:
sending the same request many times (8301), four requests in parallel (8309), and
anything where the payload goes in a JSON body.

---

## How it works under the hood

The interesting part of this project is that **none of it touches the real internet**,
yet the fetches behave exactly like real ones. `core.py` implements a resolver, an HTTP
client and a set of internal services in process:

- **The resolver accepts every spelling a real one does** — dotted, decimal, octal,
  hexadecimal, short form (`127.1`), and IPv4-mapped IPv6 (`::ffff:7f00:1`). This is
  precisely the gap that a blocklist of strings falls through, and it is why those
  bypasses genuinely work here instead of being faked.
- **`rbndr.us`-style hostnames answer with a different address on every lookup**, so DNS
  rebinding behaves the way it does in the field — including the part where you have to
  send the request several times before it lands.
- **Each product declares its own internal estate**: an AWS or Azure metadata service,
  internal admin panels, a build controller, a log agent. Ports with nothing listening
  refuse instantly; ports on a blackhole list accept the connection and then say
  nothing, so a fetch without a timeout really does hang.
- Fake hostnames like `media.lumendesk.com` and `oast.pingwire.test` are resolved
  internally and never reach your operating system's DNS.

### Layout

```
core.py              runtime: HTTP, styling, sessions, virtual network, /__lab
run.py               starts one server per product
apps/hub.py          directory page (8300)
apps/pingwire.py     out-of-band listener and redirector (8320)
apps/<product>.py    one file per product — read these after you solve one
wordlists/           small lists for the content-discovery step on 8302
```

Every credential, key and token in this repository is invented. There are no real
secrets here, and none of these fake values will work against anything.

### Configuration

| Variable | Default | What it changes |
|---|---|---|
| `AC_HOST` | `127.0.0.1.nip.io` | The hostname used in generated links |
| `AC_BIND` | `127.0.0.1` | The interface the servers bind to |
| `AC_PASSWORD` | `Passw0rd!2026` | The shared account password |

---

## Troubleshooting

**`python` or `py` is not recognised (Windows)** — Python is not on your PATH. Reinstall
from python.org with "Add python.exe to PATH" ticked, or use the full path to
`python.exe`.

**The page will not load / `127.0.0.1.nip.io` does not resolve** — `nip.io` is a public
DNS service, so it needs an internet connection *once* to resolve. If you are working
offline, add this line to your hosts file and everything will still work:

```
127.0.0.1 127.0.0.1.nip.io
```

On Windows that file is `C:\Windows\System32\drivers\etc\hosts` (edit as Administrator);
on Kali and macOS it is `/etc/hosts` (edit with `sudo`).

**`Address already in use` / `OSError: [Errno 98]`** — something is already on one of
ports 8300–8320, most likely a copy of these labs still running. On Windows close the
old PowerShell window; on Linux run `pkill -f "python3 run.py"`.

**`Unsupported or unrecognized SSL message` in Burp** — your Repeater tab is set to
HTTPS. These services are HTTP only. Turn it off.

**Port 8309 stops responding** — that is the bug working. Payloop is a denial-of-service
lab; it recovers on its own about twenty seconds after you stop sending.

**A lab suddenly stops being exploitable** — you probably left the patch toggle on. Send
`POST /__lab/reset` and `POST /__lab/patch` on that port, or just restart the server.

---

## Source reports

Every lab is a real, publicly disclosed finding. Credit to the researchers who wrote
these up — reading the originals afterwards is the most valuable part.

| Port | Report |
|---|---|
| 8301 | [Bypassing Filters: SSRF Exploitation via DNS Rebinding](https://mokhansec.medium.com/bypassing-filters-ssrf-exploitation-via-dns-rebinding-with-just-1-in-30-successful-requests-2fdc3a9cfd7d) — Mohsin Khan |
| 8302 | [SSRF in couriers.indrive.com/api/file-storage](https://hackerone.com/reports/2300358) — hesham_elsheme · [My First Case of SSRF Using Dirsearch](https://goziem.medium.com/my-first-case-of-ssrf-using-dirsearch-b916f0f1e94b) — Mba-oji Chiagoziem |
| 8303 | [How I found my first SSRF to RCE](https://medium.com/@0x0Asif/how-i-found-my-first-rce-8f8033883dc4) — Md. Asif Hossain |
| 8304 | [SSRF Vulnerability From a Developer's Perspective](https://medium.com/geekculture/ssrf-vulnerability-from-a-developers-perspective-3d1562f29c7c) — Gupta Bless |
| 8305 | [External service interaction (HTTP)](https://hackerone.com/reports/2731133) — AWS VDP |
| 8306 | [I Studied 100+ SSRF Reports, and Here's What I Learned](https://infosecwriteups.com/i-studied-100-ssrf-reports-and-heres-what-i-learned-1654c72ee2df) — Aditya Sawant |
| 8307 | [SSRF via Game Export API](https://hackerone.com/reports/3165242) — Lichess |
| 8308 | [How I Escalated Simple HTML Injection to SSRF via PDF Rendering](https://medium.com/@0x_xnum/how-i-escalated-simple-html-injection-to-ssrf-via-pdf-rendering-682ea94b3194) — Ahmed Tarek |
| 8309 | [How I Took Down an Entire Application Using google.com](https://medium.com/@oksuzkayra16/how-i-took-down-an-entire-application-using-google-com-and-earned-a-2-000-bounty-4f23c626b06e) — Kayra Öksüz |
| 8310 | [When GPTs Call Home: Exploiting SSRF in ChatGPT's Custom Actions](https://infosecwriteups.com/when-gpts-call-home-exploiting-ssrf-in-chatgpts-custom-actions-5df9df27dbe9) — SirLeeroyJenkins |
| 8311 | [A Real SSRF Story from HackerOne (Featuring IPv6 + Redirects)](https://medium.com/@red_darkin/a-real-ssrf-story-from-hackerone-featuring-ipv6-redirects-9aa5e2ad8c2e) — Red Darkin |

Twelve reports became eleven labs: two of them described the same defect — an
unauthenticated fetch-by-URL proxy with no validation — so they were merged into one
product that ships both endpoints.

---

## Licence

MIT. See [LICENSE](LICENSE).

The products, companies, people, credentials and data in these labs are entirely
fictional. Any resemblance to a real organisation is coincidental.
