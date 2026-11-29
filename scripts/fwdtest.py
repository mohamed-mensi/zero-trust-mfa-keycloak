#!/usr/bin/env python3
# usage: fwdtest.py <label> [X-Forwarded-For value]    (password in env ZPW)
import sys, os, re, html, urllib.request, urllib.parse, urllib.error

BASE = "http://127.0.0.1:8080/realms/zta-lab"
AUTH = (BASE + "/protocol/openid-connect/auth?client_id=api-bancaire&response_type=code"
        "&scope=openid&redirect_uri=http://localhost:10000/cb&state=d2&nonce=d2")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

op = urllib.request.build_opener(NoRedirect)
label = sys.argv[1]
xff = sys.argv[2] if len(sys.argv) > 2 else None
hdr = {"X-Forwarded-For": xff} if xff else {}
if not os.environ.get("ZPW"):
    print("ZPW is empty: set it first with: read -rs ZPW; export ZPW"); sys.exit(1)
cookies = {}   # Secure cookies are sent by hand, because http.cookiejar will not send them over http

def call(url, data=None):
    h = dict(hdr)
    if cookies:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in cookies.items())
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=h)
    try:
        r = op.open(req)
        status, text, loc, heads = r.status, r.read().decode(), None, r.headers
    except urllib.error.HTTPError as e:
        status, text, loc, heads = e.code, e.read().decode(), e.headers.get("Location"), e.headers
    for sc in heads.get_all("Set-Cookie") or []:
        k, _, v = sc.split(";")[0].partition("=")
        if v == "" or "Max-Age=0" in sc:
            cookies.pop(k, None)
        else:
            cookies[k] = v
    return status, text, loc

status, page, _ = call(AUTH)
forms = page.split("<form")[1:]
form = next((f for f in forms if 'name="password"' in f), None)
if form is None:
    print(label, "| X-Forwarded-For =", xff, "| no password form found, status", status); sys.exit(1)
action = html.unescape(re.search(r'action="([^"]+)"', form).group(1))
data = {}
for tag in re.findall(r'<input[^>]*type="hidden"[^>]*>', form):
    n = re.search(r'name="([^"]*)"', tag)
    v = re.search(r'value="([^"]*)"', tag)
    if n:
        data[n.group(1)] = html.unescape(v.group(1)) if v else ""
data["username"] = os.environ.get("ZUSER", "agent.banque")
data["password"] = os.environ["ZPW"]
status, page, loc = call(action, data)
if status == 200 and 'name="otp"' in page:
    result = "OTP PROMPT"
elif status in (302, 303) and loc and loc.startswith("http://localhost:10000/cb"):
    result = "NO OTP (redirected to the client with a code)"
else:
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))
    result = "UNEXPECTED: status %s | redirect to: %s | %s" % (status, (loc or "-").split("?")[0], text[-200:])
if loc and "required-action" in loc:
    st2, pg2, _ = call(loc)
    t2 = re.sub(r"\\s+", " ", re.sub(r"<(script|style)[^>]*>.*?</\\1>", " ", pg2, flags=re.S))
    t2 = re.sub(r"<[^>]+>", " ", t2)
    result += " | NEXT PAGE (status %s): %s" % (st2, re.sub(r"\\s+", " ", t2).strip()[:300])
print("%s | X-Forwarded-For = %s | %s" % (label, xff, result))
