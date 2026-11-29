import sys, base64, urllib.parse as up

uri = sys.argv[1]
u = up.urlparse(uri)
q = up.parse_qs(u.query)
secret = q["secret"][0].upper().replace(" ", "")
raw = base64.b32decode(secret + "=" * (-len(secret) % 8))
print("scheme/type :", u.scheme, u.netloc)
print("label       :", up.unquote(u.path.lstrip("/")))
print("issuer      :", q.get("issuer", ["-"])[0])
print("algorithm   :", q.get("algorithm", ["SHA1 (default)"])[0])
print("digits      :", q.get("digits", ["6 (default)"])[0])
print("period      :", q.get("period", ["30 (default)"])[0])
print("secret b32  :", secret, f"({len(secret)} chars = {len(secret)*5} bits)")
print("secret raw  :", raw.hex(), f"({len(raw)} bytes = {len(raw)*8} bits)")
