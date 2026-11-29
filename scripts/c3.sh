export KC=http://localhost:8080/realms/zta-lab
J=$KC/protocol/openid-connect/certs
echo "=== 1. verify (PyJWT pinned RS256, then manual RS256) ==="
python3 jwt_tool.py verify "$(jq -r .id_token tokens.json)" $J
echo "=== 2. tampered payload ==="
python3 - <<'PY'
import json, base64
from jwt_tool import b64d, verify
t = json.load(open("tokens.json"))["id_token"]
h, p, s = t.split(".")
c = json.loads(b64d(p)); c["preferred_username"] = "agent.admin"
p2 = base64.urlsafe_b64encode(json.dumps(c, separators=(",", ":")).encode()).rstrip(b"=").decode()
try:
    verify(f"{h}.{p2}.{s}", "http://localhost:8080/realms/zta-lab/protocol/openid-connect/certs")
except Exception as e:
    print(type(e).__name__, e)
PY
echo "=== 3. OpenSSL ==="
python3 - <<'PY'
import json, base64, urllib.request
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
b = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
t = json.load(open("tokens.json"))["id_token"]; h, p, s = t.split(".")
kid = json.loads(b(h))["kid"]
jwks = json.load(urllib.request.urlopen("http://localhost:8080/realms/zta-lab/protocol/openid-connect/certs"))
k = next(k for k in jwks["keys"] if k["kid"] == kid)
pub = rsa.RSAPublicNumbers(int.from_bytes(b(k["e"]), "big"), int.from_bytes(b(k["n"]), "big")).public_key()
open("pub.pem", "wb").write(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
open("sig.bin", "wb").write(b(s)); open("signing-input.txt", "w").write(f"{h}.{p}")
PY
openssl dgst -sha256 -verify pub.pem -signature sig.bin signing-input.txt
