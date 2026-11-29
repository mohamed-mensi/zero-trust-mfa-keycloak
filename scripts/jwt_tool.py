import sys, json, base64, urllib.request
import jwt                                           # PyJWT
from jwt import PyJWKClient
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def decode(token):
    h, p, _ = token.split(".")
    print("HEADER :", json.dumps(json.loads(b64d(h)), indent=2))
    print("PAYLOAD:", json.dumps(json.loads(b64d(p)), indent=2))

def verify(token, jwks_url):
    key = PyJWKClient(jwks_url).get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, key, algorithms=["RS256"],        # algorithm PINNED
                        options={"verify_aud": False})
    print("PyJWT: signature valid, alg pinned to RS256, iss =", claims["iss"])
    # manual RSASSA-PKCS1-v1_5 / SHA-256 check from the raw JWKS
    h, p, s = token.split(".")
    kid = json.loads(b64d(h))["kid"]
    jwks = json.load(urllib.request.urlopen(jwks_url))
    jwk = next(k for k in jwks["keys"] if k["kid"] == kid)
    pub = rsa.RSAPublicNumbers(int.from_bytes(b64d(jwk["e"]), "big"),
                               int.from_bytes(b64d(jwk["n"]), "big")).public_key()
    pub.verify(b64d(s), f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    print("manual RS256 verification: OK")

if __name__ == "__main__":
    if sys.argv[1] == "decode":
        decode(sys.argv[2])
    else:                                            # verify <token> <jwks_url>
        verify(sys.argv[2], sys.argv[3])
