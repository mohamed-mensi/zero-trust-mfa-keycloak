import sys, io, json, base64, struct, hashlib
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

def b64(s: str) -> bytes:                       # tolerant base64 / base64url
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))

def parse_auth_data(ad: bytes):
    flags = ad[32]
    out = {"rpIdHash": ad[:32].hex(), "flags": hex(flags),
           "UP": bool(flags & 1), "UV": bool(flags & 4), "BE": bool(flags & 8),
           "BS": bool(flags & 16), "AT": bool(flags & 64), "ED": bool(flags & 128),
           "signCount": struct.unpack(">I", ad[33:37])[0]}
    cose = None
    if flags & 0x40:
        rest = ad[37:]
        out["AAGUID"] = rest[:16].hex()
        n = struct.unpack(">H", rest[16:18])[0]
        out["credentialId"] = rest[18:18 + n].hex()
        fp = io.BytesIO(rest[18 + n:])
        cose = cbor2.CBORDecoder(fp).decode()   # leaves extensions (if any) unread
        out["COSE"] = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in cose.items()}
    return out, cose

def cose_to_pub(cose):
    assert cose[1] == 2 and cose[3] == -7 and cose[-1] == 1, "only ES256/P-256 handled here"
    x, y = int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "reg":                           # reg <clientDataJSON> <attestationObject>
        cdj = b64(sys.argv[2])
        print("clientDataJSON:", json.dumps(json.loads(cdj), indent=2))
        ao = cbor2.loads(b64(sys.argv[3]))
        print("fmt:", ao["fmt"], " attStmt:", ao["attStmt"])
        info, cose = parse_auth_data(ao["authData"])
        print(json.dumps(info, indent=2))
        pem = cose_to_pub(cose).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        open("credpub.pem", "wb").write(pem)
        print("public key written to credpub.pem")
    elif mode == "auth":                        # auth <pem> <authData> <clientDataJSON> <signature>
        pub = load_pem_public_key(open(sys.argv[2], "rb").read())
        ad, cdj, sig = b64(sys.argv[3]), b64(sys.argv[4]), b64(sys.argv[5])
        print(json.dumps(parse_auth_data(ad)[0], indent=2))
        print("clientDataJSON:", cdj.decode())
        signed = ad + hashlib.sha256(cdj).digest()
        pub.verify(sig, signed, ec.ECDSA(hashes.SHA256()))   # raises InvalidSignature
        print("signature: VERIFIED")
