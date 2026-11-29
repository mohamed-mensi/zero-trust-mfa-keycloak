import sys, hmac, hashlib, struct, time, base64

ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}

def hotp(key: bytes, counter: int, digits: int = 6, algo: str = "sha256") -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), ALGOS[algo]).digest()
    off = mac[-1] & 0x0F                                  # offset extraction
    p = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF   # 4 bytes + MSB mask
    return str(p % 10 ** digits).zfill(digits)

def totp(key: bytes, t=None, period=30, digits=6, algo="sha256") -> str:
    t = time.time() if t is None else t
    return hotp(key, int(t // period), digits, algo)      # C = floor((T - T0) / X)

def verify(key, code, window=1, period=30, digits=6, algo="sha256", t=None):
    t = time.time() if t is None else t
    c = int(t // period)
    return [c + d for d in range(-window, window + 1)
            if hmac.compare_digest(hotp(key, c + d, digits, algo), code)]

def selftest():
    k = b"12345678901234567890"
    assert hotp(k, 0, 6, "sha1") == "755224"              # RFC 4226 Appendix D
    k256 = b"12345678901234567890123456789012"
    assert totp(k256, 59, 30, 8, "sha256") == "46119246"  # RFC 6238 Appendix B
    print("self-test OK")

if __name__ == "__main__":
    if sys.argv[1] == "selftest":
        selftest()
    else:
        secret = sys.argv[1].upper()
        algo = sys.argv[2] if len(sys.argv) > 2 else "sha256"
        digits = int(sys.argv[3]) if len(sys.argv) > 3 else 6
        period = int(sys.argv[4]) if len(sys.argv) > 4 else 30
        span = int(sys.argv[5]) if len(sys.argv) > 5 else 1
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        now = time.time()
        for i in range(-span, max(span + 1, 3) + 1):                            # previous, current, next windows
            t = now + period * i
            print(time.strftime("%H:%M:%S", time.gmtime(t)), "i=%+d" % i, "C =", int(t // period),
                  "code =", totp(key, t, period, digits, algo))
