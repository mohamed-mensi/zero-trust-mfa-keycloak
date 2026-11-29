import os, base64, hashlib
verifier = base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
print("code_verifier :", verifier)
print("code_challenge:", challenge, "(method S256)")
