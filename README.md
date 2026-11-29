# Zero Trust MFA with Keycloak

TOTP, WebAuthn (passkeys), OIDC/JWT and IP-based adaptive MFA on a self-hosted Keycloak, with a hands-on cryptographic analysis of each mechanism: every claim in the report is backed by a command output, a decoded artifact, a network capture or a screenshot from the experiments.

> **Scope.** This is an academic, local-only environment (course *Cryptographic Algorithms and Protocols*, Sup'Com, M2 Operational Cybersecurity). Keycloak runs in `start-dev` over plain HTTP. Do not expose it to a network you do not control. Every secret that appears in this repository is a throwaway value from a deleted lab database.

## What is in this repository

```
.
├── report/        LaTeX source (main.tex), compiled PDF and the figures/ folder
├── scripts/       Python tools written for the analysis (see below)
├── docker/        docker-compose.yml and .env.example
└── README.md
```

| Script | Purpose |
|---|---|
| `parse_otpauth.py` | Decode an `otpauth://` provisioning URI (secret, algorithm, digits, period, key size) |
| `totp.py` | HOTP/TOTP implemented from scratch, RFC test vectors, live codes for chosen windows |
| `webauthn_tool.py` | Decode a WebAuthn registration (clientDataJSON, attestation object, COSE key) and verify an assertion signature |
| `jwt_tool.py` | Decode a JWT, verify it against a JWKS with the algorithm pinned, and check RS256 manually |
| `pkce.py` | Generate a PKCE `code_verifier` / `code_challenge` (S256) |
| `a67_numbers.py` | Reproduce the probabilities and entropy figures used in the TOTP analysis |
| `fwdtest.py` | Log in with a chosen `X-Forwarded-For` header and report whether an OTP is requested |
| `c3.sh`            | Verify an ID token against the realm JWKS, show a tampered-payload rejection, then check the signature with OpenSSL (expects `tokens.json` in the working directory; it is git-ignored) |

## The setup

- Keycloak 26.5.6 and PostgreSQL 16 in Docker, on an Ubuntu Server 22.04 VM (VirtualBox: one NAT adapter and one host-only adapter).
- Realm `zta-lab`, confidential client `api-bancaire`, test user `agent.banque`.
- The two adapters give two source addresses to Keycloak without any configuration change: a browser on the host-only address is seen as "internal" (inside `192.168.0.0/16`), while one using the NAT port forward on `localhost` is seen as "external" (`10.0.2.2`).
- Passkeys were captured with the DevTools virtual authenticator in Microsoft Edge (not with hardware).

## Quick start

```bash
cd docker
cp .env.example .env        # then set DB_PASSWORD and ADMIN_PASSWORD
docker compose up -d
curl http://localhost:9000/health/ready     # {"status":"UP"} when ready
```

Admin console: `http://localhost:8080` (user `admin`, password = `ADMIN_PASSWORD`).

The realm is not exported in this repository, so recreate it by hand:

1. Create the realm `zta-lab` and the user `agent.banque` (non-temporary password).
2. Create the confidential client `api-bancaire` with redirect URI `http://localhost:10000/*`. Nothing needs to listen there: the authorization code is read from the failed redirect.
3. Authentication, Policies: OTP policy (time-based, SHA-256, 6 digits, 30 s, look-around window 1) and the Webauthn Passwordless policy. Enable the *Configure OTP* and *Webauthn Register Passwordless* required actions.
4. For the adaptive flow, the IP-condition authenticator by Evosec (release `26.4.0_0`, asset `keycloak-ipaddress-authenticator-26.4.0_0-jar-with-dependencies.jar`) was placed in `docker/providers/` (the compose file mounts that folder). The JAR is third-party and is not included; see `docker/providers/README.md` for how to fetch and verify it. It was built for Keycloak 26.4 and loaded fine on 26.5.6 in this lab, but the release states no compatibility with 26.5.

Do not run `docker compose down -v` unless you want to delete the database.

For the scripts: `pip install cbor2 cryptography pyjwt`; the shell commands in the report also use `jq`, `zbarimg` (package `zbar-tools`) and `openssl`.

## Examples

```bash
# TOTP: self-test against RFC 4226 / 6238, then live codes (secret, algo, digits, period, windows)
python3 scripts/totp.py selftest
python3 scripts/totp.py <BASE32_SECRET> sha256 6 30

# Read what a QR code really contains
zbarimg --raw qr.png | xargs -0 python3 scripts/parse_otpauth.py

# Decode and verify a token against the realm keys
python3 scripts/jwt_tool.py decode "$ID_TOKEN"
python3 scripts/jwt_tool.py verify "$ID_TOKEN" http://localhost:8080/realms/zta-lab/protocol/openid-connect/certs
```

## What was found

All values below were observed in this environment (details, commands and screenshots in the report).

| Area | Observation |
|---|---|
| **TOTP** | The code is `HMAC(secret, floor(t/30))` truncated to 6 digits; the script reproduces the authenticator app's codes. Keycloak accepts `2W+1` windows (3 at W=1), so a random guess succeeds with p = 3·10⁻⁶. A code reused inside its window was rejected. Changing the OTP policy did not affect an existing credential: algorithm, digits and period are fixed at enrolment. |
| **Secret handling** | The shared key is 160 bits long, but its 20 bytes are alphanumeric ASCII (about 119 bits of entropy if uniform over 62 symbols). The seed is stored in clear in the Keycloak database. |
| **Rate limiting** | With brute-force detection disabled, 69 wrong codes were evaluated in about three minutes with no lockout. With it enabled (5 failures), the account was locked and further attempts were refused with `user_temporarily_disabled`; the login page showed no lock message. |
| **WebAuthn** | Registration decoded: type `webauthn.create`, origin `http://localhost:8080`, `rpIdHash` = SHA-256("localhost"), flags `0x45` (UP, UV, AT), ES256 key, attestation `none`. A login assertion was verified both with Python and with OpenSSL. WebAuthn needs a secure context, and a passkey bound to one host was not usable from another. |
| **OIDC / JWT** | RS256 tokens verified against the realm JWKS with the algorithm pinned; a tampered payload and an expired token were rejected. Access and ID tokens live 300 s, the refresh token 1800 s. With refresh-token rotation off, a refresh token could be redeemed twice; with it on, reuse was refused and the session ended. |
| **Authentication claims** | In every token collected, `acr` was `1` and no `amr` claim was present, so the tokens do not tell a resource server how strongly the user authenticated. |
| **Adaptive MFA** | Policy: OTP required when the source is outside `192.168.0.0/16` and the user has a factor. Boundary tests: no OTP for `192.168.0.1` and `192.168.255.255`; OTP for `192.169.0.0` and `10.0.2.2`. |
| **Bypasses reproduced** | A forged `X-Forwarded-For` with the forwarded-header option on; a relay that collapses external clients into the trusted range; a user with no enrolled factor. A role-based extension (`admin-banque` always gets MFA) prompted twice from the external path. |

## Screenshots

### Adaptive MFA: one user, two network paths

| Internal (host-only network): password only | External (NAT path): OTP requested |
|---|---|
| <img src="report/figures/adaptive-internal.png" width="420" alt="Login from the trusted network without an OTP prompt"> | <img src="report/figures/adaptive-external.png" width="420" alt="Login from outside the trusted range with an OTP prompt"> |

### Authentication flows

| Adaptive flow | Extended with the role-based branch |
|---|---|
| <img src="report/figures/flow-tree.png" width="420" alt="Adaptive authentication flow"> | <img src="report/figures/d5-flow-tree.png" width="420" alt="Flow extended with the privileged-mfa sub-flow"> |

### Evidence from the experiments

| Brute-force lockout (server log) | Token verification |
|---|---|
| <img src="report/figures/a8-lockout-timeline.png" width="420" alt="Five failed codes followed by user_temporarily_disabled"> | <img src="report/figures/c3-verify.png" width="420" alt="JWT signature verification, tampered token and OpenSSL check"> |

<img src="report/figures/c5-rotation-test.png" width="520" alt="Refresh token reuse refused when rotation is enabled">

Refresh-token reuse with rotation on: the first redemption works, the reuse is refused and the session ends.

## The report

`report/main.pdf` is the compiled document; `report/main.tex` is the source (compile twice with `pdflatex` so references resolve). It contains the guided labs (Keycloak deployment, TOTP and WebAuthn, adaptive flow), the assessment Parts A to E (TOTP, WebAuthn, OIDC/JWT, adaptive MFA policy, and a comparison of TOTP, WebAuthn, push and SMS with a banking recommendation), the scripts and the evidence references.

## Limitations

- `start-dev` mode over HTTP, single node, local VM.
- Network location simulated with NAT, a host relay and a forwarded header.
- Passkeys tested with a virtual authenticator, so values such as the sign counter and AAGUID are those of that authenticator, not of real hardware.
- Push and SMS were compared analytically, not tested.

## Author

Mohamed Mensi, Sup'Com (M2 Cyber Sécurité Opérationnelle).
