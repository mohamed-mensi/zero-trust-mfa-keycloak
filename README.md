# Lab 2: Identity and MFA with Keycloak

Keycloak 26.5.6 + PostgreSQL in Docker: TOTP, WebAuthn (passkeys), OIDC/JWT analysis and IP-based adaptive MFA, with a cryptographic analysis of each mechanism.

- `report/` : LaTeX source and PDF of the lab report
- `scripts/` : `totp.py`, `parse_otpauth.py`, `webauthn_tool.py`, `jwt_tool.py`, `pkce.py`, `a67_numbers.py`
- `docker/` : compose file (copy `.env.example` to `.env` and set the passwords)

All secrets in this repository are throwaway lab values for a local environment.