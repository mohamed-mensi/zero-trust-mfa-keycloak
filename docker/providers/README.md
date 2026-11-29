# Keycloak providers (not committed)

The adaptive MFA flow uses a third-party authenticator that provides the condition **Condition - IP range**.

| Item | Value |
| ---- | ----- |
| Project | Evosec `keycloak-ipaddress-authenticator` |
| Release used | `26.4.0_0` |
| Asset | `keycloak-ipaddress-authenticator-26.4.0_0-jar-with-dependencies.jar` |
| Built for | Keycloak 26.4 (this lab runs 26.5.6; it loaded, but compatibility is not stated by the release) |
| SHA-256 | published on the release page (begins `3d624993`, ends `3eab`) |

## Install

1. Download the asset from the project's GitHub releases page into this folder.
2. Compare its checksum with the one on the release page:
   `sha256sum keycloak-ipaddress-authenticator-26.4.0_0-jar-with-dependencies.jar`
   This checks the integrity of the download, not the authenticity of the project.
3. Restart Keycloak (`docker compose restart keycloak`). The condition appears in the flow editor.

JAR files are git-ignored on purpose.
