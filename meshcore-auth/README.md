# meshcore-auth

EMQX HTTP authenticator for MeshCore observers using token auth (the same scheme as
LetsMesh and meshcoretomqtt's `USE_AUTH_TOKEN`). No accounts: each observer signs its own
token with its node key.

```mermaid
flowchart LR
  O["MeshCore observer<br/>user: v1_PUBKEY<br/>pass: signed token"] -->|"MQTT over TLS<br/>8883 / wss"| C["Caddy L4<br/>TLS"]
  C --> E["EMQX"]
  E -->|"v1_ login: verify token"| A["meshcore-auth<br/>(internal only)"]
  A -->|"allow: meshcore/+/PUBKEY/#<br/>deny: everything else"| E
  M["Meshtastic clients"] -->|"existing logins<br/>(unchanged)"| E
  E -->|"subscribe meshcore/#"| S["CoreScope<br/>user: corescope"]
```

| | |
|---|---|
| Username | `v1_<PUBKEY>`: the node's Ed25519 public key, 64 hex characters |
| Password | `base64url(header).base64url(payload).hex(signature)`, header `{"alg":"Ed25519","typ":"JWT"}`, payload `{"publicKey","iat","exp","aud"}` |
| Accepted if | `publicKey` = username key, signature valid for that key, not expired, `aud` = `AUTH_EXPECTED_AUDIENCE` |
| Granted ACL | `allow all meshcore/+/<PUBKEY>/#` (upper and lower case), `deny all #` |
| Not `v1_…` | returns `ignore`, so the other authenticators (Meshtastic) are unaffected |
| Malformed `v1_…` | `deny`: the `v1_` prefix is reserved for MeshCore, so no other backend can log one in |
| Service down | EMQX treats it as `ignore`: MeshCore logins fail, nothing else changes |

Deploy: `docker-compose.yml` service, or the Podman Quadlet [`meshcore-auth.container`](meshcore-auth.container).

Env: `AUTH_EXPECTED_AUDIENCE` (required, non-empty; startup fails otherwise), `PORT` (default 8080),
`CLOCK_SKEW_S` (default 300), `MAX_INFLIGHT` (default 64 concurrent checks; extra requests get 503,
which EMQX treats as ignore, so MeshCore logins fail closed). Request bodies over 8 KiB are refused.

Tests: `python3 -m unittest -v test_verifier` (needs `cryptography`).
Health: `GET /healthz`. No outbound network needed; reachable only from EMQX.

## Observer settings (meshcoretomqtt)
```
MCTOMQTT_MQTT3_ENABLED=true
MCTOMQTT_MQTT3_SERVER=mqtt.areyoumeshingwith.us
MCTOMQTT_MQTT3_PORT=8883
MCTOMQTT_MQTT3_TRANSPORT=tcp
MCTOMQTT_MQTT3_USE_TLS=true
MCTOMQTT_MQTT3_USE_AUTH_TOKEN=true
MCTOMQTT_MQTT3_TOKEN_AUDIENCE=mqtt.areyoumeshingwith.us
```
Topics: `meshcore/{IATA}/{PUBKEY}/packets` and `/status` (meshcoretomqtt defaults).

## Notes
- Use TLS (8883 or wss) for observers: a token without `exp` stays valid, so a captured one could be replayed under that node's key.
- Client IDs are chosen by observers and not tied to the key, so a client can take over another session's client ID (true for any logged-in MQTT user). Optional hardening: deny `v1_` logins whose client ID looks like a Meshtastic one.
