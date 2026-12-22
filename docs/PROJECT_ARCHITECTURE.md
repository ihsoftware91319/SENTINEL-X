# Architecture

Solid boxes exist. Dashed boxes are planned.

```mermaid
flowchart LR
  subgraph PC[Your computer]
    B[FastAPI backend] --- DB[(SQLite)]
    D[Dashboard, static files] -. served by .- B
    O[Ollama]:::plan
    E[Detection, risk and policy engines]:::plan
  end
  Browser -- HTTPS or loopback, session cookie --> B
  B -- WebSocket: what changed --> Browser
  W[Windows / Linux agent] -- signed requests --> B
  A[Android app] -- signed requests --> B
  Q[Wearable adapter]:::plan --- A
  E --- B
  O --- E
  T[Threat intelligence]:::plan --- E
  classDef plan stroke-dasharray: 5 5
```

## Decisions

| Decision | Reason |
|---|---|
| Dashboard is a static export served by the backend | One process and one origin on a 16 GB laptop. No CORS. |
| Agents push, the backend never connects to a device | No listening port on devices. Works behind NAT. |
| Device keys are ECDSA P-256 | Supported by hardware keystores on every Android version targeted, unlike Ed25519 |
| Every agent request is signed, as well as using TLS | Identity does not depend on a shared secret, and a revoked key stops at once |
| Capability and build state are separate facts | "Your laptop can do this" and "we have built this" must never be confused |
| Phones show the certificate fingerprint and you confirm it | Safer than ignoring warnings and simpler than installing a certificate on the phone |
| Phones are expected every 15 minutes, computers every 30 seconds | The shortest background period Android allows |
| Missing readings are null | Zero would be a false measurement |
| No overall security score yet | With no detection engine, any number would be invented |
| The WebSocket carries topics, not data | Every read goes through the same authorised endpoints |
| SQLite writers take the lock at the start | A read upgraded to a write can fail regardless of timeout |

## Enrollment and reporting

```mermaid
sequenceDiagram
  actor Owner
  participant D as Dashboard
  participant B as Backend
  participant A as Agent
  Owner->>D: Enroll a device
  D->>B: Create code
  B-->>D: One-time code, 10 minutes
  Owner->>A: enroll --code
  A->>A: Generate key pair
  A->>B: Public key + code, signed with the new key
  B->>B: Check code, check signature, audit
  B-->>A: Device id
  loop every 30 s
    A->>B: Signed heartbeat
    B-->>D: "devices" changed
  end
```

## Device adapter contract

Any agent, in any language, must:

1. Generate a P-256 key on the device and never export it.
2. Sign `SENTINELX-V1 \n device id \n METHOD \n path \n unix time \n nonce \n sha256(body)` with
   ECDSA-SHA256, DER encoded, sent as base64. The device id is `enroll` during enrollment.
3. Report each capability with one of the eight statuses and a plain explanation. A check that
   could not run is `NOT_TESTED`, never `AVAILABLE`.
4. Send `null` for anything it cannot measure.
5. Stop when told `device_revoked`.

`backend/tests/test_agent_contract.py` runs the real agent against the real backend.

## Planned boundaries

- **Engines** are backend modules that read stored events and write findings. They have no network
  or shell access.
- **Policy** decides actions using fixed rules. Conditional actions need a policy you turned on.
  Critical actions always need your approval.
- **The AI analyst** receives selected records and returns text. It has no route to any action.
- **Wearables** implement `connected`, `battery` and `notify`, each with a capability status. Owner
  presence reads that interface, never a brand.
