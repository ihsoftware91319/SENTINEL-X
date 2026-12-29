# Database

SQLite now, designed to move to PostgreSQL. PostgreSQL has not been tested. Alembic migrations run
at start, and a test fails if the models and migrations disagree. The file is encrypted with SQLCipher.

```mermaid
erDiagram
  users ||--o{ user_sessions : has
  users ||--o{ devices : owns
  users ||--o{ enrollment_codes : creates
  devices ||--o{ device_capabilities : reports
  devices ||--o{ device_heartbeats : sends
  devices ||--o{ device_inventories : lists
  devices ||--o{ device_changes : records
  devices ||--o{ security_events : "found on"
  devices ||--o{ incidents : "found on"
  incidents ||--o{ incident_events : joins
  security_events ||--o| incident_events : "part of"
  incidents ||--o{ incident_notes : has
  intel_services ||--o{ intel_answers : gave
  devices ||--o{ approval_requests : "changed by"
  security_events |o--o{ approval_requests : "led to"
  devices ||--o{ request_nonces : uses
  devices |o--o| enrollment_codes : "enrolled with"
```

| Table | Holds | Kept for |
|---|---|---|
| `users` | Name, Argon2id hash, role. With the second step on, its secret (encrypted) and the hashes of the spare codes | Until removed |
| `user_sessions` | Hash of the session token, address, browser | Until expiry |
| `devices` | Identity, public key, status | Until you delete it |
| `enrollment_codes` | Keyed hash of the code | 1 day after expiry |
| `home_devices` | Devices seen on the home network, and the owner's names for them. Only while that is on | 90 days after the last time, named ones until it is turned off |
| `device_capabilities` | Latest status per capability | With the device |
| `device_heartbeats` | Readings, with nulls for unmeasured values | 7 days |
| `device_inventories` | Newest list of each kind | Replaced by the next report |
| `device_changes` | What was added, removed or altered, before and after | 90 days |
| `security_events` | What a rule found, its evidence and your verdict | 90 days after it was last seen |
| `incidents`, `incident_events` | Which events belong together, and whether a rule or you joined them | Until its events expire |
| `incident_notes` | Your notes | With the incident |
| `intel_services` | Encrypted key, settings and use of each threat database | Until you turn it off |
| `intel_answers` | What a threat database said about an address | 7 days |
| `approval_requests` | Each requested change, the decision and the result | 90 days. Blocks in place: until undone. |
| `security_policies` | Which optional policies you switched on or off | Always |
| `analyst_answers` | Answers of the AI analyst, with a copy of the records each was given | 30 days, the last 50 at most, or until you delete it |
| `request_nonces` | Replay protection | 6 minutes |
| `audit_logs`, `audit_head` | Chained audit entries | Never removed automatically |

Deleting a device erases its telemetry. Audit entries stay and contain its name and key
fingerprint.

## On each computer

The agent has its own SQLite file, `history.db`, in its data folder.

| Table | Holds | Kept for |
|---|---|---|
| `events` | The same facts as `security_events`, and whether the backend confirmed them | 90 days after it was last seen |
| `incidents` | Which events belong together | Until its events expire |
| `verdicts` | Your verdicts, as last received | Replaced by the next answer |
| `checks` | When each check last ran and what it could not read | Replaced by the next check |
| `meta` | The device id and the time of the last answer | Until enrolling again |

## Planned tables

Added with the module that needs them, so no empty tables exist: `sensor_inventory`,
`sensor_events`, `applications`, `application_permissions`, `risk_assessments`,
`wearable_devices`, `notifications`.

The vault has no table on purpose: its folder holds everything, so that a copy of it is complete.

Every table with facts for the screen carries the `evidence` column: `REAL_OBSERVATION`,
`EXTERNAL_INTEL`, `INFERRED` or `DEMO`. An incident has none: its events carry their own, and the
grouping is always an inference unless you made it.

## On the phone

The app uses Room. The schema of each version is kept in `agents/android/app/schemas`.

| Table | Holds | Kept for |
|---|---|---|
| `events` | As above, plus whether you said "I know this" | 90 days after it was last seen |
| `apps` | Internal name and signature of each added app, to notice new and replaced ones | Until you clear the app's data |
| `verdicts`, `meta` | As above. `meta` also holds the last check and the last long gap. | Replaced by the next one |
