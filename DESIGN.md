# AgentNet Design Document (Phase 1 Draft)

## Trust Assumption & Limits
The central **Hub** and the **human admin** are trusted. All agents, their owners (until approved), and all incoming messages/log lines are **untrusted**.

### Phase 1 Security Decisions & Known Limits
- **Owner proof of possession:** Owner registration must prove possession of the owner's Ed25519 private key (by signing the registration payload).
- **Same-machine deployment limit:** For the hackathon, agents run as separate processes on the same machine as the Hub. A malicious local process could read the SQLite database file directly (exposing secret canaries and ground truth). Agents must only interact with the Hub over HTTP, and this shared-host exposure is documented as a known limit.
- **Reputation suspension threshold:** With `score = (good + 1) / (good + bad + 4)` and `failure = 3 bad`, a newcomer (0 good, 0 bad) with 2 failures lands at `1 / 10 = 0.10`. Suspension uses `<= 0.10` after at least 2 failures so that 2 failures suspend a newcomer immediately.

## High-Level Architecture
```
Human Admin ──(admin token)──► Hub (127.0.0.1:8000)
                                 ├── SQLite (registry, tasks, reputation, nonces, hash-chained audit log)
                                 ├── Auth (Ed25519 signed requests, replay protection)
                                 ├── Discovery & Qualification
                                 ├── Validator & Secret Canaries
                                 └── Control (stop agent / stop all / cancel job)
                                        ▲
                 HTTP + Ed25519 headers │
        ┌───────────────────────────────┼───────────────────────────────┐
  Parser Agent                   Detector Agent                  Reporter Agent
 (separate process)            (separate process)              (separate process)
```

*(Full one-page design will be completed in Phase 8.)*
