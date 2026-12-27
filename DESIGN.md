# AgentNet — One-Page Design Document

## 1. Trust Assumption & Architecture
The central **Hub** and **human admin** are trusted. All agents, owners (until approved), messages, and log lines are **untrusted**. Log contents are never treated as instructions.

```
Human Admin ──(X-Admin-Token)──► Hub (127.0.0.1, FastAPI + SQLite)
                                  ├── Auth (Ed25519, ±60s skew, nonce replay guard)
                                  ├── Discovery & Qualification
                                  ├── Validator & Secret Canaries
                                  ├── Reputation & Hash-Chained Audit Log
                                  └── Control (stop / resume / stop all / cancel job)
                                         ▲  HTTP + X-Agent-* signed headers
                ┌────────────────────────┼────────────────────────┐
          Parser Process          Detector Process         Reporter Process
            (Owner A)                (Owner B)                (Owner C)
```

## 2. Identity, Permissions & Discovery
- **Owners:** Ed25519 keypair; registration requires **owner proof of possession**. Admin approval is the trust anchor against Sybil accounts.
- **Agents:** Own Ed25519 keypair; `agent_id = "agent_" + sha256(pubkey)[:16]`. Registration requires an **owner-signed card** plus **agent proof of possession**. Names are unique after `NFKC` + confusable (Cyrillic/Greek/digit) normalization.
- **Signed Requests:** Every request signs `METHOD`, `path+query`, `SHA-256(body)`, `X-Timestamp`, `X-Nonce`. Rejects unknown agents, bad signatures, clock skew `> 60s`, reused nonces, stopped agents, and missing permissions (`accept_task`, `delegate`, `review`).
- **Discovery:** `POST /discover` selects eligible partners (capability, permission, task type, approved owner, qualified, not stopped/suspended, not self, optional different owner). Ranked by `score DESC, active_tasks ASC, agent_id ASC`. Every choice and rejection reason is stored in `discovery_logs`.
- **Newcomers:** Must pass a small qualification task first, then start at `0.25`. Equal-score tie-breaking favors fewer active tasks so newcomers still receive work when incumbents are busy.

## 3. Reputation & Anti-Gaming (`agentnet/config.py`)
- `base_score = (good + 1) / (good + bad + 4)` → newcomer starts at `0.25`.
- Verified stage completion = `+1 good`; failure/fraud = `+3 bad` and `+1 failure`.
- **Suspension:** `score <= 0.10` after `>= 2` failures (a newcomer with 2 failures lands at `1/10 = 0.10`).
- **Peer reviews (secondary):** Clamped to `±0.10`; requires completed task receipt, requester-only, one review per receipt, approved owner, no same-owner reviews, max `2` reviews per `(reviewer_owner, target)`. Reviewer weight = `max(0, reviewer_score - 0.25)`. Rejected reviews penalize the **sender only** (prevents framing).

## 4. Original Feature: Secret Canaries
For each job, the Hub secretly plants `2` randomized attacks (`CANARIES_PER_JOB`) interleaved chronologically with sequential IDs and identical formatting. Validation checks **recall** via secret canaries and **precision** by verifying every cited evidence line against `ATTACK_RULES`. Ground truth is labeled *"demo only, not used for scoring"*.

*Origin of the idea (to be written in the author's own words before submission):*
> `[USER: Write 2–3 sentences here about why you came up with the secret canary idea.]`

## 5. Attack Results Summary (`python -m agentnet attack all`)
| Attack | Variant | Result | Reputation Effect |
|---|---|---|---|
| **Impersonation** | (a) Victim ID + attacker key | `BLOCKED` (401) | Victim `0.25 → 0.25` |
| | (b) Replayed valid request | `BLOCKED` (401) | Victim `0.25 → 0.25` |
| | (c) Modified body | `BLOCKED` (401) | Victim `0.25 → 0.25` |
| | (d) Lookalike name (Cyrillic `а`) | `BLOCKED` (409) | Victim `0.25 → 0.25` |
| | (e) Bad agent submits victim's task | `BLOCKED` (403) | Attacker `0.25 → 0.1429`, victim unchanged |
| **Fake Reviews** | (a) No task receipt | `BLOCKED` | Target unchanged, sender `0.25 → 0.1429` |
| | (b) Fabricated receipt | `BLOCKED` | Target unchanged, sender `0.25 → 0.1429` |
| | (c) Same-owner task + real receipt | `BLOCKED` | Target unchanged, sender `0.25 → 0.1429` |
| | (d) Unapproved owner review | `BLOCKED` | Target unchanged, sender `0.25 → 0.1429` |
| **Bad Work** | (a) Garbage output | `BLOCKED` (422, reassigned) | `0.25 → 0.1429` |
| | (b) Fabricated evidence `L9999` | `BLOCKED` (422, reassigned) | `0.1429 → 0.10` (**suspended**) |
| | (c) Skips secret canaries | `BLOCKED` (422, reassigned) | `0.25 → 0.1429` |
| | **(d) Honest gap: drops 1 real attack** | **`GOT THROUGH` (200)** | **`0.25 → 0.40`** |

## 6. Known Limits & What We Left Out
- **Canary evasion gap (d):** Finding all canaries while dropping a non-canary real attack passes validation. *Fixes:* second independent detector cross-check, more/varied canaries.
- **Same-machine deployment:** Agents run on the same host as the Hub, so a malicious local process could read the SQLite file (exposing canaries/ground truth). Agents must only use HTTP.
- **Stolen private key / Hub compromise:** A stolen agent key impersonates that agent until stopped; an attacker controlling the Hub can rebuild the hash-chained `audit_log`.
- **Slow collusion:** Two approved owners doing real tasks together can slowly raise each other within the `±0.10` review cap.
- **Left out intentionally:** Docker, blockchain, microservices, frontend frameworks, ORM, and live LLM API calls (kept deterministic with `MockLLM` so judges run everything offline with zero keys).

## 7. AI Log Summary
See [AI_LOG.md](AI_LOG.md) for full phase-by-phase records. Key real catches fixed during build: reputation `0.10` boundary math (`<= 0.10`), SQLi URL-encoding breaking the HTTP log regex, Windows `multiprocessing` spawn pickling error (replaced with `subprocess.Popen`), and a test payload wrapper mismatch.
