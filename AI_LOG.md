# AI Collaboration Log

Real events only. Updated at the end of every phase.

## Phase 1 — Plan, Skeleton, DB Schema, API List (2026-12-27)
- **Asked:** Restate requirements in Egyptian Arabic, review assumptions/risks/flaws, propose DB schema and API endpoints, create project skeleton, and wait for approval.
- **Produced:** Checked the PDF (`Dumroo-Hackathon-2-AI-Agent-Network.pdf`) against the Master Prompt (no conflicts). Created `.gitignore` (before first commit), `.env.example`, `requirements.txt`, `agentnet/config.py`, and the package directory skeleton. Proposed the SQLite schema and Hub REST API endpoints.
- **Issues / Catches:**
  - `python` in the current shell only resolved to the Windows Store alias (`WindowsApps\python.exe`), not a real Python 3.11+ interpreter; flagged to the user before Phase 2.
  - Math catch in the reputation formula: with `score = (good + 1) / (good + bad + 4)` and `failure = 3 bad`, a newcomer (0 good, 0 bad) with 2 failures lands at `1 / (0 + 6 + 4) = 0.10`, which does not trigger `< 0.1` strictly (would take 3 failures to drop to `1/13 = 0.077`). Proposed checking `<= 0.1` after at least 2 failures (or clarifying whether 2 failures should suspend immediately).
- **Changed / Rejected:**
  - User confirmed suspension threshold `<= 0.10` after at least 2 failures (so a newcomer with 2 failures at `0.10` is suspended).
  - User added two design requirements: (1) owner registration must prove possession of the owner private key; (2) document the same-machine SQLite exposure limit (agents must only use HTTP).
  - User provided the GitHub repository URL (`https://github.com/supermohamed55555-hash/hakthoon-dumroo.ai.git`).
  - Verified environment: Python was not yet installed on PATH (only Windows Store aliases) and git `user.name`/`user.email` were not yet configured.
