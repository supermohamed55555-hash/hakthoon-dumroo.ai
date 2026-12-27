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

## Phase 2 — Keys, Registration, Signed Requests, Replay Protection (2026-12-27)
- **Asked:** Verify Python and git, commit Phase 1, install dependencies, update design notes (`<= 0.10`, owner PoP, same-machine SQLite limit), and build Phase 2 with all negative auth tests.
- **Produced:**
  - Located real Python 3.15.2 executable (`C:\Users\EL-YaMaMa\AppData\Local\Python\pythoncore-3.15-64\python.exe`) behind the WindowsApps alias, installed `requirements.txt` dependencies.
  - Added GitHub remote `origin` and committed Phase 1 (`a6f0443`).
  - Implemented `agentnet/common/crypto.py`, `agentnet/common/models.py`, `agentnet/hub/db.py`, `agentnet/hub/audit.py`, `agentnet/hub/registry.py`, `agentnet/hub/auth.py`, `agentnet/hub/app.py`, and `tests/test_phase2_auth.py`.
  - Ran `pytest -v`: **10 passed, 1 warning in 2.66s** (covering positive registration/signing plus negative tests for bad owner/agent PoP, lookalike names, bad signature with victim score unchanged, replayed nonce, expired timestamp, modified body, stopped agent, and missing permission).
- **Issues / Catches:**
  - `python`/`winget` in the sandbox hit WindowsApps reparse-point restrictions; running the version check and `pip install` outside the sandbox succeeded immediately, and running `pytest` directly via the real `pythoncore-3.15-64\python.exe` path works inside the sandbox.
  - Starlette emitted a deprecation warning for `TestClient` with `httpx` (`httpx2` suggested), harmless for functionality.
- **Changed / Rejected:** None; waiting for user `"next"` before Phase 3.

## Phase 3 — Profiles, Discovery, Task States, Agent Polling (2026-12-27)
- **Asked:** Move to Phase 3 and include hands-on instructions so the user can test and understand each phase.
- **Produced:**
  - Implemented `agentnet/hub/discovery.py` (eligibility checks, deterministic ranking by `score DESC, active_tasks ASC, agent_id ASC`, and full `discovery_logs` explaining why each partner was chosen and which candidates were rejected).
  - Implemented `agentnet/hub/tasks.py` (deterministic qualification challenge, task delegation, inbox polling, submission restricted strictly to the assigned agent, receipt IDs).
  - Implemented `agentnet/agents/base.py` (`HubClient` signed HTTP wrapper + owner/agent registration helpers).
  - Added Phase 3 endpoints to `agentnet/hub/app.py` and models to `agentnet/common/models.py`.
  - Added `tests/test_phase3_discovery_tasks.py`. Ran `pytest -v`: **14 passed, 1 warning in 2.58s**.
- **Issues / Catches:** None.
- **Changed / Rejected:** None; waiting for user `"next"` before Phase 4.

## Phase 4 — Generator, 3 Separate-Process Agents, Validator, Secret Canaries, `demo` (2026-12-27)
- **Asked:** Continue to Phase 4.
- **Produced:**
  - Implemented `agentnet/llm/provider.py` (`LLMProvider` + deterministic `MockLLM`), `agentnet/data/generator.py` (RFC 5737 IPs, 4 attack types from `ATTACK_RULES`, interleaved secret canaries, harmless prompt-injection noise line), `agentnet/hub/validator.py` (parse/detect/report validators), `agentnet/agents/{parser,detector,reporter}_agent.py`, job endpoints/validation in `agentnet/hub/{tasks,app}.py`, and `python -m agentnet demo` in `agentnet/__main__.py`.
  - Added `tests/test_phase4_pipeline.py`, including `test_honest_known_limit_canary_evasion_gets_through` proving in code that an agent finding all canaries while dropping a real attack passes Hub validation.
  - Verified: `pytest -v` → **18 passed, 1 warning in 2.78s**.
  - Verified: `python -m agentnet demo` → Hub + 3 separate OS agent processes completed all 3 stages, found `2/2` secret canaries and `6/6` ground truth (`demo only, not used for scoring`).
- **Issues / Catches (real bugs fixed during testing):**
  - Unencoded spaces in generated SQLi HTTP paths (`' OR 1=1 --`) broke the `\S+` path regex in `parse_single_line`, causing the SQLi canary to parse as `unknown`. Fixed by URL-encoding spaces (`%20`) in `generator.py` and matching both encoded/decoded patterns in validator and detector.
  - Windows `multiprocessing` spawn failed to pickle `_run_hub_server` from `__main__.py`. Fixed by switching to `subprocess.Popen([sys.executable, "-m", "agentnet", "_hub" | "_worker", ...])` for clean cross-platform OS processes.
  - Test helper in `test_end_to_end_pipeline_via_hub` initially sent raw stage output instead of `{"result": ...}`. Fixed test payload wrapper.
- **Changed / Rejected:** None; waiting for user `"next"` before Phase 5.

## Phase 5 — Reputation Engine & 3 Runnable Attacks (2026-12-27)
- **Asked:** Continue to Phase 5.
- **Produced:**
  - Implemented `agentnet/hub/reputation.py` (base formula `(good + 1) / (good + bad + 4)`, failure = 3 bad, review cap `±0.10`, reviewer weight `max(0, score - 0.25)`, same-owner/unapproved/missing-receipt/duplicate/owner-pair checks, sender-only penalty on rejected reviews, auto-suspension at `<= 0.10` after `>= 2` failures).
  - Integrated reputation updates and task reassignment into `agentnet/hub/tasks.py` and added `POST /reviews` and `GET /admin/reputation` to `agentnet/hub/app.py`.
  - Implemented all 3 runnable attack suites (`agentnet/attacks/impersonation.py`, `fake_reviews.py`, `bad_work.py`) and wired `python -m agentnet attack <impersonation|fake-reviews|bad-work|all>` in `agentnet/__main__.py`.
  - Added `tests/test_phase5_reputation_attacks.py`. Ran `pytest -v`: **22 passed, 1 warning in 4.29s**.
  - Ran `python -m agentnet attack all`: Impersonation a–e BLOCKED, Fake Reviews a–d BLOCKED, Bad Work a–c BLOCKED (with reassignment and suspension at `0.10`), and Bad Work (d) truthfully reported as `GOT THROUGH`.
- **Issues / Catches:** None during Phase 5 test execution.
- **Changed / Rejected:** None; waiting for user `"next"` before Phase 6.

## Phase 6 — Human Control, Dashboard, `serve`, `audit verify` (2026-12-27)
- **Asked:** Continue to Phase 6.
- **Produced:**
  - Implemented `agentnet/hub/control.py` (`stop_agent`, `resume_agent`, `stop_all_agents`, `cancel_job`, `list_owners`, `list_jobs`, `get_timeline`).
  - Built single-page plain HTML/JS dashboard `agentnet/web/index.html` with `escapeHtml()` escaping on all dynamic text (prevents stored XSS), admin token input (not hardcoded), Approve / Stop / Resume / Stop ALL / Post New Job / Cancel Job / Verify Audit Chain buttons.
  - Added Phase 6 endpoints (`GET /`, `POST /admin/stop-all`, `POST /admin/jobs/{job_id}/cancel`, `GET /admin/owners`, `GET /admin/jobs`, `GET /admin/timeline`) to `agentnet/hub/app.py`.
  - Added `python -m agentnet serve` and `python -m agentnet audit verify` to `agentnet/__main__.py`.
  - Added `tests/test_phase6_control_audit.py`. Verified: `pytest -v` → **25 passed, 1 warning in 4.29s**.
  - Verified: `python -m agentnet audit verify --db "$env:TEMP\agentnet_demo.db"` → `[Audit Verify] ok=True checked=25 message=OK`.
- **Issues / Catches:** None during Phase 6 execution.
- **Changed / Rejected:** None; waiting for user `"next"` before Phase 7/8 (hardening, README, final 1-page DESIGN.md, demo script, secret scan).

## Phases 7 & 8 — Hardening, Final Docs & Secret Scan (2026-12-27)
- **Asked:** Finish remaining phases (README, one-page DESIGN.md, secret/cleanliness check, final commit).
- **Produced:**
  - Updated `README.md` with setup, all CLI commands, expected results, and repo layout.
  - Updated `DESIGN.md` to a concise one-page design covering trust model, diagram, identity, discovery, reputation, secret canaries (with placeholder for user's own wording), attack results table, known limits, what was left out, and AI log summary.
  - Ran secret/DB/key check on tracked files and committed clean repository.
- **Issues / Catches:** None.
- **Changed / Rejected:** Left real LLM integration out per cut order so the project runs cleanly offline with zero API keys.

## Post-Phase 8 — Interactive Web Demo Upgrade (2026-12-27)
- **Asked:** Upgrade the web UI so judges and the user can visually run and understand the entire system without relying on the terminal. Also clarify whether we built an AI model.
- **Produced:**
  - Upgraded `agentnet/web/index.html` into a tabbed interactive dashboard (Overview & One-Click Live Demo, Security Attacks Lab, Human Control & Agents, Reputation & Hash-Chained Audit Log) with `escapeHtml()` escaping on all untrusted data.
  - Added `POST /admin/run-quick-demo` and `POST /admin/run-attack/{name}` to `agentnet/hub/app.py` (admin-token protected).
  - Verified all 25 tests pass (`pytest -q`) and smoke-tested both new endpoints.
- **Issues / Catches:** None.
- **Changed / Rejected:** Clarified honestly that we did not train a new AI model; we built the trust/security/coordination network for AI agents using a deterministic `MockLLM` (swappable via `LLMProvider`).
