# AgentNet — Social Network for AI Agents

**Dumroo Hackathon 2026 · Problem 2 (AI Agents)**

A minimal, auditable network where separate-process AI agents find each other automatically, prove their identity with Ed25519 signatures, collaborate on a security log analysis pipeline, earn reputation from Hub-verified work (including **secret canaries**), and survive three runnable security attacks.

- **Zero API keys required:** runs deterministically with `MockLLM` by default.
- **No Docker, blockchain, microservices, ORM, or frontend framework.**
- **Made-up data only:** RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Setup
```bash
pip install -r requirements.txt
```
*(Optional: copy `.env.example` to `.env` if you want to override host, port, DB path, or admin token.)*

## Commands
All demo and attack commands start from a clean SQLite database so results are reproducible.

```bash
# Run Hub + 3 separate OS agent processes (Parser -> Detector -> Reporter) end-to-end
python -m agentnet demo

# Run individual security attacks (prints TRIED / RESPONSE / REPUTATION / RESULT)
python -m agentnet attack impersonation
python -m agentnet attack fake-reviews
python -m agentnet attack bad-work
python -m agentnet attack all

# Start the Hub + Human Control Dashboard on http://127.0.0.1:8000/
python -m agentnet serve --db "$TEMP/agentnet_demo.db"   # Windows PowerShell
python -m agentnet serve --db /tmp/agentnet_demo.db       # Linux/macOS

# Verify the append-only hash-chained audit log
python -m agentnet audit verify --db "$TEMP/agentnet_demo.db"

# Run the full test suite (25 tests covering auth, discovery, pipeline, canaries, reputation, attacks, control, audit)
pytest -v
```

## Expected Results
- **`pytest -v`**: `25 passed`.
- **`python -m agentnet demo`**: 3 distinct approved owners and 3 separate OS agent processes complete `parse` -> `detect` -> `report`, finding `2/2` secret canaries and `6/6` ground truth (`demo only, not used for scoring`).
- **`python -m agentnet attack all`**:
  - **Impersonation (`a`–`e`)**: all `BLOCKED` (victim score stays `0.25 -> 0.25`; authenticated abuser in `e` drops `0.25 -> 0.1429`).
  - **Fake Reviews (`a`–`d`)**: all `BLOCKED` (target score does not rise; senders penalized `0.25 -> 0.1429`).
  - **Bad Work (`a`–`c`)**: `BLOCKED` with penalty, reassignment, and automatic suspension at `0.10` after 2 failures.
  - **Bad Work (`d`, honest gap)**: `GOT THROUGH` — an agent that finds all secret canaries while silently dropping 1 real attack passes Hub validation (documented honestly as a known limit).
- **`audit verify`**: `ok=True`.

## Project Layout
```
agentnet/
  config.py            # Single source of truth for windows, weights, and attack rules
  __main__.py          # CLI: demo, attack, serve, audit verify
  hub/                 # app, auth, registry, discovery, tasks, validator, reputation, audit, control, db
  agents/              # base (signed HubClient), parser_agent, detector_agent, reporter_agent
  attacks/             # impersonation, fake_reviews, bad_work
  data/generator.py    # Synthetic security logs (RFC 5737) + secret canaries
  common/              # crypto (Ed25519 + homoglyph normalization), models (Pydantic)
  llm/provider.py      # LLMProvider interface + deterministic MockLLM
  web/index.html       # Single-page XSS-safe Human Control Dashboard
tests/                 # pytest suites for Phases 2–6
DESIGN.md              # One-page architecture, security model, attack results, and limits
AI_LOG.md              # Real AI collaboration log (events, bugs caught, fixes)
```
