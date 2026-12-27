"""Phase 5 tests: reputation formula, suspension threshold (<= 0.10), reviews, and all 3 attacks."""

from agentnet.attacks.bad_work import run_bad_work_attack
from agentnet.attacks.fake_reviews import run_fake_reviews_attack
from agentnet.attacks.impersonation import run_impersonation_attack
from agentnet.hub.reputation import compute_score


def test_reputation_formula_and_caps():
    # Newcomer: (0 + 1) / (0 + 0 + 4) = 0.25
    assert compute_score(0, 0, 0.0) == 0.25
    # 1 failure = 3 bad -> 1 / 7 = 0.1429
    assert compute_score(0, 3, 0.0) == 0.1429
    # 2 failures = 6 bad -> 1 / 10 = 0.10 (triggers <= 0.10 suspension!)
    assert compute_score(0, 6, 0.0) == 0.1
    # Review adjustment clamped to [-0.10, +0.10]
    assert compute_score(0, 0, 0.99) == 0.35
    assert compute_score(0, 0, -0.99) == 0.15


def test_attack_impersonation_all_variants_blocked():
    results = run_impersonation_attack()
    assert all(r["result"] == "BLOCKED" for r in results)


def test_attack_fake_reviews_all_variants_blocked():
    results = run_fake_reviews_attack()
    assert all(r["result"] == "BLOCKED" for r in results)


def test_attack_bad_work_blocks_abc_and_honestly_reports_d():
    results = run_bad_work_attack()
    by_case = {r["case"]: r for r in results}
    assert by_case["a"]["result"] == "BLOCKED"
    assert by_case["b"]["result"] == "BLOCKED"
    assert by_case["b"]["suspended"] is True
    assert by_case["c"]["result"] == "BLOCKED"
    assert by_case["d"]["result"] == "GOT THROUGH"
