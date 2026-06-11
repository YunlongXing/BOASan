from boasan.exact_replay_candidates import build_exact_replay_expansion_plan, write_exact_replay_expansion_plan


def test_build_exact_replay_expansion_plan_has_claim_safe_candidates():
    plan = build_exact_replay_expansion_plan()

    assert plan["verified_unique_cve_count"] >= 5
    assert plan["candidate_unique_cve_count"] >= 5
    assert plan["projected_unique_cve_count"] >= 10
    assert all(candidate["verified"] is False for candidate in plan["candidates"])
    assert "not exact replay evidence" in plan["claim_discipline"]


def test_write_exact_replay_expansion_plan(tmp_path):
    plan = write_exact_replay_expansion_plan(tmp_path)

    assert (tmp_path / "exact_replay_expansion_candidates.json").exists()
    assert (tmp_path / "exact_replay_expansion_candidates.md").exists()
    assert plan["candidate_unique_cve_count"] == len(plan["candidates"])
