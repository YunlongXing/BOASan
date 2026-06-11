from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .cve_corpus import SEED_CVE_CASES
from .metadata import write_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXACT_MANIFEST = PROJECT_ROOT / "datasets" / "exact_replay" / "manifest.json"


def _load_manifest(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return raw


def _verified_unique_cves(manifest: dict[str, Any]) -> list[str]:
    return sorted({
        str(case.get("cve_id"))
        for case in manifest.get("cases", [])
        if isinstance(case, dict)
        and case.get("mode") == "exact_repro"
        and bool(case.get("verified"))
        and case.get("cve_id")
    })


def _representative_seed_cases(verified: set[str]) -> list[dict[str, Any]]:
    by_cve: dict[str, dict[str, Any]] = {}
    for raw in SEED_CVE_CASES:
        cve_id = str(raw.get("cve_id") or "")
        if not cve_id or cve_id in verified or cve_id in by_cve:
            continue
        if not bool(raw.get("expected_bug", False)):
            continue
        by_cve[cve_id] = raw
    candidates: list[dict[str, Any]] = []
    for cve_id, raw in sorted(by_cve.items()):
        fields = list(raw.get("fields", []) or [])
        field = fields[0] if fields and isinstance(fields[0], dict) else {}
        candidates.append({
            "id": f"{cve_id.lower().replace('-', '_')}_exact_replay_candidate",
            "cve_id": cve_id,
            "project": raw.get("project", ""),
            "candidate_source": "datasets/cve/manifest.yaml",
            "current_mode": raw.get("mode", "derived_harness"),
            "target_mode": "exact_repro",
            "verified": False,
            "expected_bug": True,
            "title": raw.get("title", ""),
            "derived_source": raw.get("source", ""),
            "ground_truth_hint": {
                "object_type": field.get("object_type"),
                "field_name": field.get("field_name"),
                "object_size": field.get("object_size"),
                "field_offset": field.get("field_offset"),
                "field_size": field.get("field_size"),
            },
            "references": list(raw.get("references", []) or []),
            "required_work": [
                "identify the original vulnerable source revision or release",
                "extract the vulnerable function with a faithful field layout",
                "construct one overflowing trigger and one safe control",
                "run Native, ASan, and BOASan backends on the remote x86-64 platform",
                "mark verified=true only after binary-recovered metadata and outcomes are recorded",
            ],
            "notes": raw.get("notes", "candidate generated from an existing CVE-derived BOASan harness"),
        })
    return candidates


def build_exact_replay_expansion_plan(exact_manifest: str | Path = DEFAULT_EXACT_MANIFEST) -> dict[str, Any]:
    manifest = _load_manifest(exact_manifest)
    verified = _verified_unique_cves(manifest)
    candidates = _representative_seed_cases(set(verified))
    return {
        "name": "boasan-exact-replay-expansion-candidates",
        "schema_version": 1,
        "exact_manifest": str(exact_manifest),
        "verified_unique_cve_count": len(verified),
        "verified_unique_cves": verified,
        "candidate_unique_cve_count": len(candidates),
        "candidate_unique_cves": [candidate["cve_id"] for candidate in candidates],
        "projected_unique_cve_count": len(verified) + len(candidates),
        "claim_discipline": "candidate entries are not exact replay evidence until verified=true with original vulnerable version and trigger artifacts",
        "candidates": candidates,
    }


def render_exact_replay_expansion_md(plan: dict[str, Any]) -> str:
    lines = [
        "# BOASan Exact Replay Expansion Candidates",
        "",
        f"- Verified exact unique CVEs: `{plan.get('verified_unique_cve_count', 0)}`",
        f"- Candidate unique CVEs: `{plan.get('candidate_unique_cve_count', 0)}`",
        f"- Projected pool after verification: `{plan.get('projected_unique_cve_count', 0)}`",
        f"- Claim discipline: {plan.get('claim_discipline')}",
        "",
        "## Candidates",
        "",
        "| CVE | Project | Current evidence | Target | Ground-truth hint | References |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for candidate in plan.get("candidates", []):
        hint = candidate.get("ground_truth_hint", {})
        hint_text = (
            f"{hint.get('object_type') or ''}::{hint.get('field_name') or ''} "
            f"off={hint.get('field_offset')} size={hint.get('field_size')}"
        ).strip()
        refs = "<br>".join(str(ref) for ref in candidate.get("references", [])[:3])
        lines.append(
            f"| {candidate.get('cve_id')} | {candidate.get('project')} | "
            f"{candidate.get('current_mode')} | exact vulnerable-function replay | "
            f"{hint_text} | {refs} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_exact_replay_expansion_plan(out_dir: str | Path, exact_manifest: str | Path = DEFAULT_EXACT_MANIFEST) -> dict[str, Any]:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    plan = build_exact_replay_expansion_plan(exact_manifest)
    write_json(output / "exact_replay_expansion_candidates.json", plan)
    (output / "exact_replay_expansion_candidates.md").write_text(render_exact_replay_expansion_md(plan), encoding="utf-8")
    return plan
