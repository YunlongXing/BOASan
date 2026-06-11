from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


def _load_json_or_yaml(path: str | Path) -> dict[str, Any]:
    candidate = Path(path)
    text = candidate.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError("PyYAML is required for non-JSON exact replay manifests") from exc
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"{candidate} must contain a mapping")
    return data


def _metric(cases: list[dict[str, Any]], key: str) -> dict[str, Any]:
    positives = [case for case in cases if bool(case.get("expected_bug"))]
    negatives = [case for case in cases if not bool(case.get("expected_bug"))]
    tp = sum(1 for case in positives if bool(case.get(key)))
    fn = len(positives) - tp
    fp = sum(1 for case in negatives if bool(case.get(key)))
    tn = len(negatives) - fp
    return {
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "true_positive": tp,
        "false_negative": fn,
        "false_positive": fp,
        "true_negative": tn,
        "recall": tp / len(positives) if positives else None,
        "false_positive_rate": fp / len(negatives) if negatives else None,
    }


def _case_result(raw: dict[str, Any]) -> dict[str, Any]:
    outcomes = dict(raw.get("outcomes") or {})
    boasan = dict(outcomes.get("boasan") or outcomes.get("boasan_preload") or outcomes.get("boasan_trap_patch") or {})
    asan = dict(outcomes.get("asan") or {})
    native = dict(outcomes.get("native") or {})
    return {
        "id": str(raw.get("id", "")),
        "cve_id": str(raw.get("cve_id", "")),
        "project": str(raw.get("project", "")),
        "vulnerable_version": str(raw.get("vulnerable_version", "")),
        "trigger": raw.get("trigger"),
        "expected_bug": bool(raw.get("expected_bug", True)),
        "verified": bool(raw.get("verified", False)),
        "mode": str(raw.get("mode", "exact_repro")),
        "replay_scope": str(raw.get("replay_scope", "")),
        "metadata_source": str(raw.get("metadata_source", "unknown")),
        "native_status": native.get("status", "unknown"),
        "asan_status": asan.get("status", "unknown"),
        "boasan_status": boasan.get("status", "unknown"),
        "asan_reported": bool(asan.get("reported", False)),
        "boasan_reported": bool(boasan.get("reported", False)),
        "notes": str(raw.get("notes", "")),
        "references": [str(item) for item in raw.get("references", [])],
    }


def summarize_exact_replay(manifest_path: str | Path) -> dict[str, Any]:
    manifest = _load_json_or_yaml(manifest_path)
    raw_cases = [dict(item) for item in manifest.get("cases", []) if isinstance(item, dict)]
    results = [_case_result(case) for case in raw_cases]
    verified = [case for case in results if case["mode"] == "exact_repro" and case["verified"]]
    planned = [case for case in results if not (case["mode"] == "exact_repro" and case["verified"])]
    unique_cves = sorted({case["cve_id"] for case in verified if case.get("cve_id")})
    summary = {
        "name": manifest.get("name", "boasan-exact-cve-replay"),
        "schema_version": manifest.get("schema_version", 1),
        "case_count": len(verified),
        "planned_or_unverified_count": len(planned),
        "unique_cve_count": len(unique_cves),
        "unique_cves": unique_cves,
        "exact_repro_case_count": len(verified),
        "boasan": _metric(verified, "boasan_reported"),
        "asan": _metric(verified, "asan_reported"),
        "cases": verified,
        "planned_or_unverified_cases": planned,
        "claim_scope": "exact-repro" if verified else "no-verified-exact-replay",
    }
    return summary


def render_exact_replay_md(summary: dict[str, Any]) -> str:
    def rate(value: Any) -> str:
        return "n/a" if value is None else f"{float(value):.3f}"

    lines = [
        "# BOASan Exact CVE Replay Summary",
        "",
        f"- Verified exact replay cases: `{summary.get('case_count', 0)}`",
        f"- Planned/unverified cases: `{summary.get('planned_or_unverified_count', 0)}`",
        f"- Unique CVEs: `{summary.get('unique_cve_count', 0)}`",
        f"- Claim scope: `{summary.get('claim_scope', 'unknown')}`",
        "",
        "## Metrics",
        "",
        "| Tool | TP | FN | FP | TN | Recall | FPR |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for tool in ("asan", "boasan"):
        block = summary.get(tool, {})
        lines.append(
            f"| {tool} | {block.get('true_positive', 0)} | {block.get('false_negative', 0)} | "
            f"{block.get('false_positive', 0)} | {block.get('true_negative', 0)} | "
            f"{rate(block.get('recall'))} | {rate(block.get('false_positive_rate'))} |"
        )
    lines.extend([
        "",
        "## Verified Cases",
        "",
        "| Case | CVE | Scope | Metadata | Project | Version | ASan | BOASan | Trigger |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for case in summary.get("cases", []):
        lines.append(
            f"| {case['id']} | {case['cve_id']} | {case.get('replay_scope', '')} | {case.get('metadata_source', 'unknown')} | "
            f"{case['project']} | {case['vulnerable_version']} | "
            f"{case['asan_status']} | {case['boasan_status']} | `{case.get('trigger')}` |"
        )
    lines.append("")
    return "\n".join(lines)


def write_exact_replay_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "exact_replay_summary.json", summary)
    (output / "exact_replay_summary.md").write_text(render_exact_replay_md(summary), encoding="utf-8")


def write_exact_replay_template(out_dir: str | Path) -> dict[str, Any]:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": "boasan-exact-cve-replay",
        "schema_version": 1,
        "description": "Only cases with verified=true are counted as exact replay evidence.",
        "cases": [
            {
                "id": "openssl_cve_2022_3602_exact",
                "cve_id": "CVE-2022-3602",
                "project": "openssl",
                "mode": "exact_repro",
                "vulnerable_version": "OpenSSL 3.0.0-3.0.6",
                "expected_bug": True,
                "verified": False,
                "trigger": "path/to/trigger",
                "outcomes": {
                    "native": {"status": "not_run"},
                    "asan": {"status": "not_run", "reported": False},
                    "boasan": {"status": "not_run", "reported": False},
                },
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-3602"],
                "notes": "Fill in build recipe, original vulnerable source/binary, and trigger before marking verified.",
            }
        ],
    }
    write_json(output / "exact_replay_manifest.json", manifest)
    return manifest
