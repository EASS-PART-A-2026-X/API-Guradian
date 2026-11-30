"""Measure labelled target-rule detections and route resolution offline."""

import argparse
import io
import json
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.source_analysis import analyze_upload
from evals.scanner_cases import cases

VAMPI_COMMIT = "f16052dce83f05847133ec98f01c5193a41de7d8"
VAMPI_ROUTES = {
    ("GET", "/createdb"),
    ("GET", "/"),
    ("GET", "/me"),
    ("GET", "/users/v1"),
    ("GET", "/users/v1/_debug"),
    ("POST", "/users/v1/register"),
    ("POST", "/users/v1/login"),
    ("GET", "/users/v1/{username}"),
    ("DELETE", "/users/v1/{username}"),
    ("PUT", "/users/v1/{username}/email"),
    ("PUT", "/users/v1/{username}/password"),
    ("GET", "/books/v1"),
    ("POST", "/books/v1"),
    ("GET", "/books/v1/{book_title}"),
}


def run_cases():
    results = []
    for case in cases():
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w") as archive:
            for name, content in case["files"].items():
                archive.writestr(name, content)
        analysis, files = analyze_upload(bundle.getvalue(), "labelled.zip")
        predicted = any(f.rule == case["rule"] for f in analysis.code_findings)
        citations = [
            e for endpoint in analysis.endpoints for e in endpoint.evidence
        ] + [e for finding in analysis.code_findings for e in finding.evidence]
        references_valid = all(
            e.file in files and 1 <= e.line <= len(files[e.file].splitlines())
            for e in citations
        )
        route_match = len(analysis.endpoints) == case["expected_routes"]
        results.append(
            {
                "case": case["name"],
                "target_rule": case["rule"],
                "expected_issue": case["expected_issue"],
                "detected": predicted,
                "route_count_match": route_match,
                "source_references_valid": references_valid,
                "passed": predicted == case["expected_issue"]
                and route_match
                and references_valid,
            }
        )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=Path("../.ex2-cache/scanner-evaluation.json")
    )
    parser.add_argument("--vampi-archive", type=Path)
    args = parser.parse_args()
    results = run_cases()
    tp = sum(r["expected_issue"] and r["detected"] for r in results)
    fp = sum(not r["expected_issue"] and r["detected"] for r in results)
    fn = sum(r["expected_issue"] and not r["detected"] for r in results)
    report = {
        "run_at": datetime.now(UTC).isoformat(),
        "dataset_version": 1,
        "cases": len(results),
        "passed": sum(r["passed"] for r in results),
        "target_rule_metrics": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
        },
        "results": results,
        "limitations": "Target-rule precision/recall only on this small labelled synthetic corpus. Other findings are not exhaustively labelled. Real-project smoke checks verify selected observations, not all vulnerabilities or exploitability.",
    }
    if args.vampi_archive:
        with zipfile.ZipFile(args.vampi_archive) as archive:
            if not all(
                n.startswith(f"VAmPI-{VAMPI_COMMIT}/") for n in archive.namelist()
            ):
                raise SystemExit("Use the pinned VAmPI commit archive")
        analysis, _ = analyze_upload(
            args.vampi_archive.read_bytes(), "VAmPI-pinned.zip"
        )
        routes = {(e.method, e.path) for e in analysis.endpoints}
        selected_findings = {"code.sql-input", "auth.raw-password-assignment"}
        observed = {f.rule for f in analysis.code_findings}
        report["real_project"] = {
            "repository": "https://github.com/erev0s/VAmPI",
            "commit": VAMPI_COMMIT,
            "python_files": analysis.python_files,
            "expected_routes": len(VAMPI_ROUTES),
            "resolved_routes": len(routes),
            "missing_routes": sorted(VAMPI_ROUTES - routes),
            "extra_routes": sorted(routes - VAMPI_ROUTES),
            "selected_expected_rules": sorted(selected_findings),
            "observed_rules": sorted(observed),
            "potential_findings": len(analysis.code_findings),
            "passed": routes == VAMPI_ROUTES and selected_findings <= observed,
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "results"}))
    raise SystemExit(
        0
        if all(r["passed"] for r in results)
        and report.get("real_project", {}).get("passed", True)
        else 1
    )


if __name__ == "__main__":
    main()
