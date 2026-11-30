from evals.run_scanner import run_cases


def test_labelled_safe_and_unsafe_scanner_cases_and_references():
    results = run_cases()
    assert len(results) >= 14
    assert all(result["passed"] for result in results), [
        r for r in results if not r["passed"]
    ]
