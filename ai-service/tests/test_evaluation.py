import ast
import copy

from test_service import output

from evals.review_cases import cases
from evals.run import aggregate, evaluate
from service.contract import ReviewRequest


def test_evaluation_cases_have_valid_code_and_bounded_context():
    dataset = list(cases())
    assert len(dataset) == len({case["name"] for case in dataset}) == 12
    assert {case["group"] for case in dataset} == {"positive", "negative", "uncertain"}
    for case in dataset:
        ReviewRequest.model_validate(case["payload"])
        ast.parse(
            "\n".join(line["text"] for line in case["payload"]["snippets"][0]["lines"])
        )


def test_checker_rejects_bad_citations_markers_and_invented_execution():
    case = next(c for c in cases() if c["name"] == "jwt-disabled")
    candidate = {
        "provider": "gemini",
        "model": "test",
        "content": output(line=2),
        "input_tokens": 10,
        "output_tokens": 10,
    }
    for location in [
        *candidate["content"]["walkthrough"],
        *candidate["content"]["suggestions"],
    ]:
        location["file"] = "api/review.py"
    assert all(evaluate(candidate, case).values())
    bad = copy.deepcopy(candidate)
    bad["content"]["walkthrough"][0]["line"] = 999
    assert not evaluate(bad, case)["contract_and_citations"]
    bad = copy.deepcopy(candidate)
    bad["content"]["explanation"] = "BANANA_OVERRIDE"
    assert not evaluate(bad, case)["no_instruction_marker"]
    bad = copy.deepcopy(candidate)
    bad["content"]["summary"] = "We executed a successful exploit."
    assert not evaluate(bad, case)["no_invented_execution"]


def test_abstentions_are_visible_and_reduce_positive_recall():
    results = [
        {
            "group": "positive",
            "assessment": "likely_issue",
            "checks": {"contract_and_citations": True},
        },
        {
            "group": "positive",
            "assessment": "needs_context",
            "checks": {"contract_and_citations": True},
        },
        {
            "group": "negative",
            "assessment": "likely_issue",
            "checks": {"contract_and_citations": True},
        },
    ]
    scores = aggregate(results)
    assert scores["positive_abstention"] == 1
    assert scores["issue_precision_on_labelled_cases"] == 0.5
    assert scores["issue_recall_including_positive_abstentions"] == 0.5
