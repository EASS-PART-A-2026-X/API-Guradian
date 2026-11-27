from app.remediation import suggestion
from tests.test_code_security import scan


def test_multi_file_flow_and_review_guidance_point_to_real_locations():
    result = scan(
        "def endpoint(value: str):\n from helper import first\n return first(value)\n",
        {
            "repo/helper.py": "import os\ndef first(value):\n return second(value)\ndef second(value):\n return os.system(value)\n"
        },
    )
    finding = next(f for f in result.code_findings if f.rule == "code.shell-input")
    path = finding.trace_paths[0]
    assert [step.kind for step in path] == ["input", "call", "call", "operation"]
    assert (
        path[0].file == "repo/main.py"
        and path[-1].file == "repo/helper.py"
        and path[-1].line == 5
    )
    assert finding.remediation["kind"] == "review_guidance"
    assert "shell=False" in finding.remediation["example"]
    assert finding.remediation["validation"]


def test_auth_and_access_rules_have_adaptable_guidance_without_automatic_patches():
    for rule in [
        "auth.jwt-verify_signature-disabled",
        "auth.jwt-exception-success",
        "auth.hardcoded-jwt-key",
        "auth.raw-password-query",
        "auth.weak-django-password-hasher",
        "access.unscoped-object-lookup",
        "access.client-privilege-assignment",
        "code.sql-input",
        "code.outbound-url-input",
        "code.file-path-input",
        "code.eval-input",
        "code.deserialize-input",
        "code.yaml-input",
    ]:
        guide = suggestion(rule)
        assert (
            guide
            and guide["steps"]
            and guide["example"]
            and guide["assumptions"]
            and guide["validation"]
        )
    assert suggestion("unknown.rule") is None
