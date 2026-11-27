import pytest

from tests.test_code_security import rules, scan


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        (
            "import sqlite3\n db=sqlite3.connect('local.db')\n db.execute('SELECT * FROM x WHERE name=' + value)",
            "code.sql-input",
        ),
        ("import subprocess\n subprocess.run(value, shell=True)", "code.shell-input"),
        (
            "import subprocess\n subprocess.run([value, '--help'])",
            "code.executable-input",
        ),
        ("eval(value)", "code.eval-input"),
        ("import pickle\n pickle.loads(value)", "code.deserialize-input"),
        ("import yaml\n yaml.load(value, Loader=yaml.Loader)", "code.yaml-input"),
        (
            "from pathlib import Path\n Path(value).resolve().read_text()",
            "code.file-path-input",
        ),
        ("import requests\n requests.get(value)", "code.outbound-url-input"),
        (
            "import sqlite3\n with sqlite3.connect('x').cursor() as cursor:\n  cursor.execute(value)",
            "code.sql-input",
        ),
    ],
)
def test_request_to_sink_evidence(body, rule):
    report = scan("def endpoint(value: str):\n " + body + "\n")
    assert rule in rules(report)
    finding = next(f for f in report.code_findings if f.rule == rule)
    assert finding.level == 4
    assert len(finding.evidence) >= 2
    assert all(e.file == "repo/main.py" and e.line > 0 for e in finding.evidence)
    assert finding.id in report.endpoints[0].finding_ids


@pytest.mark.parametrize(
    "body",
    [
        "import sqlite3\n db=sqlite3.connect('x')\n db.execute('SELECT * FROM x WHERE name=?', (value,))",
        "import subprocess\n subprocess.run(['echo', value], shell=False)",
        "import yaml\n yaml.load(value, Loader=yaml.SafeLoader)",
        "import json\n json.loads(value)",
        "from werkzeug.security import safe_join\n open(safe_join('/public', value))",
        "import requests\n requests.get('https://example.com', params={'query':value})",
    ],
)
def test_safe_argument_positions_and_supported_boundaries(body):
    report = scan("def endpoint(value: str):\n " + body + "\n")
    assert not any(f.level == 4 for f in report.code_findings)


def test_cross_file_helper_keeps_input_call_and_sink_locations():
    report = scan(
        "def endpoint(value: str):\n from helper import execute\n return execute(value)\n",
        {
            "repo/helper.py": "import os\ndef execute(command):\n return os.system(command)\n"
        },
    )
    finding = next(f for f in report.code_findings if f.rule == "code.shell-input")
    assert {e.file for e in finding.evidence} == {"repo/main.py", "repo/helper.py"}
