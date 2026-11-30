"""Exercise the real setup helper against disposable .env files, never user keys."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

SHELL = shutil.which("pwsh") or shutil.which("powershell")
pytestmark = pytest.mark.skipif(SHELL is None, reason="PowerShell is not installed")
SCRIPT = Path(__file__).resolve().parents[2] / "scripts/setup-ai.ps1"


@pytest.mark.parametrize("initial_token", [None, "", "short", "a" * 64])
def test_setup_repairs_missing_blank_or_short_token_without_rotating_valid_secret(
    tmp_path, initial_token
):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = scripts / "setup-ai.ps1"
    shutil.copyfile(SCRIPT, script)
    env_file = tmp_path / ".env"
    lines = ["GEMINI_API_KEY=synthetic-do-not-send", "AI_PROVIDER=gemini"]
    if initial_token is not None:
        lines.append(f'AI_SERVICE_TOKEN="{initial_token}"')
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def run():
        subprocess.run(
            [SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            check=True,
            capture_output=True,
            timeout=30,
        )
        return dict(
            line.split("=", 1)
            for line in env_file.read_text(encoding="utf-8-sig").splitlines()
            if "=" in line
        )

    first = run()
    assert first["GEMINI_API_KEY"] == "synthetic-do-not-send"
    token = first["AI_SERVICE_TOKEN"].strip('"')
    assert re.fullmatch(r"[a-f0-9]{64}", token)
    if initial_token and len(initial_token) >= 32:
        assert token == initial_token
    assert run()["AI_SERVICE_TOKEN"] == first["AI_SERVICE_TOKEN"]
