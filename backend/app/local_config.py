"""Load only backend AI settings for native development starts."""

import os
from pathlib import Path

BACKEND_AI_SETTINGS = {
    "AI_SERVICE_TOKEN",
    "AI_SERVICE_URL",
    "AI_PROVIDER",
    "AI_MODEL",
    "GEMINI_MODEL",
}


def load_local_ai_settings(path: Path | None = None) -> None:
    path = path or Path(__file__).resolve().parents[2] / ".env"
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or name not in BACKEND_AI_SETTINGS:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ.setdefault(name, value)
