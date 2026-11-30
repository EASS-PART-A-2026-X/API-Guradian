from app.local_config import load_local_ai_settings


def test_native_start_loads_ai_settings_without_google_key(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        '\ufeffAI_SERVICE_TOKEN = "synthetic-service-token"\n'
        "GEMINI_MODEL='synthetic-model'\n"
        "GEMINI_API_KEY=synthetic-google-key\n"
        "GOOGLE_API_KEY=another-key\n"
        "DATABASE_URL=untrusted-database\n",
        encoding="utf-8",
    )
    for name in (
        "AI_SERVICE_TOKEN",
        "GEMINI_MODEL",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    load_local_ai_settings(path)
    import os

    assert os.environ["AI_SERVICE_TOKEN"] == "synthetic-service-token"
    assert os.environ["GEMINI_MODEL"] == "synthetic-model"
    assert "GEMINI_API_KEY" not in os.environ
    assert "GOOGLE_API_KEY" not in os.environ
    assert "DATABASE_URL" not in os.environ


def test_environment_takes_precedence_and_missing_file_is_optional(
    tmp_path, monkeypatch
):
    import os

    path = tmp_path / ".env"
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    load_local_ai_settings(path)
    path.write_text("AI_PROVIDER=gemini\n", encoding="utf-8")
    load_local_ai_settings(path)
    assert os.environ["AI_PROVIDER"] == "ollama"
