import os
import pytest


@pytest.fixture(autouse=True)
def clean_llm_env(monkeypatch):
    """Ensure tests run in deterministic offline mode by default unless explicitly configured."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
