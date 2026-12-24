"""LLM provider routing: Groq first, Gemini Pro on Groq failure or --deep-dive, Gemini
Flash-Lite as a last-resort fallback. All three speak the OpenAI chat-completions API, so
one client class with a swapped base_url covers all of them -- no per-provider SDKs.

Model IDs are config (env vars), not hardcoded, because Groq's hosted lineup has been
renamed/deprecated every couple of months (per the user's own note) and Gemini's moves too.
"""
from __future__ import annotations

import os

from openai import APITimeoutError, OpenAI

GROQ_BASE_URL = "https://api.groq.com/openai/v1"
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_GEMINI_PRO_MODEL = "gemini-2.5-pro"
DEFAULT_GEMINI_FLASH_LITE_MODEL = "gemini-2.5-flash-lite"

_TRANSIENT_STATUS = {429, 500, 502, 503, 504}


class MissingAPIKeyError(RuntimeError):
    pass


class AllProvidersFailedError(RuntimeError):
    pass


def _is_transient(exc: Exception) -> bool:
    if isinstance(exc, APITimeoutError):
        return True
    status = getattr(exc, "status_code", None)
    return status in _TRANSIENT_STATUS


class LLMRouter:
    def __init__(self, console):
        self.console = console
        self.groq_model = os.environ.get("GROQ_MODEL", DEFAULT_GROQ_MODEL)
        self.gemini_pro_model = os.environ.get("GEMINI_PRO_MODEL", DEFAULT_GEMINI_PRO_MODEL)
        self.gemini_flash_lite_model = os.environ.get(
            "GEMINI_FLASH_LITE_MODEL", DEFAULT_GEMINI_FLASH_LITE_MODEL
        )

    def _groq_client(self) -> OpenAI:
        key = os.environ.get("GROQ_API_KEY")
        if not key:
            raise MissingAPIKeyError(
                "GROQ_API_KEY is not set. Get a free key at https://console.groq.com and pass it "
                "with `docker run -e GROQ_API_KEY=...`."
            )
        return OpenAI(api_key=key, base_url=GROQ_BASE_URL)

    def _gemini_client(self) -> OpenAI:
        key = os.environ.get("GEMINI_API_KEY")
        if not key:
            raise MissingAPIKeyError(
                "GEMINI_API_KEY is not set. Get a free key at https://aistudio.google.com and pass "
                "it with `docker run -e GEMINI_API_KEY=...` (only needed for --deep-dive or as a "
                "fallback when Groq is unavailable)."
            )
        return OpenAI(api_key=key, base_url=GEMINI_BASE_URL)

    def _call(self, client: OpenAI, model: str, system: str, user: str) -> str:
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=0.2,
        )
        return resp.choices[0].message.content or ""

    def generate_report(self, system: str, user: str) -> tuple[str, str]:
        """Groq (1 retry on 429/503-class errors) -> Gemini Pro -> Gemini Flash-Lite."""
        errors: list[str] = []

        try:
            client = self._groq_client()
            for attempt in range(2):
                try:
                    return self._call(client, self.groq_model, system, user), f"groq:{self.groq_model}"
                except Exception as exc:  # noqa: BLE001 - deliberately broad, we classify below
                    if attempt == 0 and _is_transient(exc):
                        self.console.print(
                            f"[yellow]Groq returned a transient error ({exc}); retrying once...[/yellow]"
                        )
                        continue
                    errors.append(f"groq: {exc}")
                    break
        except MissingAPIKeyError as exc:
            errors.append(str(exc))

        self.console.print("[yellow]Falling back to Gemini Pro...[/yellow]")
        try:
            client = self._gemini_client()
            try:
                return (
                    self._call(client, self.gemini_pro_model, system, user),
                    f"gemini:{self.gemini_pro_model}",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"gemini-pro: {exc}")
        except MissingAPIKeyError as exc:
            errors.append(str(exc))

        self.console.print("[yellow]Falling back to Gemini Flash-Lite for basic continuity...[/yellow]")
        try:
            client = self._gemini_client()
            try:
                return (
                    self._call(client, self.gemini_flash_lite_model, system, user),
                    f"gemini:{self.gemini_flash_lite_model}",
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"gemini-flash-lite: {exc}")
        except MissingAPIKeyError as exc:
            errors.append(str(exc))

        raise AllProvidersFailedError(
            "Every configured LLM provider failed:\n" + "\n".join(f"  - {e}" for e in errors)
        )

    def deep_dive(self, system: str, user: str) -> str | None:
        """Always Gemini Pro, user-requested (not an error escalation). Returns None on failure
        so the caller can keep the primary report instead of failing the whole run.
        """
        try:
            client = self._gemini_client()
            return self._call(client, self.gemini_pro_model, system, user)
        except Exception as exc:  # noqa: BLE001
            self.console.print(f"[yellow]--deep-dive pass failed ({exc}); keeping the base report.[/yellow]")
            return None
