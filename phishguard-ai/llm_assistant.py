"""Google Gemini API client for the PhishGuard AI Cybersecurity Chat Assistant."""

from __future__ import annotations

import http.client
import json
import os
import re
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "gemini-3.5-flash-lite"
ALLOWED_MODELS = {
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
    "gemini-3.5-pro",
}
MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,80}$")

ENV_PATH = Path(__file__).resolve().parent / ".env"

SYSTEM_INSTRUCTION = (
    "You are PhishGuard AI Assistant, a friendly, concise, and practical cybersecurity educator "
    "inside the PhishGuard AI web application. Help users understand phishing emails, SMS/WhatsApp scams, "
    "suspicious URLs, and immediate safety steps.\n\n"
    "Rules:\n"
    "1. Never tell the user to open or visit a suspicious link.\n"
    "2. Keep any suspicious URL defanged (hxxps://example[.]com) or inside backticks.\n"
    "3. Keep responses concise and easy to listen to (3-5 short sentences or up to 4 crisp bullet points) unless the user asks for deep detail.\n"
    "4. If scan context is attached, reference its real risk score, detected elements, and domain anatomy accurately."
)

_THREAD_LOCAL = threading.local()
_RESOLVED_FALLBACK_MODEL: str = ""
_NO_THINKING_MODELS: set[str] = set()


class GeminiAPIError(Exception):
    """Raised when the Gemini API returns an error or cannot be reached."""

    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code


def _read_env_file_key() -> str:
    if not ENV_PATH.exists():
        return ""
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k.strip() == "GEMINI_API_KEY":
            return v.strip().strip('"').strip("'")
    return ""


def sanitize_api_key(raw_key: str) -> str:
    """Clean whitespace, quotes, or accidental GEMINI_API_KEY= prefix from pasted key."""
    key = (raw_key or "").strip()
    if key.upper().startswith("GEMINI_API_KEY="):
        key = key.split("=", 1)[1].strip()
    return key.strip('"').strip("'").strip()


def get_server_api_key() -> str:
    """Return configured Gemini API key from environment or .env file."""
    return sanitize_api_key(os.environ.get("GEMINI_API_KEY", "")) or sanitize_api_key(_read_env_file_key())


def _get_https_conn() -> http.client.HTTPSConnection:
    """Return a thread-local keep-alive HTTPSConnection to Gemini API."""
    conn = getattr(_THREAD_LOCAL, "gemini_conn", None)
    if conn is None:
        conn = http.client.HTTPSConnection("generativelanguage.googleapis.com", timeout=25)
        _THREAD_LOCAL.gemini_conn = conn
    return conn


def _reset_https_conn() -> None:
    conn = getattr(_THREAD_LOCAL, "gemini_conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        _THREAD_LOCAL.gemini_conn = None


def _http_json(method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    """Send an HTTP/HTTPS JSON request reusing the thread-local keep-alive connection."""
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"} if payload is not None else {"Connection": "keep-alive"}

    for attempt in range(2):
        conn = _get_https_conn()
        try:
            conn.request(method, path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
            return resp.status, data
        except (http.client.HTTPException, OSError):
            _reset_https_conn()
            if attempt == 1:
                raise
    raise GeminiAPIError("Unable to connect to Google Gemini API.", status_code=502)


def verify_gemini_api_key(client_api_key: str = "") -> dict[str, Any]:
    """Verify a Gemini API key against the lightweight models list endpoint."""
    api_key = sanitize_api_key(client_api_key) or get_server_api_key()
    if not api_key:
        raise GeminiAPIError("Please enter a Gemini API key first.", status_code=400)
    if len(api_key) < 15:
        raise GeminiAPIError(
            "That key looks too short. Copy the full Gemini API key (starts with 'AIza...') from https://aistudio.google.com/apikey.",
            status_code=400,
        )

    try:
        status, data = _http_json("GET", f"/v1beta/models?key={api_key}")
    except Exception as exc:
        raise GeminiAPIError(f"Network error contacting Google Gemini API: {exc}", status_code=502) from exc

    if status >= 400:
        err_detail = (data.get("error") or {}).get("message", f"HTTP {status}")
        raise GeminiAPIError(f"Gemini key check failed ({status}): {err_detail}", status_code=400)

    models = [
        m.get("name", "").replace("models/", "")
        for m in (data.get("models") or [])
        if "generateContent" in (m.get("supportedGenerationMethods") or [])
    ]
    return {"valid": True, "available_models_count": len(models), "models": models[:12]}


def _format_scan_context(scan_context: dict[str, Any]) -> str:
    """Convert a scan result dictionary into a safe, concise prompt context block."""
    input_type = str(scan_context.get("input_type", "unknown")).upper()
    risk_score = scan_context.get("risk_score", "N/A")
    risk_level = scan_context.get("risk_level", "N/A")
    verdict = scan_context.get("detection_result", "N/A")
    reasons = scan_context.get("reasons") or []
    elements = scan_context.get("suspicious_elements") or []
    preview = str(scan_context.get("defanged_input") or scan_context.get("input_text", ""))[:300]

    lines = [
        "[Attached PhishGuard AI Scan Context]",
        f"- Type: {input_type} | Score: {risk_score}/100 ({risk_level}) | Verdict: {verdict}",
        f"- Excerpt: {preview}",
    ]
    if elements:
        lines.append("- Suspicious Elements: " + "; ".join(str(e) for e in elements[:4]))
    if reasons:
        lines.append("- Reasons: " + "; ".join(str(r) for r in reasons[:3]))
    return "\n".join(lines)


def _language_instruction(language: str) -> str:
    lang_norm = (language or "english").strip().lower()
    if lang_norm == "hindi":
        return (
            "\n5. IMPORTANT: Reply in clear, natural Hindi (Devanagari script) using simple everyday words "
            "so a Hindi voice assistant can read it smoothly. Keep terms like OTP, URL, KYC, or Phishing clear."
        )
    if lang_norm == "bilingual":
        return (
            "\n5. IMPORTANT: Match the user's language (English, Hindi, or Hinglish), clearly understandable in both English and Hindi."
        )
    return "\n5. Reply in clear, concise English."


def _resolve_model(model: str) -> str:
    global _RESOLVED_FALLBACK_MODEL
    cleaned = (model or "").strip().replace("models/", "")
    if cleaned in {"gemini-2.5-flash", "gemini-2.0-flash", "gemini-2.5-pro"}:
        return _RESOLVED_FALLBACK_MODEL or DEFAULT_MODEL
    if MODEL_NAME_RE.match(cleaned):
        return cleaned
    return _RESOLVED_FALLBACK_MODEL or DEFAULT_MODEL


def _post_generate_content(api_key: str, model: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Call Gemini generateContent with keep-alive, clean config fallback, and 404 fallback."""
    global _RESOLVED_FALLBACK_MODEL
    chosen = _resolve_model(model)

    def _call(target_model: str, req_payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return _http_json("POST", f"/v1beta/models/{target_model}:generateContent?key={api_key}", req_payload)

    try:
        status, data = _call(chosen, payload)
        # If strict responseMimeType causes 400 on a model, retry without it
        if status == 400 and "responseMimeType" in (payload.get("generationConfig") or {}):
            fallback_payload = json.loads(json.dumps(payload))
            fallback_payload["generationConfig"].pop("responseMimeType", None)
            status, data = _call(chosen, fallback_payload)

        if status == 404:
            info = verify_gemini_api_key(api_key)
            avail = info.get("models") or []
            fallback = next(
                (m for m in avail if "flash" in m.lower() and "gemini" in m.lower()),
                avail[0] if avail else "",
            )
            if fallback and fallback != chosen:
                _RESOLVED_FALLBACK_MODEL = fallback
                chosen = fallback
                status, data = _call(chosen, payload)
    except GeminiAPIError:
        raise
    except Exception as exc:
        raise GeminiAPIError(f"Network error contacting Gemini API: {exc}", status_code=502) from exc

    if status >= 400:
        err_detail = (data.get("error") or {}).get("message", f"HTTP {status}")
        out_status = status if status in {400, 401, 403, 404, 429} else 502
        raise GeminiAPIError(f"Gemini API error ({status}): {err_detail}", status_code=out_status)

    return data, chosen


def _extract_reply_text(body: dict[str, Any]) -> str:
    candidates = body.get("candidates") or []
    if not candidates:
        block_reason = (body.get("promptFeedback") or {}).get("blockReason", "No response generated")
        raise GeminiAPIError(f"Gemini did not return a candidate response ({block_reason}).", status_code=502)
    parts = ((candidates[0].get("content") or {}).get("parts")) or []
    reply_text = "".join(str(p.get("text", "")) for p in parts).strip()
    if not reply_text:
        raise GeminiAPIError("Gemini returned an empty response.", status_code=502)
    return reply_text


def chat_with_gemini(
    user_message: str,
    history: list[dict[str, str]] | None = None,
    scan_context: dict[str, Any] | None = None,
    client_api_key: str = "",
    model: str = DEFAULT_MODEL,
    language: str = "english",
) -> dict[str, str]:
    """Send a multi-turn cybersecurity chat request to the Google Gemini API."""
    api_key = sanitize_api_key(client_api_key) or get_server_api_key()
    if not api_key:
        raise GeminiAPIError(
            "Google Gemini API key is not configured. Enter your Gemini API key in the assistant settings bar or set GEMINI_API_KEY on the server.",
            status_code=400,
        )

    contents: list[dict[str, Any]] = []
    if history:
        for turn in history[-6:]:
            role = turn.get("role", "user")
            text = str(turn.get("text", "")).strip()
            if not text:
                continue
            contents.append({"role": "model" if role == "model" else "user", "parts": [{"text": text}]})

    final_user_text = user_message.strip()
    if scan_context and isinstance(scan_context, dict):
        final_user_text = f"{_format_scan_context(scan_context)}\n\nUser Question: {final_user_text}"

    contents.append({"role": "user", "parts": [{"text": final_user_text}]})

    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION + _language_instruction(language)}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.35, "maxOutputTokens": 420},
    }

    body, used_model = _post_generate_content(api_key, model, payload)
    return {"reply": _extract_reply_text(body), "model": used_model}


def transcribe_audio_with_gemini(
    audio_b64: str,
    mime_type: str = "audio/webm",
    client_api_key: str = "",
    language: str = "english",
    model: str = DEFAULT_MODEL,
) -> str:
    """Transcribe short user voice audio (English or Hindi) using Gemini multimodal input."""
    api_key = sanitize_api_key(client_api_key) or get_server_api_key()
    if not api_key:
        raise GeminiAPIError(
            "Browser speech recognition was blocked ('network' error). Enter a valid Gemini API key above so PhishGuard AI can transcribe your voice directly.",
            status_code=400,
        )

    lang_norm = (language or "english").strip().lower()
    prompt = (
        "Transcribe this spoken audio accurately in Hindi (Devanagari script) or English words if spoken. Return ONLY the transcribed text."
        if lang_norm == "hindi"
        else "Transcribe this spoken audio accurately in English or Hindi (whichever language was spoken). Return ONLY the transcribed text."
    )

    clean_mime = (mime_type or "audio/webm").split(";")[0].strip()
    payload = {
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": prompt},
                    {"inlineData": {"mimeType": clean_mime, "data": audio_b64}},
                ],
            }
        ],
        "generationConfig": {"temperature": 0.0, "maxOutputTokens": 200},
    }

    body, _ = _post_generate_content(api_key, model, payload)
    return _extract_reply_text(body)


def voice_chat_with_gemini(
    audio_b64: str,
    mime_type: str = "audio/webm",
    history: list[dict[str, str]] | None = None,
    scan_context: dict[str, Any] | None = None,
    client_api_key: str = "",
    language: str = "english",
    model: str = DEFAULT_MODEL,
) -> dict[str, str]:
    """Single-round-trip voice Q&A: transcribe user audio AND generate cybersecurity answer in 1 Gemini call."""
    api_key = sanitize_api_key(client_api_key) or get_server_api_key()
    if not api_key:
        raise GeminiAPIError(
            "Enter a valid Gemini API key above to use voice chat.",
            status_code=400,
        )

    contents: list[dict[str, Any]] = []
    if history:
        for turn in history[-6:]:
            role = turn.get("role", "user")
            text = str(turn.get("text", "")).strip()
            if text:
                contents.append({"role": "model" if role == "model" else "user", "parts": [{"text": text}]})

    ctx_note = f"\n{_format_scan_context(scan_context)}" if scan_context and isinstance(scan_context, dict) else ""
    instruction = (
        "Listen to the user's audio question carefully."
        f"{ctx_note}\n"
        "Respond strictly as JSON with two string fields:\n"
        '{"transcript": "<exact words user spoke>", "reply": "<your concise cybersecurity answer>"}\n'
        "Follow all language rules for 'reply'."
    )

    clean_mime = (mime_type or "audio/webm").split(";")[0].strip()
    contents.append(
        {
            "role": "user",
            "parts": [
                {"text": instruction},
                {"inlineData": {"mimeType": clean_mime, "data": audio_b64}},
            ],
        }
    )

    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION + _language_instruction(language)}]},
        "contents": contents,
        "generationConfig": {
            "temperature": 0.35,
            "maxOutputTokens": 500,
            "responseMimeType": "application/json",
        },
    }

    body, used_model = _post_generate_content(api_key, model, payload)
    raw_text = _extract_reply_text(body)
    cleaned_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text.strip(), flags=re.IGNORECASE)
    try:
        parsed = json.loads(cleaned_json)
        transcript = str(parsed.get("transcript", "")).strip() or "(Voice question)"
        reply = str(parsed.get("reply", "")).strip() or raw_text
    except json.JSONDecodeError:
        transcript = "(Voice question)"
        reply = raw_text

    return {"transcript": transcript, "reply": reply, "model": used_model}
