"""PhishGuard AI - Flask Backend Application."""

from __future__ import annotations

import io
import re
import sys
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from database import (
    clear_history,
    delete_analysis,
    get_analysis_by_id,
    get_stats,
    init_db,
    list_history,
    save_analysis,
)
from llm_assistant import (
    ALLOWED_MODELS,
    DEFAULT_MODEL,
    GeminiAPIError,
    chat_with_gemini,
    get_server_api_key,
    transcribe_audio_with_gemini,
    verify_gemini_api_key,
    voice_chat_with_gemini,
)
from ml.explainer import analyse_message, analyse_url, get_models
from ml.train_models import ensure_models_trained

app = Flask(__name__, template_folder="templates", static_folder="static")

URL_VALIDATION_RE = re.compile(
    r"^(?:(?:hxxps?|https?)://)?(?:[a-zA-Z0-9._-]+@)?(?:[a-zA-Z0-9-\[\].]+|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:/[^\s]*)?$",
    re.IGNORECASE,
)


def _startup_init() -> dict:
    init_db()
    meta = ensure_models_trained()
    get_models()
    return meta


MODEL_METADATA = _startup_init()


@app.route("/")
def index():
    """Serve the PhishGuard AI dashboard UI."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "PhishGuard AI"})


@app.route("/api/stats", methods=["GET"])
def stats():
    data = get_stats()
    data["model_summary"] = {
        "message_accuracy": MODEL_METADATA["models"]["message"]["cv_5fold"]["accuracy"],
        "url_accuracy": MODEL_METADATA["models"]["url"]["cv_5fold"]["accuracy"],
        "algorithm": MODEL_METADATA["algorithm"],
    }
    return jsonify(data)


@app.route("/api/model-info", methods=["GET"])
def model_info():
    return jsonify(MODEL_METADATA)


@app.route("/api/analyse/message", methods=["POST"])
def api_analyse_message():
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", "")).strip()
    channel = str(payload.get("channel", "auto")).strip().lower()

    if channel not in {"auto", "sms", "whatsapp", "email"}:
        channel = "auto"

    if not message:
        return jsonify({"error": "Please paste an SMS, WhatsApp, or email message to analyse."}), 400
    if len(message) < 6:
        return jsonify({"error": "Message is too short. Please enter at least 6 characters."}), 400
    if len(message) > 8000:
        return jsonify({"error": "Message exceeds the 8,000-character limit."}), 400

    result = analyse_message(message, channel=channel)
    record_id = save_analysis(result)
    result["id"] = record_id
    return jsonify(result), 200


@app.route("/api/analyse/url", methods=["POST"])
def api_analyse_url():
    payload = request.get_json(silent=True) or {}
    url_input = str(payload.get("url", "")).strip()

    if not url_input:
        return jsonify({"error": "Please enter a suspicious URL or domain to analyse."}), 400
    if any(ch.isspace() for ch in url_input):
        return jsonify({"error": "URL cannot contain spaces. Paste a single link at a time."}), 400
    if len(url_input) > 2048:
        return jsonify({"error": "URL exceeds maximum length of 2,048 characters."}), 400
    if "." not in url_input and "[.]" not in url_input:
        return jsonify({"error": "Please enter a valid URL or domain (e.g. https://example.com/login)."}), 400
    if not URL_VALIDATION_RE.match(url_input):
        return jsonify({"error": "Invalid URL format. Check for unsupported characters and try again."}), 400

    # Strictly static & ML inspection — NEVER opens or fetches the submitted URL
    result = analyse_url(url_input)
    record_id = save_analysis(result)
    result["id"] = record_id
    return jsonify(result), 200


@app.route("/api/history", methods=["GET"])
def api_list_history():
    input_type = request.args.get("type")
    risk_level = request.args.get("risk_level")
    search = request.args.get("q")
    limit = min(max(int(request.args.get("limit", 100)), 1), 250)
    rows = list_history(limit=limit, input_type=input_type, risk_level=risk_level, search=search)
    return jsonify({"items": rows, "count": len(rows)})


@app.route("/api/history/<int:record_id>", methods=["GET"])
def api_get_history_item(record_id: int):
    item = get_analysis_by_id(record_id)
    if not item:
        return jsonify({"error": "Analysis record not found."}), 404
    return jsonify(item)


@app.route("/api/history/<int:record_id>", methods=["DELETE"])
def api_delete_history_item(record_id: int):
    deleted = delete_analysis(record_id)
    if not deleted:
        return jsonify({"error": "Analysis record not found."}), 404
    return jsonify({"deleted": True, "id": record_id})


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    count = clear_history()
    return jsonify({"cleared": True, "deleted_count": count})


@app.route("/api/assistant/status", methods=["GET"])
def api_assistant_status():
    return jsonify(
        {
            "provider": "Google Gemini API",
            "server_configured": bool(get_server_api_key()),
            "default_model": DEFAULT_MODEL,
            "allowed_models": sorted(ALLOWED_MODELS),
        }
    )


@app.route("/api/assistant/verify-key", methods=["POST"])
def api_assistant_verify_key():
    payload = request.get_json(silent=True) or {}
    client_api_key = str(payload.get("api_key", "")).strip()
    try:
        info = verify_gemini_api_key(client_api_key)
        return jsonify(info), 200
    except GeminiAPIError as exc:
        return jsonify({"error": str(exc), "valid": False}), exc.status_code


@app.route("/api/assistant/transcribe", methods=["POST"])
def api_assistant_transcribe():
    payload = request.get_json(silent=True) or {}
    audio_b64 = str(payload.get("audio_base64", "")).strip()
    mime_type = str(payload.get("mime_type", "audio/webm")).strip()
    client_api_key = str(payload.get("api_key", "")).strip()
    language = str(payload.get("language", "english")).strip().lower()
    model = str(payload.get("model", DEFAULT_MODEL)).strip()

    if not audio_b64:
        return jsonify({"error": "No audio data received."}), 400
    if len(audio_b64) > 8_000_000:
        return jsonify({"error": "Recording is too long. Please keep voice clips under 30 seconds."}), 400

    try:
        transcript = transcribe_audio_with_gemini(
            audio_b64=audio_b64,
            mime_type=mime_type,
            client_api_key=client_api_key,
            language=language,
            model=model,
        )
        return jsonify({"transcript": transcript}), 200
    except GeminiAPIError as exc:
        return jsonify({"error": str(exc)}), exc.status_code


@app.route("/api/assistant/voice-chat", methods=["POST"])
def api_assistant_voice_chat():
    payload = request.get_json(silent=True) or {}
    audio_b64 = str(payload.get("audio_base64", "")).strip()
    mime_type = str(payload.get("mime_type", "audio/webm")).strip()
    history = payload.get("history")
    scan_context = payload.get("scan_context")
    client_api_key = str(payload.get("api_key", "")).strip()
    language = str(payload.get("language", "english")).strip().lower()
    model = str(payload.get("model", DEFAULT_MODEL)).strip()

    if not audio_b64:
        return jsonify({"error": "No audio data received."}), 400
    if len(audio_b64) > 8_000_000:
        return jsonify({"error": "Recording is too long. Please keep voice clips under 30 seconds."}), 400
    if history is not None and not isinstance(history, list):
        return jsonify({"error": "Invalid chat history format."}), 400

    try:
        result = voice_chat_with_gemini(
            audio_b64=audio_b64,
            mime_type=mime_type,
            history=history,
            scan_context=scan_context if isinstance(scan_context, dict) else None,
            client_api_key=client_api_key,
            language=language,
            model=model,
        )
        return jsonify(result), 200
    except GeminiAPIError as exc:
        return jsonify({"error": str(exc)}), exc.status_code


@app.route("/api/assistant/tts", methods=["POST"])
def api_assistant_tts():
    """Generate MP3 speech audio in English or Hindi using gTTS as reliable cross-browser TTS."""
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text", "")).strip()
    lang_raw = str(payload.get("lang", "en")).strip().lower()

    if not text:
        return jsonify({"error": "No text provided for speech synthesis."}), 400

    # Trim overly long text for fast audio generation
    text = text[:1200]
    has_hindi_chars = any("\u0900" <= ch <= "\u097f" for ch in text)
    lang = "hi" if (lang_raw in {"hi", "hindi"} or (lang_raw in {"auto", "bilingual"} and has_hindi_chars)) else "en"

    try:
        from gtts import gTTS

        buf = io.BytesIO()
        tts = gTTS(text=text, lang=lang, tld="co.in" if lang == "en" else "com")
        tts.write_to_fp(buf)
        buf.seek(0)
        return Response(buf.getvalue(), mimetype="audio/mpeg", headers={"Cache-Control": "no-store"})
    except Exception as exc:
        return jsonify({"error": f"Audio synthesis failed: {exc}"}), 502


@app.route("/api/assistant/chat", methods=["POST"])
def api_assistant_chat():
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", "")).strip()
    history = payload.get("history")
    scan_context = payload.get("scan_context")
    client_api_key = str(payload.get("api_key", "")).strip()
    model = str(payload.get("model", DEFAULT_MODEL)).strip()
    language = str(payload.get("language", "english")).strip().lower()

    if not message:
        return jsonify({"error": "Please enter a cybersecurity question for the assistant."}), 400
    if len(message) > 4000:
        return jsonify({"error": "Question exceeds the 4,000-character limit."}), 400
    if history is not None and not isinstance(history, list):
        return jsonify({"error": "Invalid chat history format."}), 400

    try:
        result = chat_with_gemini(
            user_message=message,
            history=history,
            scan_context=scan_context if isinstance(scan_context, dict) else None,
            client_api_key=client_api_key,
            model=model,
            language=language,
        )
        return jsonify(result), 200
    except GeminiAPIError as exc:
        return jsonify({"error": exc.message if hasattr(exc, "message") else str(exc)}), exc.status_code


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
