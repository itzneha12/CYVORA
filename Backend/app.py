
import os
import uuid
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from werkzeug.exceptions import RequestEntityTooLarge

from analyzer import analyze_input

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
FRONTEND_DIR = PROJECT_DIR / "Frontend"

UPLOAD_FOLDER = BASE_DIR / "uploads"
UPLOAD_FOLDER.mkdir(exist_ok=True)

app = Flask(
    __name__,
    static_folder=str(FRONTEND_DIR),
    static_url_path=""
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["MAX_FORM_MEMORY_SIZE"] = 1 * 1024 * 1024

_default_origins = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "http://127.0.0.1:5501",
    "http://localhost:5501",
]

_allowed_origins = [
    origin.strip()
    for origin in os.getenv("CYVORA_ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
] or _default_origins

CORS(app, resources={r"/analyze": {"origins": _allowed_origins}})

ALLOWED_QR_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp"}
MAX_TEXT_LENGTH = 10_000


# ==========================================
# FRONTEND
# ==========================================

@app.get("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():
    return jsonify({
        "project": "CYVORA",
        "status": "Online",
        "message": "CYVORA security analysis backend is running."
    })


# ==========================================
# UPLOAD ERROR
# ==========================================

@app.errorhandler(RequestEntityTooLarge)
def handle_large_upload(_error):
    return jsonify({
        "error": "Upload is too large. Maximum size is 5 MB."
    }), 413


# ==========================================
# ANALYSIS API
# ==========================================

@app.post("/analyze")
def analyze():

    input_type = request.form.get("type", "").strip().lower()

    if input_type == "qr":

        image = request.files.get("file")

        if image is None or not image.filename:
            return jsonify({
                "error": "QR image is required."
            }), 400

        extension = Path(image.filename).suffix.lower()

        if extension not in ALLOWED_QR_EXTENSIONS:
            return jsonify({
                "error": "Unsupported image format."
            }), 400

        filepath = UPLOAD_FOLDER / f"{uuid.uuid4().hex}{extension}"

        try:
            image.save(filepath)
            result = analyze_input("qr", str(filepath))
            return jsonify(result)

        finally:
            filepath.unlink(missing_ok=True)

    if input_type not in {"message", "url"}:
        return jsonify({
            "error": "Invalid analysis type."
        }), 400

    content = request.form.get("content", "").strip()

    if not content:
        return jsonify({
            "error": "Please enter content to analyze."
        }), 400

    if len(content) > MAX_TEXT_LENGTH:
        return jsonify({
            "error": "Input is too long. Maximum is 10,000 characters."
        }), 413

    result = analyze_input(input_type, content)

    return jsonify(result)


# ==========================================
# GENERAL ERROR HANDLER
# ==========================================

@app.errorhandler(Exception)
def handle_unexpected_error(error):

    app.logger.exception(
        "Unhandled CYVORA request error: %s",
        error
    )

    return jsonify({
        "error": "Analysis failed. Please try again."
    }), 500


# ==========================================
# LOCAL DEVELOPMENT
# ==========================================

if __name__ == "__main__":

    port = int(os.getenv("PORT", "5000"))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
