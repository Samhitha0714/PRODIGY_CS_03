"""PRODIGY_CS_03 - Local Password Complexity Checker Web Application."""

from __future__ import annotations

import logging
from flask import Flask, jsonify, render_template, request

from password_checker import evaluate_password


def create_app() -> Flask:
    """Create a privacy-preserving Flask app that never logs or saves passwords."""
    app = Flask(__name__)

    # Suppress default Werkzeug request logging to avoid any accidental trace leakage.
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    @app.after_request
    def add_no_store_headers(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.route("/", methods=["GET"])
    def index():
        return render_template("index.html")

    @app.route("/api/analyze", methods=["POST"])
    def api_analyze():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "password" not in payload:
            return jsonify({"error": "Invalid request payload."}), 400
        password = payload.get("password")
        if not isinstance(password, str):
            return jsonify({"error": "Password must be text."}), 400

        # Evaluate in memory only; never persist, cache, log, or forward.
        result = evaluate_password(password)
        return jsonify(result)

    return app


def main() -> None:
    """Launch the PRODIGY_CS_03 Password Complexity Checker."""
    app = create_app()
    print("Starting PRODIGY_CS_03 Password Complexity Checker at http://127.0.0.1:5003")
    app.run(host="127.0.0.1", port=5003, debug=False)


if __name__ == "__main__":
    main()
