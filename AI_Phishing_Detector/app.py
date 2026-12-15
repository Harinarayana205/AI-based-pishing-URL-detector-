"""
Flask backend application for AI-Based Phishing URL Detection System.
Handles dashboard views, static URL scanning, ML model inference, SQLite persistence,
analytics APIs, and CSRF-protected mutations. Never opens or fetches submitted URLs.
"""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime
from typing import Any, Dict, Optional

import joblib
from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from config import Config, MODEL_METADATA_PATH, MODEL_PATH
from database import (
    delete_scan,
    get_analytics_data,
    get_dashboard_stats,
    get_scan_by_id,
    get_scan_history,
    init_db,
    insert_scan,
)
from feature_extraction import (
    FEATURE_NAMES,
    derive_risk_indicator,
    extract_url_features,
    validate_url,
)


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Application factory for Flask app."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    db_path = app.config.get("DATABASE_PATH")
    init_db(db_path=db_path)

    # Load saved ML model once on startup (never retrain inside Flask startup)
    ml_bundle = _load_saved_model()
    app.extensions["ml_bundle"] = ml_bundle

    @app.before_request
    def ensure_csrf_token() -> None:
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.context_processor
    def inject_global_context() -> Dict[str, Any]:
        return {
            "project_name": Config.PROJECT_NAME,
            "current_date": datetime.now().strftime("%B %d, %Y"),
            "csrf_token": session.get("csrf_token", ""),
            "model_version": Config.MODEL_VERSION,
        }

    def _verify_csrf() -> None:
        if not app.config.get("WTF_CSRF_ENABLED", True):
            return
        expected = session.get("csrf_token")
        submitted = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not expected or not submitted or not secrets.compare_digest(expected, submitted):
            abort(403, description="Invalid or missing CSRF token.")

    @app.route("/")
    def index():
        stats = get_dashboard_stats(db_path=db_path)
        recent_scans = get_scan_history(limit=8, db_path=db_path)
        return render_template(
            "index.html",
            active_page="dashboard",
            page_title="Security Dashboard",
            stats=stats,
            recent_scans=recent_scans,
        )

    @app.route("/scanner")
    def scanner():
        bundle = app.extensions.get("ml_bundle")
        return render_template(
            "scanner.html",
            active_page="scanner",
            page_title="URL Scanner",
            model_loaded=bundle is not None,
            model_name=bundle["model_name"]
            if bundle
            else "Heuristic Structural Engine (Model Not Trained)",
        )

    @app.route("/scan", methods=["POST"])
    def scan_url():
        _verify_csrf()
        wants_json = (
            request.is_json
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in (request.headers.get("Accept") or "")
        )

        payload = request.get_json(silent=True) if request.is_json else request.form
        raw_url = (payload or {}).get("url", "")

        is_valid, error_message, _ = validate_url(raw_url)
        if not is_valid:
            if wants_json:
                return (
                    jsonify(
                        {
                            "ok": False,
                            "prediction": "Invalid URL",
                            "error": error_message,
                        }
                    ),
                    400,
                )
            bundle = app.extensions.get("ml_bundle")
            return (
                render_template(
                    "scanner.html",
                    active_page="scanner",
                    page_title="URL Scanner",
                    error_message=error_message,
                    submitted_url=raw_url,
                    model_loaded=bundle is not None,
                    model_name=bundle["model_name"]
                    if bundle
                    else "Heuristic Structural Engine (Model Not Trained)",
                ),
                400,
            )

        extracted = extract_url_features(raw_url)
        parsed = extracted["parsed_info"]
        feature_values = extracted["feature_values"]
        feature_vector = extracted["feature_vector"]

        bundle = app.extensions.get("ml_bundle")
        model_probability: Optional[float] = None
        if bundle is not None:
            model = bundle["model"]
            if hasattr(model, "predict_proba"):
                proba = model.predict_proba([feature_vector])[0]
                classes = list(getattr(model, "classes_", [0, 1]))
                if 1 in classes:
                    phish_idx = classes.index(1)
                    model_probability = round(float(proba[phish_idx]), 4)
            model_name = bundle["model_name"]
        else:
            model_name = "Heuristic Structural Engine (Demonstration — Model Not Trained)"

        risk_score, prediction = derive_risk_indicator(
            feature_values=feature_values,
            model_probability=model_probability,
        )

        # Persist protocol alongside features so detail page always renders clean parsed fields
        enriched_features = {
            "protocol": parsed["protocol"],
            "features": extracted["feature_details"],
        }

        scan_id = insert_scan(
            submitted_url=parsed["normalized_url"],
            domain=parsed["domain"],
            hostname=parsed["hostname"],
            prediction=prediction,
            risk_score=risk_score,
            model_probability=model_probability,
            extracted_features=enriched_features["features"],
            suspicious_indicators=extracted["suspicious_indicators"],
            model_name=model_name,
            db_path=db_path,
        )

        if wants_json:
            return (
                jsonify(
                    {
                        "ok": True,
                        "scan_id": scan_id,
                        "prediction": prediction,
                        "risk_score": risk_score,
                        "model_probability": model_probability,
                        "redirect_url": url_for("scan_result", scan_id=scan_id),
                    }
                ),
                201,
            )
        return redirect(url_for("scan_result", scan_id=scan_id))

    @app.route("/scan/<int:scan_id>")
    def scan_result(scan_id: int):
        record = get_scan_by_id(scan_id, db_path=db_path)
        if record is None:
            abort(404, description="Scan record not found.")

        _, _, parsed = validate_url(record["submitted_url"])
        protocol = parsed["protocol"] if parsed else "UNKNOWN"
        return render_template(
            "result.html",
            active_page="scanner",
            page_title=f"Scan Result #{scan_id}",
            scan=record,
            protocol=protocol,
            model_version=Config.MODEL_VERSION,
        )

    @app.route("/history")
    def history():
        search = request.args.get("search", "").strip()
        prediction_filter = request.args.get("prediction", "all").strip()
        sort_order = request.args.get("sort", "desc").strip().lower()
        page = max(1, request.args.get("page", default=1, type=int))
        per_page = 15

        all_matching = get_scan_history(
            search=search,
            prediction_filter=prediction_filter,
            sort_order=sort_order,
            db_path=db_path,
        )
        total_records = len(all_matching)
        total_pages = max(1, (total_records + per_page - 1) // per_page)
        page = min(page, total_pages)
        start = (page - 1) * per_page
        scans = all_matching[start : start + per_page]

        return render_template(
            "history.html",
            active_page="history",
            page_title="Scan History",
            scans=scans,
            search=search,
            prediction_filter=prediction_filter,
            sort_order=sort_order,
            page=page,
            total_pages=total_pages,
            total_records=total_records,
        )

    @app.route("/delete/<int:scan_id>", methods=["POST"])
    def delete_scan_route(scan_id: int):
        _verify_csrf()
        wants_json = (
            request.is_json
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in (request.headers.get("Accept") or "")
        )

        deleted = delete_scan(scan_id, db_path=db_path)
        if not deleted:
            if wants_json:
                return jsonify({"ok": False, "error": "Scan record not found."}), 404
            abort(404, description="Scan record not found.")

        if wants_json:
            return jsonify({"ok": True, "deleted_id": scan_id}), 200
        return redirect(url_for("history"))

    @app.route("/analytics")
    def analytics():
        data = get_analytics_data(db_path=db_path)
        return render_template(
            "analytics.html",
            active_page="analytics",
            page_title="Security Analytics",
            analytics=data,
        )

    @app.route("/model-info")
    def model_info():
        metadata = _load_model_metadata()
        return render_template(
            "model_info.html",
            active_page="model_info",
            page_title="Model Information",
            metadata=metadata,
        )

    @app.route("/about")
    def about():
        return render_template(
            "about.html",
            active_page="about",
            page_title="About Project",
        )

    # JSON API routes
    @app.route("/api/dashboard-stats")
    def api_dashboard_stats():
        stats = get_dashboard_stats(db_path=db_path)
        return jsonify(stats), 200

    @app.route("/api/history")
    def api_history():
        search = request.args.get("search", "").strip()
        prediction_filter = request.args.get("prediction", "all").strip()
        sort_order = request.args.get("sort", "desc").strip().lower()
        limit = request.args.get("limit", default=None, type=int)
        offset = request.args.get("offset", default=0, type=int)
        records = get_scan_history(
            search=search,
            prediction_filter=prediction_filter,
            sort_order=sort_order,
            limit=limit,
            offset=offset,
            db_path=db_path,
        )
        return jsonify({"count": len(records), "scans": records}), 200

    @app.route("/api/analytics")
    def api_analytics():
        data = get_analytics_data(db_path=db_path)
        return jsonify(data), 200

    @app.errorhandler(403)
    def handle_forbidden(err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": str(err.description)}), 403
        return render_template("error.html", code=403, message=str(err.description), active_page=""), 403

    @app.errorhandler(404)
    def handle_not_found(err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": str(err.description)}), 404
        return render_template("error.html", code=404, message=str(err.description), active_page=""), 404

    @app.errorhandler(500)
    def handle_server_error(_err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": "An internal server error occurred."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                message="An unexpected server error occurred. Please try again.",
                active_page="",
            ),
            500,
        )

    return app


def _load_saved_model() -> Optional[Dict[str, Any]]:
    if not os.path.exists(MODEL_PATH):
        return None
    try:
        bundle = joblib.load(MODEL_PATH)
        if isinstance(bundle, dict) and "model" in bundle:
            if bundle.get("feature_names") != FEATURE_NAMES:
                return None
            return bundle
    except Exception:
        return None
    return None


def _load_model_metadata() -> Optional[Dict[str, Any]]:
    if not os.path.exists(MODEL_METADATA_PATH):
        return None
    try:
        with open(MODEL_METADATA_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
