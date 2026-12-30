from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import sys

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

SRC_DIR = os.path.join(BASE_DIR, "src")
BACKEND_DIR = os.path.join(BASE_DIR, "backend")

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from risk_analyzer import analyze_url

from database import (
    init_database,
    save_scan,
    get_scan_history,
    get_dashboard_stats,
    clear_scan_history
)


app = Flask(__name__)
CORS(app)

init_database()


@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "success",
        "message": "PhishGuard API is running"
    })


@app.route("/api/scan", methods=["POST"])
def scan_url():
    if not request.is_json:
        return jsonify({
            "status": "error",
            "message": "Request must contain JSON data"
        }), 400

    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({
            "status": "error",
            "message": "URL is required"
        }), 400

    try:
        result = analyze_url(url)

        save_scan(result)

        return jsonify({
            "status": "success",
            "result": result
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


@app.route("/api/history", methods=["GET"])
def scan_history():
    try:
        history = get_scan_history()

        return jsonify({
            "status": "success",
            "history": history
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


@app.route("/api/dashboard-stats", methods=["GET"])
def dashboard_stats():
    try:
        stats = get_dashboard_stats()

        return jsonify({
            "status": "success",
            "stats": stats
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


@app.route("/api/history", methods=["DELETE"])
def delete_scan_history():
    try:
        clear_scan_history()

        return jsonify({
            "status": "success",
            "message": "Scan history cleared successfully"
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


if __name__ == "__main__":
    print("=" * 70)
    print("PHISHGUARD API SERVER")
    print("=" * 70)
    print("Server running at: http://127.0.0.1:5000")
    print("Health check:      http://127.0.0.1:5000/api/health")
    print("Scan endpoint:     POST http://127.0.0.1:5000/api/scan")
    print("History endpoint:  GET  http://127.0.0.1:5000/api/history")
    print("Dashboard stats:   GET  http://127.0.0.1:5000/api/dashboard-stats")
    print("Clear history:     DELETE http://127.0.0.1:5000/api/history")
    print("=" * 70)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )