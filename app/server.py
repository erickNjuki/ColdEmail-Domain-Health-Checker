"""
Flask front end for the deliverability checker.

Thin by design: every field on the page maps to a CheckResult produced by
checker.run_full_check. No business logic lives here.
"""

from __future__ import annotations

from dataclasses import asdict

from flask import Flask, jsonify, render_template, request

from app.checker import run_full_check

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/check")
def api_check():
    payload = request.get_json(silent=True) or {}
    domain = (payload.get("domain") or "").strip()
    selector = (payload.get("selector") or "").strip() or None

    if not domain:
        return jsonify({"error": "domain is required"}), 400

    report = run_full_check(domain, dkim_selector=selector)

    return jsonify(
        {
            "domain": report.domain,
            "score": report.score,
            "grade": report.grade,
            "checks": {
                "spf": asdict(report.spf),
                "dmarc": asdict(report.dmarc),
                "dkim": asdict(report.dkim),
                "mx": asdict(report.mx),
                "blacklist": asdict(report.blacklist),
            },
        }
    )


if __name__ == "__main__":
    app.run(debug=True, port=5050)
