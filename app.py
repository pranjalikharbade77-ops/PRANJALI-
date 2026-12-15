"""
SurakshaLink — Flask Backend
============================
Run it:   python app.py          -> open http://127.0.0.1:5000

Routes:
    GET  /                -> the community UI (templates/index.html)
    GET  /api/health      -> {"status": "ok"}  (for Render / uptime checks)
    POST /api/analyze     -> the detector, as JSON

POST /api/analyze — request body (JSON):
    { "text": "<a link OR a full SMS / WhatsApp message>" }
    (the older key "url" is also accepted)

Response body (JSON) — exactly the spec shape:
    {
      "extracted_url": str | null,
      "risk_score": int, "verdict": str,
      "parsed_components": {"scheme", "subdomain", "main_domain", "path"},
      "checks": [{"rule_name", "passed", "points_added",
                  "simple_explanation"}],
      "all_urls_found": [str, ...]   # extra, helpful when a message has 2+ links
    }

No database, no login, no data is stored on the server — a scan is
checked in memory and forgotten. History lives only in the visitor's
own browser (localStorage), which the CEP demo can show as statistics.

Optional free live check: set GOOGLE_SAFE_BROWSING_API_KEY (see README.md)
to also check Google Safe Browsing. RDAP domain age and urlscan.io
reputation need no key at all.
"""

from flask import Flask, jsonify, render_template, request

from detector import analyze_url, extract_urls

app = Flask(__name__)


@app.route("/")
def home():
    """Serve the community UI."""
    return render_template("index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "service": "SurakshaLink"})


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Accepts a link OR a whole SMS. Steps:
      1. Read the pasted text.
      2. Extract every URL inside it (regex, in detector.py).
      3. Analyse the FIRST link found (and list the rest).
      4. Return the result as JSON.
    """
    data = request.get_json(silent=True) or {}
    # Accept both "text" (new) and "url" (old / simple clients).
    text = (data.get("text") or data.get("url") or "").strip()

    if not text:
        return jsonify({"error": "Please paste a link or a message first."}), 400

    urls = extract_urls(text)
    if not urls:
        return jsonify({
            "error": "No link found in what you pasted. "
                     "Please paste a link starting with http:// or https://, "
                     "or a message that contains one.",
            "extracted_url": None,
        }), 400

    # A message can contain several links — scan the first, list them all.
    result = analyze_url(urls[0])
    result["all_urls_found"] = urls
    return jsonify(result)


# Friendly error pages as JSON (so the frontend can show a plain message).
@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Page not found."}), 404


@app.errorhandler(500)
def server_error(_error):
    return jsonify({"error": "Something went wrong on the server. "
                             "Please try again."}), 500


if __name__ == "__main__":
    # host="0.0.0.0" lets phones on the same Wi-Fi open it via the
    # laptop's IP during a field visit; debug=True auto-reloads on save.
    # On Render / a host, the platform sets $PORT — see README.md.
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
