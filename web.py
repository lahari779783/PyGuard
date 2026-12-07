import gzip

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from analyzer import analyze_source
from test_samples import SAFE_SAMPLE, VULNERABLE_SAMPLE


MAX_SOURCE_BYTES = 8 * 1024
SAMPLES = {"safe": SAFE_SAMPLE, "vulnerable": VULNERABLE_SAMPLE}

app = Flask(__name__, static_folder="public/assets", static_url_path="/assets")
app.config["MAX_CONTENT_LENGTH"] = 4 * MAX_SOURCE_BYTES


@app.after_request
def protect_response(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    if request.endpoint == "workbench":
        response.headers["Cache-Control"] = "no-store"
    return response


def workbench_page(source="", result=None, error=None, status=200):
    return render_template(
        "workbench.html", source=source, result=result, error=error,
        max_source_bytes=MAX_SOURCE_BYTES,
    ), status


@app.errorhandler(RequestEntityTooLarge)
def request_too_large(_error):
    return workbench_page(error="Submit up to 8 KiB of Python source.", status=413)


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.route("/", methods=["GET", "POST"])
def workbench():
    if request.method == "GET":
        return workbench_page()

    action = request.form.get("action", "scan")
    source = SAMPLES.get(action, request.form.get("source", "")).replace("\r\n", "\n")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        return request_too_large(None)
    if not source.strip():
        return workbench_page(source, error="Enter Python source to scan.", status=400)

    try:
        result = analyze_source(source)
    except RecursionError:
        return workbench_page(source, error="This snippet is too deeply nested to scan.", status=422)

    if action == "export":
        response = jsonify(
            summary=result["summary"], vulnerabilities=result["vulnerabilities"],
            syntax_error=result["syntax_error"],
        )
        filename = "pyguard-report.json"
        if response.content_length > 4_000_000:
            response.set_data(gzip.compress(response.get_data()))
            response.mimetype = "application/gzip"
            filename += ".gz"
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response

    return workbench_page(source, result)
