from flask import Flask, render_template, request, redirect, url_for, flash
from scanner import run_scan
import db

app = Flask(__name__)
app.secret_key = "dev-only-secret-change-me"  # only used to flash messages
db.init_db()

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "pass": 4}


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    target = ""
    track_summary = None
    if request.method == "POST":
        target = request.form.get("url", "")
        if target:
            result = run_scan(target)
            if result.ok:
                result.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
                track_summary = db.record_scan(result.target, result.findings)
    return render_template(
        "index.html", result=result, target=target, track_summary=track_summary
    )


@app.route("/history")
def history():
    target_filter = request.args.get("target") or None
    status_filter = request.args.get("status") or None
    issues = db.list_issues(target=target_filter, status=status_filter)
    targets = db.list_targets()
    tallies = db.counts_by_target()
    return render_template(
        "history.html",
        issues=issues,
        targets=targets,
        tallies=tallies,
        target_filter=target_filter,
        status_filter=status_filter,
    )


@app.route("/issue/<int:issue_id>/status", methods=["POST"])
def update_issue_status(issue_id):
    status = request.form.get("status")
    note = request.form.get("note", "").strip() or None
    if status in ("open", "resolved", "ignored"):
        db.set_issue_status(issue_id, status, note)
        flash(f"Issue #{issue_id} marked {status}.")
    return redirect(request.form.get("next") or url_for("history"))


if __name__ == "__main__":
    app.run(debug=True, port=5050)
