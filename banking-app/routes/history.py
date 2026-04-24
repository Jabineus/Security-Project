from flask import Blueprint, render_template, request, session, current_app
from routes.auth import login_required
from security import queries_secure, queries_insecure

history_bp = Blueprint("history", __name__)


def _q():
    return queries_secure if current_app.config['SECURE_MODE'] else queries_insecure


@history_bp.route("/history")
@login_required
def history():
    # ─────────────────────────────────────────────────────────
    # VULNERABILITY: IDOR – user_id honoured from URL parameter
    #
    # INSECURE: /history?user_id=3 shows user 3's full history.
    # Any logged-in user can enumerate all accounts.
    #
    # SECURE: user_id always sourced from session; URL param ignored.
    # ─────────────────────────────────────────────────────────
    if current_app.config['SECURE_MODE']:
        user_id = session["user_id"]
    else:
        user_id = request.args.get("user_id", session["user_id"], type=int)

    transactions = _q().get_transactions(user_id)
    return render_template("history.html", transactions=transactions, viewed_user_id=user_id)
