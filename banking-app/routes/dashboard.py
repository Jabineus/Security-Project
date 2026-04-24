from flask import Blueprint, render_template, session, current_app
from routes.auth import login_required
from security import queries_secure, queries_insecure

dashboard_bp = Blueprint("dashboard", __name__)


def _q():
    return queries_secure if current_app.config['SECURE_MODE'] else queries_insecure


@dashboard_bp.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]
    user    = _q().get_user_by_id(user_id)
    recent  = _q().get_recent_transactions(user_id, limit=5)
    return render_template("dashboard.html", user=user, recent_txns=recent)
