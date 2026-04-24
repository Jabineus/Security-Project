from flask import Blueprint, render_template, current_app
from security import queries_secure, queries_insecure
from routes.auth import login_required, admin_required

admin_bp = Blueprint("admin", __name__)


def _q():
    return queries_secure if current_app.config['SECURE_MODE'] else queries_insecure


@admin_bp.route("/admin")
@login_required
@admin_required
def admin_panel():
    users = _q().get_all_users_admin()
    return render_template("admin.html", users=users)
