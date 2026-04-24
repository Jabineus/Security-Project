from functools import wraps
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app
from security import queries_secure, queries_insecure

auth_bp = Blueprint("auth", __name__)


def _q():
    return queries_secure if current_app.config['SECURE_MODE'] else queries_insecure


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_app.config['SECURE_MODE']:
            # INSECURE: no role check — any authenticated user can access admin pages
            # Attack: log in as alice/bob/charlie and navigate to /admin directly
            return f(*args, **kwargs)
        # SECURE: enforce admin role from server-side session
        if session.get("role") != "admin":
            flash("Access denied. Admin privileges required.", "error")
            return redirect(url_for("dashboard.dashboard"))
        return f(*args, **kwargs)
    return decorated


@auth_bp.route("/")
def index():
    return redirect(url_for("dashboard.dashboard") if "user_id" in session else url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # INSECURE: no rate-limiting → unlimited brute-force attempts allowed
        # SECURE:   Flask-Limiter would cap this to e.g. 5 attempts / minute
        user = _q().get_user_by_credentials(username, password)

        if user:
            session.clear()
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["role"]     = user.get("role", "user")

            if current_app.config['SECURE_MODE']:
                # Regenerate session to prevent session-fixation attacks
                session.permanent = True

            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard.dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        email    = request.form.get("email", "")

        success, message = _q().create_user(username, password, email)
        if success:
            flash("Account created! Please log in.", "success")
            return redirect(url_for("auth.login"))
        flash(message, "error")

    return render_template("register.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
