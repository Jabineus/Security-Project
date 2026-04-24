from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app
from routes.auth import login_required
from security import queries_secure, queries_insecure

transfer_bp = Blueprint("transfer", __name__)


def _q():
    return queries_secure if current_app.config['SECURE_MODE'] else queries_insecure


@transfer_bp.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    # ─────────────────────────────────────────────────────────
    # VULNERABILITY: IDOR – sender identity taken from URL param
    #
    # INSECURE path: ?user_id=2 makes the app think the request
    # comes from user 2, allowing any authenticated user to drain
    # someone else's account by crafting the URL.
    #
    # SECURE path: sender_id always comes from the server-side
    # session which the client cannot tamper with.
    # ─────────────────────────────────────────────────────────
    if current_app.config['SECURE_MODE']:
        sender_id = session["user_id"]
    else:
        sender_id = request.args.get("user_id", session["user_id"], type=int)

    users     = _q().get_all_users()
    sender    = _q().get_user_by_id(sender_id)

    if request.method == "POST":
        receiver_username = request.form.get("receiver", "")
        amount            = request.form.get("amount", "0")
        description       = request.form.get("description", "")

        try:
            amount = float(amount)
        except ValueError:
            flash("Invalid amount.", "error")
            return render_template("transfer.html", users=users, sender=sender)

        success, message = _q().create_transfer(sender_id, receiver_username, amount, description)
        if success:
            flash(message, "success")
            return redirect(url_for("dashboard.dashboard"))
        flash(message, "error")

    return render_template("transfer.html", users=users, sender=sender)
