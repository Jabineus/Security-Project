import os
from datetime import timedelta
from flask import Flask, redirect, request, url_for, current_app
from flask_wtf.csrf import CSRFProtect
from config import Config, SECURE_MODE
from database import close_db
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.transfer import transfer_bp
from routes.history import history_bp
from routes.admin import admin_bp

csrf = CSRFProtect()


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config['SECURE_MODE'] = SECURE_MODE

    if SECURE_MODE:
        app.permanent_session_lifetime = timedelta(seconds=Config.PERMANENT_SESSION_LIFETIME)

    csrf.init_app(app)

    app.teardown_appcontext(close_db)

    for bp in (auth_bp, dashboard_bp, transfer_bp, history_bp, admin_bp):
        app.register_blueprint(bp)

    @app.route("/toggle-mode", methods=["POST"])
    @csrf.exempt
    def toggle_mode():
        new_mode = not current_app.config['SECURE_MODE']
        current_app.config['SECURE_MODE'] = new_mode
        current_app.config['WTF_CSRF_ENABLED'] = new_mode
        if new_mode:
            current_app.permanent_session_lifetime = timedelta(seconds=Config.PERMANENT_SESSION_LIFETIME)

        env_path = os.path.join(os.path.dirname(__file__), '.env')
        try:
            with open(env_path, 'r') as f:
                lines = f.readlines()
        except FileNotFoundError:
            lines = []
        new_line = f'SECURE_MODE={"true" if new_mode else "false"}\n'
        for i, line in enumerate(lines):
            if line.startswith('SECURE_MODE='):
                lines[i] = new_line
                break
        else:
            lines.append(new_line)
        with open(env_path, 'w') as f:
            f.writelines(lines)

        return redirect(request.referrer or url_for('auth.index'))

    @app.context_processor
    def inject_globals():
        return dict(secure_mode=current_app.config['SECURE_MODE'])

    return app


app = create_app()

if __name__ == "__main__":
    # debug=True is fine for demos; never use in production
    app.run(debug=True, host="127.0.0.1", port=5000)
