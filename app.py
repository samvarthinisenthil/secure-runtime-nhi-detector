import logging
import os

from flask import Flask
from extensions import db, login_manager
from config import Config

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(asctime)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("app")


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["APP_CONFIG"] = Config

    os.makedirs(os.path.join(Config.BASE_DIR, "instance"), exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)

    from db_models import User

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    from blueprints_auth import auth_bp
    from blueprints_dashboard import dashboard_bp
    from blueprints_nhi import nhi_bp
    from blueprints_pages import pages_bp
    from blueprints_api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(nhi_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    with app.app_context():
        db.create_all()
        _seed_default_user()
        _seed_collector_rows()

    return app


def _seed_default_user():
    from db_models import User

    if not User.query.first():
        admin = User(username="admin", email="admin@example.com", role="admin")
        admin.set_password("admin123")
        db.session.add(admin)
        db.session.commit()
        logger.info("Seeded default user admin/admin123 — CHANGE THIS PASSWORD")


def _seed_collector_rows():
    from db_models import CollectorStatus

    for name in ("aws", "kubernetes", "cicd", "runtime"):
        if not CollectorStatus.query.filter_by(name=name).first():
            db.session.add(CollectorStatus(name=name, status="Unavailable", last_message="Not yet run"))
    db.session.commit()


app = create_app()

if __name__ == "__main__":
    from scheduler import init_scheduler

    init_scheduler(app, Config)
    app.run(host="0.0.0.0", port=5000, debug=True)
