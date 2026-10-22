from flask import Blueprint, render_template
from flask_login import login_required

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/runtime")
@login_required
def runtime():
    return render_template("runtime.html")


@pages_bp.route("/privilege")
@login_required
def privilege():
    return render_template("privilege.html")


@pages_bp.route("/slsa")
@login_required
def slsa():
    return render_template("slsa.html")


@pages_bp.route("/alerts")
@login_required
def alerts():
    return render_template("alerts.html")


@pages_bp.route("/reports")
@login_required
def reports():
    return render_template("reports.html")
