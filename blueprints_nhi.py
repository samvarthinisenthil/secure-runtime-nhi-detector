from flask import Blueprint, render_template, abort
from flask_login import login_required

from db_models import NHIIdentity

nhi_bp = Blueprint("nhi", __name__)


@nhi_bp.route("/nhi")
@login_required
def list_view():
    return render_template("nhi.html")


@nhi_bp.route("/nhi/<int:nhi_id>")
@login_required
def detail_view(nhi_id):
    nhi = NHIIdentity.query.get(nhi_id)
    if not nhi:
        abort(404)
    return render_template("nhi_detail.html", nhi=nhi)
