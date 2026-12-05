from flask import Blueprint
bp = Blueprint("files", __name__, url_prefix="/files")

@bp.route("/<int:file_id>", methods=["GET", "DELETE"])
@login_required
def file(file_id):
    return ""

@bp.get("/public/<slug>")
def public(slug):
    return ""
