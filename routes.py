"""
api/routes.py — Example protected resource (personal notes).

This exists to demonstrate secure patterns on a "real" feature, not just
in auth:
  - All queries go through the ORM (parameterized -> no SQL injection)
  - Ownership is checked on every read/write (-> no IDOR, OWASP A01)
  - Output is returned as JSON, and the frontend must escape it on render
    (Jinja2 auto-escapes by default, preventing stored XSS)
"""

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity

from ..extensions import db
from ..models import db as _db  # noqa: F401 (kept for clarity of import origin)

bp = Blueprint("api", __name__, url_prefix="/api/notes")


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    body = db.Column(db.Text, nullable=False)

    def to_dict(self):
        return {"id": self.id, "title": self.title, "body": self.body}


@bp.route("", methods=["GET"])
@jwt_required()
def list_notes():
    user_id = int(get_jwt_identity())
    # SAFE: parameterized via ORM filter_by — never string-concatenated SQL.
    notes = Note.query.filter_by(owner_id=user_id).all()
    return jsonify([n.to_dict() for n in notes]), 200


@bp.route("", methods=["POST"])
@jwt_required()
def create_note():
    user_id = int(get_jwt_identity())
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()[:200]
    body = (data.get("body") or "").strip()[:5000]

    if not title or not body:
        return jsonify({"error": "title and body are required."}), 400

    note = Note(owner_id=user_id, title=title, body=body)
    db.session.add(note)
    db.session.commit()
    return jsonify(note.to_dict()), 201


@bp.route("/<int:note_id>", methods=["GET"])
@jwt_required()
def get_note(note_id):
    user_id = int(get_jwt_identity())
    note = Note.query.filter_by(id=note_id, owner_id=user_id).first()
    # Ownership check happens IN THE QUERY, not after fetching by id alone —
    # this is what prevents Insecure Direct Object Reference (IDOR): a user
    # can never even learn whether note_id belongs to someone else.
    if not note:
        return jsonify({"error": "Note not found."}), 404
    return jsonify(note.to_dict()), 200


@bp.route("/<int:note_id>", methods=["DELETE"])
@jwt_required()
def delete_note(note_id):
    user_id = int(get_jwt_identity())
    note = Note.query.filter_by(id=note_id, owner_id=user_id).first()
    if not note:
        return jsonify({"error": "Note not found."}), 404
    db.session.delete(note)
    db.session.commit()
    return jsonify({"message": "Deleted."}), 200
