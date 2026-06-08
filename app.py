"""
app.py — Flask KYC Dominicana
Rutas: submit documentos, workflow de revisión, dashboard de métricas.
"""

import os
import hmac
import hashlib
from datetime import datetime, timedelta
from bson import ObjectId
from flask import (Flask, render_template, request, redirect,
                   url_for, flash, jsonify, session)
from pymongo import MongoClient, DESCENDING
from dotenv import load_dotenv
from db_setup import (get_db, encrypt_field, decrypt_field,
                      cipher, cedula_token, get_dashboard_metrics)

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret")

db = get_db()
users_col = db["users"]

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_EXT = {"jpg", "jpeg", "png", "pdf"}
DOC_TYPES = ["cedula_front", "cedula_back", "proof_of_address", "selfie", "bank_statement"]
DOC_LABELS = {
    "cedula_front":      "Cédula (frente)",
    "cedula_back":       "Cédula (reverso)",
    "proof_of_address":  "Prueba de domicilio",
    "selfie":            "Selfie con cédula",
    "bank_statement":    "Estado de cuenta",
}
REVIEWERS = ["ana.gomez", "carlos.reyes", "maria.perez", "jose.santos"]


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT


def serialize(doc: dict) -> dict:
    """Convierte ObjectId y datetime para JSON / Jinja."""
    if doc is None:
        return {}
    d = dict(doc)
    if "_id" in d:
        d["_id"] = str(d["_id"])
    for k, v in d.items():
        if isinstance(v, datetime):
            d[k] = v.strftime("%d/%m/%Y %H:%M")
        elif isinstance(v, list):
            d[k] = [serialize(i) if isinstance(i, dict) else i for i in v]
    return d


def decrypt_user(user: dict) -> dict:
    """Descifra los campos sensibles para mostrar en la UI."""
    if not user:
        return {}
    u = serialize(user)
    for enc_field, label in [
        ("cedula_enc",  "cedula"),
        ("phone_enc",   "phone"),
        ("dob_enc",     "dob"),
        ("address_enc", "address"),
    ]:
        try:
            u[label] = decrypt_field(u.get(enc_field, ""))
        except Exception:
            u[label] = "*** error al descifrar ***"
    return u


def kyc_status_badge(status):
    badges = {
        "pending":      ("⏳", "badge-pending"),
        "under_review": ("🔍", "badge-review"),
        "approved":     ("✅", "badge-approved"),
        "rejected":     ("❌", "badge-rejected"),
    }
    return badges.get(status, ("?", ""))


app.jinja_env.globals["kyc_badge"] = kyc_status_badge
app.jinja_env.globals["doc_labels"] = DOC_LABELS


# ─────────────────────────────────────────────
# Rutas principales
# ─────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


# ── Dashboard de cumplimiento ────────────────
@app.route("/dashboard")
def dashboard():
    metrics = get_dashboard_metrics(db)
    return render_template("dashboard.html", metrics=metrics)


@app.route("/api/metrics")
def api_metrics():
    """JSON endpoint para gráficas del dashboard."""
    metrics = get_dashboard_metrics(db)
    # Serializar datos para JSON
    metrics["weekly_trend"] = [
        {"label": f"Sem {d['_id']['week']}/{d['_id']['year']}",
         "new":   d["new_cases"],
         "approved": d["approved"],
         "rejected": d["rejected"]}
        for d in metrics["weekly_trend"]
    ]
    metrics["cross_data"] = [
        {"status": d["_id"]["status"],
         "risk":   d["_id"]["risk"],
         "count":  d["count"]}
        for d in metrics["cross_data"]
    ]
    metrics["doc_rejections"] = [
        {"type": d["_id"], "count": d["count"]}
        for d in metrics["doc_rejections"]
    ]
    return jsonify(metrics)


# ── Listado de usuarios ──────────────────────
@app.route("/users")
def user_list():
    status_filter = request.args.get("status", "")
    risk_filter   = request.args.get("risk", "")
    page          = int(request.args.get("page", 1))
    per_page      = 10

    query = {}
    if status_filter:
        query["kyc_status"] = status_filter
    if risk_filter:
        query["risk_level"] = risk_filter

    total = users_col.count_documents(query)
    users = list(
        users_col.find(query)
                 .sort("created_at", DESCENDING)
                 .skip((page - 1) * per_page)
                 .limit(per_page)
    )
    users = [serialize(u) for u in users]

    return render_template(
        "user_list.html",
        users=users,
        total=total,
        page=page,
        per_page=per_page,
        status_filter=status_filter,
        risk_filter=risk_filter,
        statuses=["pending", "under_review", "approved", "rejected"],
        risks=["low", "medium", "high"],
    )


# ── Detalle de usuario ───────────────────────
@app.route("/users/<user_id>")
def user_detail(user_id):
    user = users_col.find_one({"_id": ObjectId(user_id)})
    if not user:
        flash("Usuario no encontrado.", "error")
        return redirect(url_for("user_list"))

    u = decrypt_user(user)
    return render_template("user_detail.html", user=u,
                           reviewers=REVIEWERS, doc_types=DOC_TYPES)


# ── Submit de documentos (simulado) ─────────
@app.route("/submit", methods=["GET", "POST"])
def submit_document():
    """
    Simula la carga de documentos KYC.
    Guarda metadatos (sin archivo real en prod; aquí guarda localmente).
    Los datos personales sensibles se cifran antes de insertar en MongoDB.
    """
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        cedula    = request.form.get("cedula", "").strip()
        email     = request.form.get("email", "").strip()
        phone     = request.form.get("phone", "").strip()
        dob       = request.form.get("dob", "").strip()
        address   = request.form.get("address", "").strip()
        risk      = request.form.get("risk_level", "low")

        # Validaciones básicas
        if not all([full_name, cedula, email]):
            flash("Nombre, cédula y email son requeridos.", "error")
            return render_template("submit.html", doc_types=DOC_TYPES)

        # Verificar cédula duplicada (usando token HMAC)
        token = cedula_token(cedula)
        if users_col.find_one({"cedula_token": token}):
            flash("Ya existe un expediente con esa cédula.", "error")
            return render_template("submit.html", doc_types=DOC_TYPES)

        # Procesar archivos subidos (guardar metadatos)
        documents = []
        for dt in DOC_TYPES:
            file = request.files.get(f"doc_{dt}")
            if file and file.filename and allowed_file(file.filename):
                ext      = file.filename.rsplit(".", 1)[1].lower()
                safe_name = f"{dt}_{token[:8]}.{ext}"
                file_path = os.path.join(UPLOAD_FOLDER, safe_name)
                file.save(file_path)
                file.seek(0, 2)
                size = file.tell()

                documents.append({
                    "doc_type":         dt,
                    "filename":         safe_name,
                    "file_size":        size,
                    "mime_type":        file.content_type or "application/octet-stream",
                    "uploaded_at":      datetime.utcnow(),
                    "doc_status":       "uploaded",
                    "rejection_reason": None,
                })

        if not documents:
            flash("Debes cargar al menos un documento.", "error")
            return render_template("submit.html", doc_types=DOC_TYPES)

        now = datetime.utcnow()
        new_user = {
            "full_name":    full_name,
            "cedula_enc":   encrypt_field(cedula),
            "cedula_token": token,
            "email":        email,
            "phone_enc":    encrypt_field(phone),
            "dob_enc":      encrypt_field(dob),
            "address_enc":  encrypt_field(address),
            "nationality":  "Dominicana",
            "kyc_status":   "pending",
            "risk_level":   risk,
            "documents":    documents,
            "review_history": [{
                "action":      "document_submitted",
                "timestamp":   now,
                "reviewer":    "system",
                "note":        f"{len(documents)} documento(s) recibido(s)",
                "from_status": None,
                "to_status":   "pending",
            }],
            "created_at":  now,
            "updated_at":  now,
            "approved_at": None,
            "rejected_at": None,
        }

        result = users_col.insert_one(new_user)
        flash(f"✅ Expediente creado. ID: {result.inserted_id}", "success")
        return redirect(url_for("user_detail", user_id=str(result.inserted_id)))

    return render_template("submit.html", doc_types=DOC_TYPES)


# ── Workflow: cambio de estado KYC ──────────
@app.route("/users/<user_id>/update_status", methods=["POST"])
def update_status(user_id):
    """
    Cambia el estado KYC del usuario y registra la acción en review_history.
    Workflow válido:
      pending → under_review → approved | rejected
      rejected → pending (re-submit)
    """
    user = users_col.find_one({"_id": ObjectId(user_id)})
    if not user:
        return jsonify({"error": "Usuario no encontrado"}), 404

    new_status = request.form.get("new_status")
    reviewer   = request.form.get("reviewer", "sistema")
    note       = request.form.get("note", "")
    old_status = user["kyc_status"]

    # Validar transición
    valid_transitions = {
        "pending":      ["under_review"],
        "under_review": ["approved", "rejected"],
        "rejected":     ["pending"],
        "approved":     [],
    }
    if new_status not in valid_transitions.get(old_status, []):
        flash(f"Transición inválida: {old_status} → {new_status}", "error")
        return redirect(url_for("user_detail", user_id=user_id))

    now = datetime.utcnow()
    history_entry = {
        "action":      f"status_changed_to_{new_status}",
        "timestamp":   now,
        "reviewer":    reviewer,
        "note":        note or f"Estado cambiado a {new_status}",
        "from_status": old_status,
        "to_status":   new_status,
    }

    update_fields = {
        "kyc_status": new_status,
        "updated_at": now,
    }
    if new_status == "approved":
        update_fields["approved_at"] = now
    elif new_status == "rejected":
        update_fields["rejected_at"] = now

    users_col.update_one(
        {"_id": ObjectId(user_id)},
        {
            "$set":  update_fields,
            "$push": {"review_history": history_entry},
        }
    )

    flash(f"Estado actualizado: {old_status} → {new_status}", "success")
    return redirect(url_for("user_detail", user_id=user_id))


# ── Workflow: cambio de estado de documento ──
@app.route("/users/<user_id>/update_doc", methods=["POST"])
def update_doc_status(user_id):
    doc_filename  = request.form.get("filename")
    new_doc_status = request.form.get("doc_status")
    reason        = request.form.get("rejection_reason", "")

    update = {
        "documents.$.doc_status":       new_doc_status,
        "documents.$.rejection_reason": reason if new_doc_status == "rejected" else None,
        "updated_at": datetime.utcnow(),
    }

    users_col.update_one(
        {"_id": ObjectId(user_id), "documents.filename": doc_filename},
        {"$set": update}
    )

    flash(f"Documento '{doc_filename}' actualizado a '{new_doc_status}'.", "success")
    return redirect(url_for("user_detail", user_id=user_id))


# ─────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "True") == "True"
    print(f"\n🚀 KYC Dominicana corriendo en http://localhost:{port}\n")
    app.run(debug=debug, port=port)
