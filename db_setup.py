"""
db_setup.py — Inicialización de MongoDB para KYC Dominicana
Crea colecciones, índices, seed de 30 usuarios y discute cifrado.
"""

import os
import random
from datetime import datetime, timedelta
from pymongo import MongoClient, ASCENDING, DESCENDING, IndexModel
from pymongo.errors import CollectionInvalid
from faker import Faker
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

# ─────────────────────────────────────────────
# Configuración
# ─────────────────────────────────────────────
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
DB_NAME   = os.getenv("MONGO_DB",  "kyc_dominicana")
ENC_KEY   = os.getenv("ENCRYPTION_KEY", "")

fake = Faker("es_ES")   # Faker con locale español (nombres hispanos)
random.seed(42)


# ─────────────────────────────────────────────
# Cifrado de campos sensibles
# ─────────────────────────────────────────────
def get_cipher():
    """
    Retorna un objeto Fernet para cifrar/descifrar.
    Si ENCRYPTION_KEY no está definida en .env, genera una temporal
    y la imprime para que el usuario la copie en .env.

    PRIVACIDAD Y CIFRADO — Discusión técnica:
    ─────────────────────────────────────────
    Regulación aplicable en RD:
      • Ley 172-13 sobre protección de datos personales.
      • Norma SIBOIF / SB sobre KYC y AML (Circular SB: No. 011/14 y afines).
      • Recomendaciones GAFI (FATF) para identificación de clientes.

    Campos que DEBEN cifrarse en reposo (at-rest):
      • cédula / número de identidad         → Fernet AES-128-CBC
      • fecha de nacimiento                  → Fernet
      • dirección completa                   → Fernet
      • número de teléfono                   → Fernet

    Campos que pueden quedarse en claro (necesarios para búsquedas/índices):
      • kyc_status, created_at, reviewer_id  → sin cifrar
      • nombre completo                      → hash SHA-256 para búsqueda
                                               + texto cifrado para display

    Estrategia recomendada (producción):
      1. AWS KMS / Azure Key Vault para gestión de claves (no .env).
      2. Rotación de claves cada 90 días con re-cifrado progresivo.
      3. Campo "key_version" en cada documento para facilitar rotación.
      4. Índices sobre campos cifrados → usar tokens determinísticos (HMAC)
         en un campo auxiliar "_cedula_token" para búsqueda exacta.
      5. MongoDB Client-Side Field Level Encryption (CSFLE) en producción
         con MongoDB 6+ elimina la necesidad de cifrado manual en app layer.
    """
    key = ENC_KEY.encode() if ENC_KEY and ENC_KEY != "your-fernet-key-here" else None
    if not key:
        key = Fernet.generate_key()
        print("⚠️  ENCRYPTION_KEY no definida. Clave temporal generada:")
        print(f"   ENCRYPTION_KEY={key.decode()}")
        print("   Cópiala en tu archivo .env\n")
    return Fernet(key)


cipher = get_cipher()


def encrypt_field(value: str) -> str:
    """Cifra un string y retorna el token base64."""
    return cipher.encrypt(value.encode()).decode()


def decrypt_field(token: str) -> str:
    """Descifra un token Fernet y retorna el string original."""
    return cipher.decrypt(token.encode()).decode()


# ─────────────────────────────────────────────
# Conexión y creación de colecciones con schema
# ─────────────────────────────────────────────
def get_db():
    client = MongoClient(MONGO_URI)
    return client[DB_NAME]


def create_collections(db):
    """
    Crea colecciones con JSON Schema Validation (MongoDB 3.6+).
    Sub-documentos: cada usuario lleva embedded su lista de documentos
    y su historial de revisiones.
    """

    # ── Colección: users ──────────────────────────────────────────────
    users_validator = {
        "$jsonSchema": {
            "bsonType": "object",
            "required": ["full_name", "cedula_enc", "email", "kyc_status", "created_at"],
            "properties": {
                "full_name": {
                    "bsonType": "string",
                    "description": "Nombre completo del cliente"
                },
                # cedula_enc: almacenado cifrado con Fernet
                "cedula_enc": {
                    "bsonType": "string",
                    "description": "Cédula cifrada con Fernet AES-128"
                },
                # token determinístico (HMAC) para búsqueda por cédula sin descifrar
                "cedula_token": {
                    "bsonType": "string",
                    "description": "Token HMAC de la cédula para búsquedas"
                },
                "email": {
                    "bsonType": "string"
                },
                "phone_enc": {
                    "bsonType": "string",
                    "description": "Teléfono cifrado"
                },
                "dob_enc": {
                    "bsonType": "string",
                    "description": "Fecha de nacimiento cifrada"
                },
                "address_enc": {
                    "bsonType": "string",
                    "description": "Dirección cifrada"
                },
                "nationality": {
                    "bsonType": "string"
                },
                "kyc_status": {
                    "bsonType": "string",
                    "enum": ["pending", "under_review", "approved", "rejected"],
                    "description": "Estado KYC del cliente"
                },
                "risk_level": {
                    "bsonType": "string",
                    "enum": ["low", "medium", "high"],
                    "description": "Nivel de riesgo AML"
                },
                # Sub-documento: documentos cargados
                "documents": {
                    "bsonType": "array",
                    "items": {
                        "bsonType": "object",
                        "required": ["doc_type", "filename", "uploaded_at", "doc_status"],
                        "properties": {
                            "doc_type": {
                                "bsonType": "string",
                                "enum": ["cedula_front", "cedula_back", "proof_of_address",
                                         "selfie", "bank_statement"]
                            },
                            "filename":    {"bsonType": "string"},
                            "file_size":   {"bsonType": "int"},
                            "mime_type":   {"bsonType": "string"},
                            "uploaded_at": {"bsonType": "date"},
                            "doc_status": {
                                "bsonType": "string",
                                "enum": ["uploaded", "verified", "rejected"]
                            },
                            "rejection_reason": {"bsonType": ["string", "null"]}
                        }
                    }
                },
                # Sub-documento: historial de revisiones (audit trail)
                "review_history": {
                    "bsonType": "array",
                    "items": {
                        "bsonType": "object",
                        "required": ["action", "timestamp", "reviewer"],
                        "properties": {
                            "action":    {"bsonType": "string"},
                            "timestamp": {"bsonType": "date"},
                            "reviewer":  {"bsonType": "string"},
                            "note":      {"bsonType": ["string", "null"]},
                            "from_status": {"bsonType": ["string", "null"]},
                            "to_status":   {"bsonType": ["string", "null"]}
                        }
                    }
                },
                "created_at":    {"bsonType": "date"},
                "updated_at":    {"bsonType": "date"},
                "approved_at":   {"bsonType": ["date", "null"]},
                "rejected_at":   {"bsonType": ["date", "null"]}
            }
        }
    }

    for col_name, validator in [("users", users_validator)]:
        try:
            db.create_collection(col_name, validator=validator)
            print(f"✅ Colección '{col_name}' creada con schema validation.")
        except CollectionInvalid:
            print(f"ℹ️  Colección '{col_name}' ya existe — actualizando validator...")
            db.command("collMod", col_name, validator=validator)


def create_indexes(db):
    """
    Índices compuestos y simples para optimizar:
    - Búsquedas por estado KYC
    - Filtros por fechas
    - Búsqueda segura por cédula (token HMAC)
    - TTL opcional para documentos temporales

    ESTRATEGIA DE ÍNDICES:
    ─────────────────────
    1. (kyc_status, created_at) DESC  → listado de cola de revisión
    2. (kyc_status, risk_level)       → filtro combinado para compliance
    3. cedula_token UNIQUE            → búsqueda por cédula sin exponer dato en claro
    4. created_at DESC                → dashboard de métricas por período
    5. updated_at DESC                → alertas de documentos estancados
    """
    users = db["users"]

    indexes = [
        IndexModel([("kyc_status", ASCENDING), ("created_at", DESCENDING)],
                   name="idx_status_created"),
        IndexModel([("kyc_status", ASCENDING), ("risk_level", ASCENDING)],
                   name="idx_status_risk"),
        IndexModel([("cedula_token", ASCENDING)],
                   name="idx_cedula_token", unique=True),
        IndexModel([("created_at", DESCENDING)],
                   name="idx_created_at"),
        IndexModel([("updated_at", DESCENDING)],
                   name="idx_updated_at"),
        IndexModel([("email", ASCENDING)],
                   name="idx_email", unique=True),
        # Índice sobre campo de array (sub-documento)
        IndexModel([("documents.doc_type", ASCENDING), ("documents.doc_status", ASCENDING)],
                   name="idx_doc_type_status"),
    ]

    users.create_indexes(indexes)
    print("✅ Índices creados en colección 'users'.")
    print("   Índices activos:")
    for idx in users.index_information():
        print(f"   • {idx}")


# ─────────────────────────────────────────────
# Helpers para seed
# ─────────────────────────────────────────────
def cedula_token(cedula: str) -> str:
    """
    HMAC-SHA256 determinístico para permitir búsqueda exacta por cédula
    sin almacenar el valor en claro ni usar cifrado no-determinístico.
    """
    import hmac, hashlib
    secret = (ENC_KEY or "temporal-hmac-key").encode()
    return hmac.new(secret, cedula.encode(), hashlib.sha256).hexdigest()


def random_cedula():
    """Genera una cédula dominicana simulada: XXX-XXXXXXX-X"""
    p1 = str(random.randint(1, 231)).zfill(3)
    p2 = str(random.randint(1000000, 9999999))
    p3 = str(random.randint(0, 9))
    return f"{p1}-{p2}-{p3}"


def random_docs(kyc_status: str) -> list:
    """Genera sub-documentos de archivos según el estado KYC."""
    doc_types = ["cedula_front", "cedula_back", "proof_of_address"]
    if kyc_status in ("approved", "rejected"):
        doc_types.append("selfie")

    docs = []
    for dt in doc_types:
        doc_status = (
            "verified" if kyc_status == "approved"
            else "rejected" if kyc_status == "rejected" and random.random() < 0.4
            else "uploaded"
        )
        docs.append({
            "doc_type":         dt,
            "filename":         f"{dt}_{fake.uuid4()[:8]}.jpg",
            "file_size":        random.randint(100_000, 2_000_000),
            "mime_type":        "image/jpeg",
            "uploaded_at":      fake.date_time_between("-90d", "-1d"),
            "doc_status":       doc_status,
            "rejection_reason": "Imagen borrosa" if doc_status == "rejected" else None,
        })
    return docs


def random_history(kyc_status: str, created_at: datetime) -> list:
    """Genera historial de revisiones coherente con el estado final."""
    history = [{
        "action":      "document_submitted",
        "timestamp":   created_at + timedelta(minutes=random.randint(5, 60)),
        "reviewer":    "system",
        "note":        "Documentos recibidos automáticamente",
        "from_status": None,
        "to_status":   "pending",
    }]

    if kyc_status in ("under_review", "approved", "rejected"):
        history.append({
            "action":      "review_started",
            "timestamp":   created_at + timedelta(hours=random.randint(1, 48)),
            "reviewer":    random.choice(["ana.gomez", "carlos.reyes", "maria.perez"]),
            "note":        "Inicio de revisión manual",
            "from_status": "pending",
            "to_status":   "under_review",
        })

    if kyc_status == "approved":
        history.append({
            "action":      "kyc_approved",
            "timestamp":   created_at + timedelta(days=random.randint(1, 7)),
            "reviewer":    random.choice(["ana.gomez", "carlos.reyes"]),
            "note":        "Documentos válidos. Identidad verificada.",
            "from_status": "under_review",
            "to_status":   "approved",
        })
    elif kyc_status == "rejected":
        history.append({
            "action":      "kyc_rejected",
            "timestamp":   created_at + timedelta(days=random.randint(1, 5)),
            "reviewer":    random.choice(["carlos.reyes", "maria.perez"]),
            "note":        random.choice([
                "Cédula vencida",
                "Prueba de domicilio mayor a 90 días",
                "Imagen ilegible",
                "Datos inconsistentes con registros JCE",
            ]),
            "from_status": "under_review",
            "to_status":   "rejected",
        })

    return history


# ─────────────────────────────────────────────
# Seed: 30 usuarios
# ─────────────────────────────────────────────
def seed_users(db):
    users_col = db["users"]

    if users_col.count_documents({}) >= 30:
        print("ℹ️  Ya existen ≥30 usuarios. Seed omitido.")
        return

    # Distribución de estados KYC
    statuses = (
        ["pending"] * 8 +
        ["under_review"] * 7 +
        ["approved"] * 10 +
        ["rejected"] * 5
    )
    random.shuffle(statuses)

    risk_levels = ["low"] * 15 + ["medium"] * 10 + ["high"] * 5
    random.shuffle(risk_levels)

    users = []
    used_emails = set()
    used_tokens = set()

    for i in range(30):
        status     = statuses[i]
        risk       = risk_levels[i]
        cedula_raw = random_cedula()
        token      = cedula_token(cedula_raw)

        # Garantizar unicidad en seed
        while token in used_tokens:
            cedula_raw = random_cedula()
            token      = cedula_token(cedula_raw)
        used_tokens.add(token)

        email = fake.email()
        while email in used_emails:
            email = fake.email()
        used_emails.add(email)

        created = fake.date_time_between("-120d", "-10d")
        approved_at = None
        rejected_at = None

        if status == "approved":
            approved_at = created + timedelta(days=random.randint(1, 7))
        elif status == "rejected":
            rejected_at = created + timedelta(days=random.randint(1, 5))

        doc = {
            "full_name":    fake.name(),
            # Campos sensibles cifrados
            "cedula_enc":   encrypt_field(cedula_raw),
            "cedula_token": token,           # para búsqueda segura
            "email":        email,           # índice único, no se cifra aquí
            "phone_enc":    encrypt_field(fake.phone_number()),
            "dob_enc":      encrypt_field(str(fake.date_of_birth(minimum_age=18, maximum_age=75))),
            "address_enc":  encrypt_field(fake.address().replace("\n", ", ")),
            "nationality":  "Dominicana",
            "kyc_status":   status,
            "risk_level":   risk,
            "documents":    random_docs(status),
            "review_history": random_history(status, created),
            "created_at":   created,
            "updated_at":   created + timedelta(hours=random.randint(1, 72)),
            "approved_at":  approved_at,
            "rejected_at":  rejected_at,
        }
        users.append(doc)

    users_col.insert_many(users)
    print(f"✅ {len(users)} usuarios insertados con datos cifrados.")

    # Resumen por estado
    for st in ["pending", "under_review", "approved", "rejected"]:
        n = sum(1 for u in users if u["kyc_status"] == st)
        print(f"   • {st}: {n}")


# ─────────────────────────────────────────────
# Pipeline de agregación para métricas (dashboard)
# ─────────────────────────────────────────────
def get_dashboard_metrics(db) -> dict:
    """
    Pipeline de agregación MongoDB para el dashboard de cumplimiento.

    Retorna:
      - Totales por estado KYC
      - Distribución por nivel de riesgo
      - Tiempo promedio de aprobación (días)
      - Documentos pendientes de revisión
      - Tendencia semanal de nuevos casos (últimas 8 semanas)
    """
    users = db["users"]

    # ── 1. Totales por estado ────────────────────────────────────────
    status_pipeline = [
        {"$group": {
            "_id":   "$kyc_status",
            "count": {"$sum": 1}
        }},
        {"$sort": {"_id": 1}}
    ]
    status_counts = {d["_id"]: d["count"]
                     for d in users.aggregate(status_pipeline)}

    # ── 2. Distribución por riesgo ───────────────────────────────────
    risk_pipeline = [
        {"$group": {
            "_id":   "$risk_level",
            "count": {"$sum": 1}
        }}
    ]
    risk_counts = {d["_id"]: d["count"]
                   for d in users.aggregate(risk_pipeline)}

    # ── 3. Tiempo promedio aprobación (días) ─────────────────────────
    approval_pipeline = [
        {"$match": {
            "kyc_status": "approved",
            "approved_at": {"$ne": None}
        }},
        {"$project": {
            "days_to_approve": {
                "$divide": [
                    {"$subtract": ["$approved_at", "$created_at"]},
                    1000 * 60 * 60 * 24   # ms → días
                ]
            }
        }},
        {"$group": {
            "_id": None,
            "avg_days": {"$avg": "$days_to_approve"},
            "min_days": {"$min": "$days_to_approve"},
            "max_days": {"$max": "$days_to_approve"},
        }}
    ]
    approval_stats = list(users.aggregate(approval_pipeline))
    approval_avg = round(approval_stats[0]["avg_days"], 1) if approval_stats else 0

    # ── 4. Usuarios por riesgo y estado (tabla cruzada) ─────────────
    cross_pipeline = [
        {"$group": {
            "_id": {
                "status": "$kyc_status",
                "risk":   "$risk_level"
            },
            "count": {"$sum": 1}
        }},
        {"$sort": {"_id.status": 1, "_id.risk": 1}}
    ]
    cross_data = list(users.aggregate(cross_pipeline))

    # ── 5. Tendencia semanal (últimas 8 semanas) ─────────────────────
    weekly_pipeline = [
        {"$match": {
            "created_at": {
                "$gte": datetime.utcnow() - timedelta(weeks=8)
            }
        }},
        {"$group": {
            "_id": {
                "year": {"$isoWeekYear": "$created_at"},
                "week": {"$isoWeek":     "$created_at"}
            },
            "new_cases":  {"$sum": 1},
            "approved":   {"$sum": {"$cond": [{"$eq": ["$kyc_status", "approved"]}, 1, 0]}},
            "rejected":   {"$sum": {"$cond": [{"$eq": ["$kyc_status", "rejected"]}, 1, 0]}},
        }},
        {"$sort": {"_id.year": 1, "_id.week": 1}}
    ]
    weekly_trend = list(users.aggregate(weekly_pipeline))

    # ── 6. Documentos más frecuentes rechazados ──────────────────────
    doc_rejection_pipeline = [
        {"$unwind": "$documents"},
        {"$match":  {"documents.doc_status": "rejected"}},
        {"$group": {
            "_id":   "$documents.doc_type",
            "count": {"$sum": 1}
        }},
        {"$sort": {"count": -1}}
    ]
    doc_rejections = list(users.aggregate(doc_rejection_pipeline))

    return {
        "status_counts":  status_counts,
        "risk_counts":    risk_counts,
        "approval_avg_days": approval_avg,
        "cross_data":     cross_data,
        "weekly_trend":   weekly_trend,
        "doc_rejections": doc_rejections,
        "total_users":    sum(status_counts.values()),
    }


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 55)
    print(" KYC Dominicana — Inicialización de Base de Datos")
    print("=" * 55)

    db = get_db()
    print(f"\n📦 Conectado a: {MONGO_URI}{DB_NAME}\n")

    create_collections(db)
    create_indexes(db)
    seed_users(db)

    print("\n📊 Métricas de prueba (pipeline de agregación):")
    metrics = get_dashboard_metrics(db)
    print(f"   Total usuarios : {metrics['total_users']}")
    print(f"   Por estado     : {metrics['status_counts']}")
    print(f"   Por riesgo     : {metrics['risk_counts']}")
    print(f"   Promedio aprobación: {metrics['approval_avg_days']} días")
    print("\n✅ Base de datos lista.\n")
