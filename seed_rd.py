"""
seed_rd.py — Script de seed: 100 usuarios dominicanos
Borra la colección 'users' e inserta 100 nuevos registros con:
  - Nombres y apellidos típicos de República Dominicana
  - Direcciones reales de ciudades/barrios dominicanos
  - Cédulas, teléfonos y datos personales simulados
  - Campos sensibles cifrados con Fernet (misma clave del .env)
  - Distribución realista de estados KYC y niveles de riesgo
"""

import os
import random
import hmac
import hashlib
from datetime import datetime, timedelta
from pymongo import MongoClient
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
DB_NAME   = os.getenv("MONGO_DB",  "kyc_dominicana")
ENC_KEY   = os.getenv("ENCRYPTION_KEY", "")

random.seed(2024)

# ─────────────────────────────────────────────
# Cifrado
# ─────────────────────────────────────────────
if not ENC_KEY or ENC_KEY == "your-fernet-key-here":
    raise SystemExit(
        "❌ ERROR: Define ENCRYPTION_KEY en tu archivo .env antes de ejecutar este script.\n"
        "   Usa la misma clave con la que inicializaste la base de datos."
    )

cipher = Fernet(ENC_KEY.encode())

def encrypt_field(value: str) -> str:
    return cipher.encrypt(value.encode()).decode()

def cedula_token(cedula: str) -> str:
    return hmac.new(ENC_KEY.encode(), cedula.encode(), hashlib.sha256).hexdigest()


# ─────────────────────────────────────────────
# Datos dominicanos
# ─────────────────────────────────────────────

NOMBRES_MASCULINOS = [
    "Juan", "Carlos", "José", "Miguel", "Luis", "Ángel", "Pedro",
    "Ramón", "Rafael", "Manuel", "Francisco", "Antonio", "Jorge",
    "Roberto", "Víctor", "Fernando", "Pablo", "Héctor", "Gustavo",
    "Alejandro", "Diego", "Richard", "Wilmer", "Yohan", "Kelvin",
    "Jonathan", "Cristian", "Andrés", "Elvin", "Willy", "Bienvenido",
    "Radhamés", "Yoelvis", "Leandro", "Delfín", "Amaury", "Yunior",
    "Maicol", "Erving", "Kendy"
]

NOMBRES_FEMENINOS = [
    "María", "Ana", "Carmen", "Rosa", "Laura", "Isabel", "Paola",
    "Yesenia", "Karina", "Génesis", "Yahaira", "Milagros", "Dulce",
    "Franchesca", "Lissette", "Yanira", "Noelia", "Estefany",
    "Marisol", "Betania", "Yokasta", "Yuleisy", "Wendy", "Nurys",
    "Altagracia", "Esperanza", "Guadalupe", "Catalina", "Inmaculada",
    "Pamela", "Rosario", "Yudelka", "Massiel", "Daysi", "Elsa",
    "Luisa", "Valentina", "Adriana", "Samantha", "Nathaly"
]

APELLIDOS = [
    "Martínez", "García", "Rodríguez", "Pérez", "López", "González",
    "Hernández", "Díaz", "Torres", "Vargas", "Reyes", "Jiménez",
    "Sánchez", "Mora", "Castillo", "Ramírez", "Núñez", "Taveras",
    "Medina", "Disla", "Almonte", "Féliz", "Marte", "Peña", "Pichardo",
    "Morel", "Paulino", "Encarnación", "Arias", "De la Cruz", "Mateo",
    "Bautista", "Figueroa", "Cabrera", "Ferreras", "Ogando", "Tejada",
    "Guerrero", "Familia", "Santana", "Polanco", "Vásquez", "Montero",
    "Belliard", "Rosario", "Cuevas", "Toribio", "Valdez", "Noboa",
    "Lugo", "Méndez", "Inoa", "Piña", "Then", "Roa", "Bueno",
    "Troncoso", "Estrella", "Batista", "Cuello", "Del Rosario"
]

# Direcciones reales por provincia/ciudad de RD
DIRECCIONES_RD = [
    # Santo Domingo
    "Calle El Conde #45, Zona Colonial, Santo Domingo",
    "Av. Independencia #230, Gazcue, Santo Domingo",
    "Calle Padre Billini #12, Zona Colonial, Santo Domingo",
    "Av. Máximo Gómez #78, Santo Domingo",
    "Calle Las Damas #9, Zona Colonial, Santo Domingo",
    "Calle José Reyes #55, Villa Consuelo, Santo Domingo",
    "Av. John F. Kennedy #410, Santo Domingo",
    "Calle Restauración #102, Barrio Obrero, Santo Domingo",
    "Av. Tiradentes #310, Naco, Santo Domingo",
    "Calle Pasteur #88, Gazcue, Santo Domingo",
    "Calle 27 de Febrero #65, Los Prados, Santo Domingo",
    "Av. Sarasota #120, Bella Vista, Santo Domingo",
    "Calle El Beaterio #7, Zona Colonial, Santo Domingo",
    "Av. Luperón #305, Cristo Rey, Santo Domingo",
    "Calle Mercedes #34, Zona Colonial, Santo Domingo",

    # Santo Domingo Este
    "Av. San Vicente de Paúl #220, Los Mina, Santo Domingo Este",
    "Calle 1ra #15, Ensanche Ozama, Santo Domingo Este",
    "Av. Las Américas Km 12, Boca Chica, Santo Domingo Este",
    "Calle Principal #88, La Victoria, Santo Domingo Este",
    "Av. Ecológica #45, Los Frailes, Santo Domingo Este",
    "Calle 4ta #32, Villa Duarte, Santo Domingo Este",
    "Av. Charles de Gaulle #180, San Isidro, Santo Domingo Este",

    # Santo Domingo Norte
    "Calle Principal #12, Villa Mella, Santo Domingo Norte",
    "Av. Hermanas Mirabal #67, Sabana Perdida, Santo Domingo Norte",
    "Calle 5ta #23, Los Alcarrizos, Santo Domingo Norte",
    "Av. Jacobo Majluta #310, Los Alcarrizos, Santo Domingo Norte",

    # Santiago
    "Calle del Sol #112, Santiago de los Caballeros",
    "Av. Juan Pablo Duarte #450, Santiago",
    "Calle Beller #38, Santiago de los Caballeros",
    "Av. Circunvalación #200, Los Jardines, Santiago",
    "Calle Mella #75, Centro, Santiago de los Caballeros",
    "Urbanización Los Almendros, Santiago",
    "Av. Las Carreras #90, Santiago",
    "Calle Cuba #44, Santiago de los Caballeros",
    "Residencial Villa del Rey, Santiago",

    # La Romana
    "Calle Francisco del Rosario Sánchez #23, La Romana",
    "Av. Libertad #130, La Romana",
    "Calle Duarte #56, La Romana",
    "Residencial Esperanza #8, La Romana",

    # San Pedro de Macorís
    "Calle Ramón Castillo #40, San Pedro de Macorís",
    "Av. Charro #115, San Pedro de Macorís",
    "Calle Independencia #78, San Pedro de Macorís",

    # Puerto Plata
    "Calle Beller #22, Puerto Plata",
    "Av. Circunvalación Norte #55, Puerto Plata",
    "Calle Duarte #90, Puerto Plata",
    "Residencial Los Mangos #14, Puerto Plata",

    # San Cristóbal
    "Calle Constitución #33, San Cristóbal",
    "Av. Enriquillo #70, San Cristóbal",
    "Calle Palo Hincado #18, San Cristóbal",

    # La Vega
    "Calle Presidente Vasquez #55, La Vega",
    "Av. Rivas #122, La Vega",
    "Calle General Cabrera #8, La Vega",
    "Urbanización Nueva Esperanza, La Vega",

    # Higüey
    "Calle Altagracia #30, Higüey",
    "Av. Libertad #88, Higüey, La Altagracia",
    "Calle Anacaona #12, Higüey",

    # San Francisco de Macorís
    "Calle Colón #45, San Francisco de Macorís",
    "Av. 27 de Febrero #200, San Francisco de Macorís",
    "Calle Sánchez #67, San Francisco de Macorís",

    # Moca
    "Calle Espaillat #33, Moca, Espaillat",
    "Av. Duarte #110, Moca",

    # Barahona
    "Calle Jaime Mota #20, Barahona",
    "Av. Enriquillo #55, Barahona",

    # Azua
    "Calle Duarte #40, Azua de Compostela",
    "Av. Independencia #88, Azua",

    # Bonao
    "Calle Mella #15, Bonao, Monseñor Nouel",
    "Av. Libre #60, Bonao",

    # Nagua
    "Calle Colón #25, Nagua, María Trinidad Sánchez",
    "Av. Duarte #44, Nagua",

    # Cotui
    "Calle General Santana #12, Cotuí, Sánchez Ramírez",

    # Monte Cristi
    "Calle Rodríguez Camargo #8, Monte Cristi",

    # Dajabón
    "Calle Presidente Henríquez #5, Dajabón",

    # Elías Piña
    "Calle Duarte #3, Comendador, Elías Piña",

    # Residenciales / urbanizaciones populares
    "Residencial Palma Real, Autopista Duarte Km 9, Santo Domingo",
    "Urbanización Fernández, Calle 8 #22, Santiago",
    "Torre Piantini, Apt 4B, Av. Gustavo Mejía Ricart, Piantini, Santo Domingo",
    "Residencial Las Colinas, Calle 3ra #7, Santiago",
    "Cond. Vista al Mar, Ap. 12A, Av. George Washington, Santo Domingo",
    "Sector La Zurza, Calle Principal #90, Santo Domingo Norte",
    "Barrio Simón Bolívar, Calle 6 #44, Santo Domingo",
    "Los Ríos, Calle 12 #30, Santo Domingo Oeste",
    "Urbanización Tropical, Calle Roble #5, Santiago",
    "Ensanche La Fe, Calle A #18, Santo Domingo Este",
]

DOMINIOS_EMAIL = [
    "gmail.com", "hotmail.com", "yahoo.com", "outlook.com",
    "claro.net.do", "tricom.net", "orange.net.do"
]

REVISORES = ["ana.gomez", "carlos.reyes", "maria.perez", "jose.santos", "pedro.taveras"]

# ─────────────────────────────────────────────
# Generadores
# ─────────────────────────────────────────────

def gen_nombre():
    genero = random.choice(["M", "F"])
    if genero == "M":
        nombre = random.choice(NOMBRES_MASCULINOS)
        # Algunos llevan doble nombre
        if random.random() < 0.3:
            nombre += " " + random.choice(NOMBRES_MASCULINOS)
    else:
        nombre = random.choice(NOMBRES_FEMENINOS)
        if random.random() < 0.3:
            nombre += " " + random.choice(NOMBRES_FEMENINOS)

    apellido1 = random.choice(APELLIDOS)
    apellido2 = random.choice(APELLIDOS)
    return f"{nombre} {apellido1} {apellido2}"


def gen_cedula():
    """Cédula dominicana: XXX-XXXXXXX-X"""
    # Códigos de provincia válidos en RD: 001–232
    prov = str(random.randint(1, 232)).zfill(3)
    seq  = str(random.randint(1000000, 9999999))
    dig  = str(random.randint(0, 9))
    return f"{prov}-{seq}-{dig}"


def gen_telefono():
    """Teléfonos dominicanos: 809, 829, 849"""
    area = random.choice(["809", "829", "849"])
    num  = random.randint(2000000, 9999999)
    return f"{area}-{str(num)[:3]}-{str(num)[3:]}"


def gen_email(nombre: str) -> str:
    partes = nombre.lower().split()
    base = partes[0] + random.choice([".", "_", ""]) + partes[-1]
    base = base.replace("á","a").replace("é","e").replace("í","i") \
               .replace("ó","o").replace("ú","u").replace("ñ","n")
    sufijo = str(random.randint(1, 999)) if random.random() < 0.5 else ""
    dominio = random.choice(DOMINIOS_EMAIL)
    return f"{base}{sufijo}@{dominio}"


def gen_fecha_nacimiento():
    """Entre 18 y 75 años."""
    hoy = datetime.now()
    anios = random.randint(18, 75)
    base  = hoy.replace(year=hoy.year - anios)
    delta = timedelta(days=random.randint(0, 364))
    dob   = base - delta
    return dob.strftime("%Y-%m-%d")


def gen_documentos(kyc_status: str) -> list:
    tipos = ["cedula_front", "cedula_back", "proof_of_address"]
    if kyc_status in ("approved", "rejected", "under_review"):
        tipos.append("selfie")
    if kyc_status == "approved" and random.random() < 0.4:
        tipos.append("bank_statement")

    docs = []
    for dt in tipos:
        if kyc_status == "approved":
            doc_status = "verified"
        elif kyc_status == "rejected" and random.random() < 0.5:
            doc_status = "rejected"
        else:
            doc_status = "uploaded"

        razones_rechazo = [
            "Imagen borrosa o ilegible",
            "Documento vencido",
            "Prueba de domicilio mayor a 90 días",
            "Datos no coinciden con JCE",
            "Foto de pantalla no aceptada",
            "Iluminación insuficiente en selfie",
        ]

        docs.append({
            "doc_type":         dt,
            "filename":         f"{dt}_{random.randint(10000,99999)}.jpg",
            "file_size":        random.randint(80_000, 3_000_000),
            "mime_type":        "image/jpeg",
            "uploaded_at":      datetime.utcnow() - timedelta(days=random.randint(1, 90)),
            "doc_status":       doc_status,
            "rejection_reason": random.choice(razones_rechazo) if doc_status == "rejected" else None,
        })
    return docs


def gen_historial(kyc_status: str, created_at: datetime) -> list:
    history = [{
        "action":      "document_submitted",
        "timestamp":   created_at + timedelta(minutes=random.randint(5, 120)),
        "reviewer":    "system",
        "note":        "Documentos recibidos vía portal web",
        "from_status": None,
        "to_status":   "pending",
    }]

    if kyc_status in ("under_review", "approved", "rejected"):
        history.append({
            "action":      "review_started",
            "timestamp":   created_at + timedelta(hours=random.randint(2, 72)),
            "reviewer":    random.choice(REVISORES),
            "note":        "Expediente asignado para revisión manual",
            "from_status": "pending",
            "to_status":   "under_review",
        })

    if kyc_status == "approved":
        history.append({
            "action":      "kyc_approved",
            "timestamp":   created_at + timedelta(days=random.randint(1, 10)),
            "reviewer":    random.choice(REVISORES),
            "note":        random.choice([
                "Identidad verificada con JCE. Documentos en orden.",
                "Todos los documentos válidos. Cliente aprobado.",
                "Verificación biométrica exitosa.",
                "Prueba de domicilio aceptada. KYC completado.",
            ]),
            "from_status": "under_review",
            "to_status":   "approved",
        })

    elif kyc_status == "rejected":
        history.append({
            "action":      "kyc_rejected",
            "timestamp":   created_at + timedelta(days=random.randint(1, 7)),
            "reviewer":    random.choice(REVISORES),
            "note":        random.choice([
                "Cédula no encontrada en registros JCE.",
                "Prueba de domicilio vencida (mayor a 90 días).",
                "Fotografía de cédula ilegible.",
                "Datos del formulario no coinciden con documentos.",
                "Selfie no cumple requisitos de calidad.",
                "Documento de identidad adulterado.",
            ]),
            "from_status": "under_review",
            "to_status":   "rejected",
        })

    return history


# ─────────────────────────────────────────────
# Script principal
# ─────────────────────────────────────────────
def main():
    client = MongoClient(MONGO_URI)
    db     = client[DB_NAME]
    col    = db["users"]

    # ── 1. Borrar datos existentes ────────────────────────────
    resultado = col.delete_many({})
    print(f"🗑️  Colección 'users' limpiada. Documentos eliminados: {resultado.deleted_count}")

    # ── 2. Distribución de estados (100 usuarios) ─────────────
    # Distribución realista para un banco dominicano en operación
    estados = (
        ["pending"]      * 22 +   # recién llegados
        ["under_review"] * 18 +   # en cola de revisores
        ["approved"]     * 42 +   # base aprobada (mayoría)
        ["rejected"]     * 18     # rechazados (casos problemáticos)
    )
    random.shuffle(estados)

    # Distribución de riesgo AML
    riesgos = (
        ["low"]    * 55 +
        ["medium"] * 30 +
        ["high"]   * 15
    )
    random.shuffle(riesgos)

    # ── 3. Generar 100 usuarios ───────────────────────────────
    usuarios = []
    cedulas_usadas  = set()
    emails_usados   = set()

    for i in range(100):
        estado = estados[i]
        riesgo = riesgos[i]

        # Cédula única
        cedula = gen_cedula()
        token  = cedula_token(cedula)
        intentos = 0
        while token in cedulas_usadas:
            cedula = gen_cedula()
            token  = cedula_token(cedula)
            intentos += 1
            if intentos > 100:
                raise RuntimeError("No se pudo generar cédula única")
        cedulas_usadas.add(token)

        # Nombre y email único
        nombre = gen_nombre()
        email  = gen_email(nombre)
        while email in emails_usados:
            email = gen_email(nombre)
        emails_usados.add(email)

        direccion = random.choice(DIRECCIONES_RD)
        created   = datetime.utcnow() - timedelta(days=random.randint(5, 180))

        approved_at = None
        rejected_at = None
        if estado == "approved":
            approved_at = created + timedelta(days=random.randint(1, 10))
        elif estado == "rejected":
            rejected_at = created + timedelta(days=random.randint(1, 7))

        doc = {
            "full_name":      nombre,
            "cedula_enc":     encrypt_field(cedula),
            "cedula_token":   token,
            "email":          email,
            "phone_enc":      encrypt_field(gen_telefono()),
            "dob_enc":        encrypt_field(gen_fecha_nacimiento()),
            "address_enc":    encrypt_field(direccion),
            "nationality":    "Dominicana",
            "kyc_status":     estado,
            "risk_level":     riesgo,
            "documents":      gen_documentos(estado),
            "review_history": gen_historial(estado, created),
            "created_at":     created,
            "updated_at":     created + timedelta(hours=random.randint(1, 96)),
            "approved_at":    approved_at,
            "rejected_at":    rejected_at,
        }
        usuarios.append(doc)

    # ── 4. Insertar ───────────────────────────────────────────
    col.insert_many(usuarios)

    # ── 5. Resumen ────────────────────────────────────────────
    print(f"\n✅ {len(usuarios)} usuarios dominicanos insertados.\n")
    print("   Distribución por estado KYC:")
    for st in ["pending", "under_review", "approved", "rejected"]:
        n = sum(1 for u in usuarios if u["kyc_status"] == st)
        barra = "█" * n
        print(f"   {st:<15} {n:>3}  {barra}")

    print("\n   Distribución por riesgo AML:")
    for r in ["low", "medium", "high"]:
        n = sum(1 for u in usuarios if u["risk_level"] == r)
        barra = "█" * n
        print(f"   {r:<10} {n:>3}  {barra}")

    print(f"\n   Total en colección: {col.count_documents({})}")
    print("\n🔒 Campos cifrados: cédula, teléfono, fecha de nacimiento, dirección.")
    print("🇩🇴 Nombres y direcciones de República Dominicana.\n")

    client.close()


if __name__ == "__main__":
    main()
