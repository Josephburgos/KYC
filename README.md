# KYC Dominicana 🏦
**Sistema de Validación de Identidad — Cumplimiento Bancario RD**

Mini-aplicación Flask + MongoDB para gestión de expedientes KYC con cifrado de campos sensibles, workflow de revisión y dashboard de métricas AML.

---

## Estructura del proyecto

```
kyc_app/
├── app.py              ← Aplicación Flask (rutas, lógica)
├── db_setup.py         ← Schema MongoDB, índices, seed, pipelines
├── requirements.txt
├── .env                ← Variables de entorno (NO subir a Git)
├── templates/
│   ├── base.html
│   ├── dashboard.html  ← Dashboard con métricas y gráficas
│   ├── user_list.html  ← Listado con filtros y paginación
│   ├── user_detail.html← Detalle + workflow + audit trail
│   └── submit.html     ← Formulario de carga de documentos
├── static/
│   ├── css/main.css
│   └── js/main.js
└── uploads/            ← Archivos cargados (local, simulado)
```

---

## Instalación (Windows / macOS / Linux)

### 1. Requisitos previos
- Python 3.10+
- MongoDB 6.x corriendo en `localhost:27017` (sin usuario/contraseña)
- pip

### 2. Crear entorno virtual e instalar dependencias

```bash
# Clonar / descomprimir el proyecto
cd kyc_app

# Crear entorno virtual
python -m venv venv

# Activar (Windows)
venv\Scripts\activate
# Activar (macOS/Linux)
source venv/bin/activate

# Instalar dependencias
pip install -r requirements.txt
```

### 3. Configurar variables de entorno

Editar `.env`. El campo más importante es `ENCRYPTION_KEY`.
Para generar una clave Fernet segura:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Copiar la salida y pegarla en `.env`:

```
ENCRYPTION_KEY=tu-clave-fernet-aqui
```

> ⚠️ **Importante**: Si cambias la clave, los datos ya cifrados en MongoDB no podrán descifrarse. En producción usa un gestor de secretos (AWS KMS, HashiCorp Vault).

### 4. Inicializar la base de datos (seed + índices)

```bash
python db_setup.py
```

Esto crea:
- Colección `users` con JSON Schema Validation
- 7 índices optimizados
- 30 usuarios de prueba en distintos estados KYC

### 5. Levantar la aplicación

```bash
python app.py
```

Abrir en el navegador: **http://localhost:5000**

---

## Características técnicas

### Schema MongoDB (sub-documentos embebidos)

```
users {
  full_name, email, nationality     ← campos en claro
  cedula_enc, phone_enc,
  dob_enc, address_enc              ← campos CIFRADOS (Fernet AES-128)
  cedula_token                      ← HMAC-SHA256 para búsqueda segura
  kyc_status, risk_level            ← estado e índice
  documents: [                      ← sub-documentos embebidos
    { doc_type, filename, file_size,
      mime_type, uploaded_at,
      doc_status, rejection_reason }
  ]
  review_history: [                 ← audit trail embebido
    { action, timestamp, reviewer,
      note, from_status, to_status }
  ]
}
```

### Índices creados

| Índice | Campos | Propósito |
|--------|--------|-----------|
| `idx_status_created` | `kyc_status ASC, created_at DESC` | Cola de revisión |
| `idx_status_risk`    | `kyc_status ASC, risk_level ASC`  | Filtro AML |
| `idx_cedula_token`   | `cedula_token ASC` (UNIQUE)       | Búsqueda segura |
| `idx_created_at`     | `created_at DESC`                 | Dashboard métricas |
| `idx_updated_at`     | `updated_at DESC`                 | Alertas estancados |
| `idx_email`          | `email ASC` (UNIQUE)              | Dedup / login |
| `idx_doc_type_status`| `documents.doc_type + doc_status` | Filtro documentos |

### Pipelines de agregación (dashboard)

1. **Totales por estado KYC** — `$group` por `kyc_status`
2. **Distribución por riesgo** — `$group` por `risk_level`
3. **Tiempo promedio de aprobación** — `$project` + `$subtract` de fechas + `$avg`
4. **Tabla cruzada estado × riesgo** — `$group` por `{status, risk}`
5. **Tendencia semanal** — `$match` últimas 8 semanas + `$isoWeek` + `$group`
6. **Documentos rechazados por tipo** — `$unwind` + `$match` + `$group`

### Privacidad y cifrado — Regulación aplicable

| Regulación | Aplicación |
|------------|------------|
| Ley 172-13 (RD) | Protección de datos personales |
| Circular SB 011/14 | KYC y prevención lavado de dinero |
| Recomendaciones GAFI/FATF | Identificación y verificación de clientes |

**Campos cifrados en reposo** con Fernet (AES-128-CBC + HMAC-SHA256):
- `cedula_enc` — número de cédula
- `phone_enc` — teléfono
- `dob_enc` — fecha de nacimiento
- `address_enc` — dirección completa

**Búsqueda segura sin descifrar**: campo `cedula_token` con HMAC-SHA256 determinístico permite buscar por cédula sin exponer el dato en claro ni almacenar en texto plano.

**Recomendaciones para producción**:
1. Usar **MongoDB CSFLE** (Client-Side Field Level Encryption) con MongoDB 6+
2. Gestión de claves con **AWS KMS** o **HashiCorp Vault** (no `.env`)
3. Rotación de claves cada 90 días con campo `key_version` por documento
4. **TLS** en tránsito hacia MongoDB (`tls=true` en URI)
5. Auditoría de accesos con MongoDB Atlas Audit Log

### Workflow de estados KYC

```
pending → under_review → approved
                       → rejected → pending (re-submit)
```

---

## Uso de la aplicación

| Pantalla | URL | Descripción |
|----------|-----|-------------|
| Dashboard | `/dashboard` | KPIs, gráficas, métricas de cumplimiento |
| Expedientes | `/users` | Listado con filtros por estado y riesgo |
| Detalle | `/users/<id>` | Datos descifrados + workflow + audit trail |
| Nuevo | `/submit` | Formulario de carga (datos + documentos) |
| API métricas | `/api/metrics` | JSON para gráficas (Chart.js) |

---

## Notas de seguridad adicionales

- **No subir `.env` a Git** — agregar a `.gitignore`
- El directorio `uploads/` contiene archivos reales; en producción usar S3/MinIO con acceso pre-firmado
- Implementar autenticación (Flask-Login / JWT) antes de desplegar
- Rate limiting en endpoints de submit (Flask-Limiter)
- Validar MIME type real del archivo (no solo extensión) con `python-magic`
