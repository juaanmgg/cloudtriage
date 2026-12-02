<div align="center">

# Multi-Cloud Lightweight CSPM (Cloud Security Posture Management)

</div>

---

Una herramienta CLI de auditoría de seguridad automatizada diseñada para identificar malas configuraciones en entornos **AWS** y **Azure**. Ideal para integraciones en pipelines de DevSecOps y revisiones continuas de infraestructura.

## 🎯 Características Principales

- **AWS Audit:**
  - Identificación de usuarios IAM sin Autenticación Multifactor (MFA).
  - Detección de Security Groups con el puerto 22 (SSH) abierto a `0.0.0.0/0`.
  - Verificación de bloqueos de acceso público en Buckets S3.
- **Azure Audit:**
  - Detección de cuentas de almacenamiento y contenedores Blob con acceso anónimo habilitado.
- **CLI Avanzada:** Filtrado por proveedor, nivel de severidad y múltiples formatos de exportación (CSV / JSON / PDF).
- **CI/CD Integrado:** Pruebas unitarias automáticas con `pytest` y ejecución programada semanal con GitHub Actions.

## 🚀 Requisitos Previos

- Python 3.10+
- Credenciales de AWS (`aws configure`) y/o credenciales de Azure (`az login` o variables de entorno).

### Azure: configuración y permisos mínimos

El auditor de Azure usa solo el plano de gestión (Azure Resource Manager), así que
**basta con el rol integrado `Reader` en la suscripción**. Las credenciales se
obtienen con `DefaultAzureCredential` (`az login`, variables `AZURE_CLIENT_ID` /
`AZURE_TENANT_ID` / `AZURE_CLIENT_SECRET`, identidad administrada...).

| Variable / flag | Descripción |
| :--- | :--- |
| `--azure-subscription` | Suscripción a auditar (tiene prioridad sobre la variable). |
| `AZURE_SUBSCRIPTION_ID` | Suscripción a auditar si no se pasa el flag. |
| _(ninguna)_ | Se auditan todas las suscripciones activas visibles para la identidad. |

## 🛠️ Uso de la CLI

```bash
# Instalación de dependencias de ejecución
pip install -r requirements.txt

# Ejecución por defecto (AWS, todos los formatos y severidades)
python main.py

# Escanear una suscripción de Azure filtrando solo hallazgos críticos y exportando a PDF
AZURE_SUBSCRIPTION_ID="00000000-0000-0000-0000-000000000000" python main.py --provider azure --min-severity CRITICAL --format pdf

# Escanear AWS y Azure consolidando reportes en una carpeta específica
python main.py --provider all --output-dir ./reportes
```

## 📋 Opciones de la CLI

| Opción | Valores Permitidos | Valor por Defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `--provider` | `aws`, `azure`, `all` | `aws` | Proveedor cloud a auditar |
| `--format` | `csv`, `pdf`, `json`, `all` | `all` | Formato de generación del reporte |
| `--min-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | `INFO` (todos) | Severidad mínima incluida en los reportes |
| `--regions` | Lista separada por comas | Todas las habilitadas | Regiones de AWS para los checks regionales (EC2) |
| `--azure-subscription` | Id de suscripción (GUID) | `AZURE_SUBSCRIPTION_ID` o todas | Suscripción de Azure a auditar |
| `--output-dir` | Ruta de directorio | `.` | Carpeta donde se guardarán los reportes |
| `--fail-on-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | — | Devuelve 1 si se alcanza la severidad indicada |

> Los valores antiguos en español (`Crítico`, `Alto`, `Medio`, `Bajo`, `Todos`) se
> siguen aceptando en `--min-severity` y `--fail-on-severity`, pero están obsoletos:
> se muestra un aviso y se eliminarán en una versión futura.
| `--dry-run` | Flag | Desactivado | Valida credenciales sin auditar recursos |
| `--verbose`, `-v` | Flag | Desactivado | Activa logging detallado |

### Códigos de salida

- `0`: Ejecución correcta; no se superó un umbral crítico.
- `1`: Se superó el umbral configurado con `--fail-on-severity`.
- `2`: Error operativo o de credenciales.

## 🧪 Ejecución de Pruebas Unitarias

Las herramientas de desarrollo (pytest, pytest-cov, ruff, mypy y moto) están en
`requirements-dev.txt`, que incluye también `requirements.txt`:

```bash
pip install -r requirements-dev.txt
pytest -v
```

Para validar cobertura y calidad estática:

```bash
ruff check .
mypy .
pytest -v --cov=. --cov-report=term-missing --cov-fail-under=85
```

## 🐳 Ejecución con Docker

Construye la imagen desde la raíz del proyecto:

```bash
docker build -t cspm-ligero-aws .
```

Ejecuta la auditoría pasando argumentos de la CLI al contenedor:

```bash
docker run --rm cspm-ligero-aws --provider aws --format all --output-dir /app/reportes
```

La imagen incluye la fuente DejaVu (`fonts-dejavu-core`) para el PDF. Fuera de
Docker, si el sistema no tiene una fuente Unicode conocida, instala DejaVu o
indica la ruta a un `.ttf` con `CSPM_PDF_FONT=/ruta/a/fuente.ttf`.

## ⚙️ GitHub Actions

- **`ci.yml`** (en cada push y pull request): instala `requirements-dev.txt` y ejecuta
  `ruff`, `mypy` y `pytest` con cobertura mínima del 85 % en Python 3.10 y 3.12.
  No usa credenciales: los tests trabajan con mocks, `Stubber` y `moto`.
- **`aws-audit.yml`** (los lunes a las 06:17 UTC y manualmente con *Run workflow*):
  audita la cuenta de AWS, sube `reportes/` (CSV, JSON y PDF) como artefacto aunque
  la auditoría falle, y marca el job como fallido si hay hallazgos `CRITICAL`.

### Rol IAM para el workflow (OIDC, sin claves estáticas)

1. Crea (una vez por cuenta) el proveedor OIDC de GitHub en IAM:
   URL `https://token.actions.githubusercontent.com`, audiencia `sts.amazonaws.com`.
2. Crea un rol con esta *trust policy* (sustituye `ACCOUNT_ID`, `OWNER` y `REPO`):

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
         },
         "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {
           "StringEquals": {
             "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
             "token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:ref:refs/heads/main"
           }
         }
       }
     ]
   }
   ```

   La condición `sub` limita el rol a la rama `main` de tu repositorio: no uses
   comodines como `repo:OWNER/*`.
3. Adjunta al rol la política gestionada de AWS **`SecurityAudit`**
   (`arn:aws:iam::aws:policy/SecurityAudit`), de solo lectura. Cubre todas las
   llamadas del auditor: `iam:GenerateCredentialReport`, `iam:GetCredentialReport`,
   `ec2:DescribeRegions`, `ec2:DescribeSecurityGroups`, `s3:ListAllMyBuckets`,
   `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`,
   `s3:GetBucketPolicyStatus` y `s3:GetAccountPublicAccessBlock`.
4. En el repositorio, guarda el ARN del rol en el secreto **`AWS_ROLE_ARN`**.
   Opcionalmente, define la variable `AWS_REGION` (por defecto `us-east-1`).
