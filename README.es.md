<div align="center">

# cloudtriage

**[English](README.md) · Español**

</div>

---

Auditoría de seguridad de solo lectura para **AWS** y **Azure**: encuentra las pocas
malas configuraciones que de verdad importan, te dice qué arreglar primero y no hace
ruido. Pensada para equipos pequeños sin especialista en seguridad y para los
consultores que les auditan. Genera un informe HTML para personas y reportes CSV, JSON y
PDF, y se integra en pipelines.

![Ejemplo de informe HTML: nota, recuento de hallazgos y los 5 arreglos prioritarios](https://raw.githubusercontent.com/juaanmgg/cloudtriage/main/docs/example-report.png)

## ⚡ Inicio rápido

```bash
pipx install cloudtriage          # o: pip install cloudtriage
cloudtriage --provider all --dry-run   # comprueba las credenciales sin auditar
cloudtriage --provider all             # audita y genera los reportes
```

## 🎯 Checks

| Proveedor | Check | Severidad | Qué detecta |
| :--- | :--- | :--- | :--- |
| AWS | `root-mfa` | CRITICAL | Cuenta raíz sin MFA (credential report de IAM). |
| AWS | `iam-mfa` | HIGH | Usuarios IAM **con contraseña de consola** y sin MFA. Los usuarios solo programáticos no se marcan. |
| AWS | `open-ssh` | CRITICAL | Security Groups con el puerto 22 abierto a `0.0.0.0/0` o `::/0`, en **todas las regiones habilitadas**. |
| AWS | `open-rdp` | CRITICAL | Ídem para el puerto 3389 (RDP). |
| AWS | `s3-public-policy` | CRITICAL | Bucket público por su política (`GetBucketPolicyStatus`), salvo que `RestrictPublicBuckets` esté activo en la cuenta o en el bucket: en ese caso la política solo da acceso a la propia cuenta y el bucket se reporta como `s3-public-access-block`. |
| AWS | `s3-public-access-block` | MEDIUM | Bucket sin Block Public Access efectivo (cuenta + bucket) aunque no sea público. Si la cuenta tiene las 4 opciones activadas no se reporta ningún bucket. |
| AWS | `cloudtrail-disabled` | HIGH / MEDIUM | La cuenta no tiene ninguna trail multirregión activa (HIGH), o la que tiene no registra todos los eventos de gestión de lectura y escritura (MEDIUM). Cuentan las trails de organización. Control CIS AWS 3.1. |
| Azure | `account-public` | HIGH | Storage Account que no deshabilita el acceso anónimo a blobs: `allowBlobPublicAccess` a `true` o sin definir (el script de remediación y la Azure Policy de Microsoft tratan el valor sin definir como no conforme). |
| Azure | `container-public` | CRITICAL / HIGH | Contenedor con acceso público `Blob` o `Container`. CRITICAL si la cuenta lo permite explícitamente (`true`); HIGH si está sin definir (exposición no confirmada). Con `allowBlobPublicAccess = false` el contenedor no está expuesto y no se reporta. |

> El contenedor `$web` del sitio web estático es siempre público por diseño, aunque la cuenta tenga `allowBlobPublicAccess = false`, y no lo evalúa este check.

Además:

- **Errores parciales:** si un recurso, región o check no se puede auditar (por
  ejemplo, `AccessDenied` en un bucket o una región sin permisos), se registra como
  error, se muestra como WARNING y la auditoría continúa. Los errores aparecen en el
  JSON y en el PDF. Las credenciales inválidas sí abortan la ejecución.
- **Informe HTML** con una nota global, los 5 arreglos prioritarios y los pasos de cada uno.
- **Reportes** en CSV, JSON y PDF, y un resumen final por severidad en la consola.

## 🚀 Requisitos Previos

- Python 3.11+
- Credenciales de AWS (`aws configure`, variables de entorno, SSO, rol...) y/o de
  Azure (`az login`, variables de entorno o identidad administrada).

### AWS: permisos mínimos

Basta con la política gestionada de AWS **`SecurityAudit`** (solo lectura), que
cubre todas las llamadas del auditor:

| Check | Acciones |
| :--- | :--- |
| IAM | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` |
| EC2 | `ec2:DescribeRegions`, `ec2:DescribeSecurityGroups` |
| S3 | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetAccountPublicAccessBlock` |
| CloudTrail | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` |

La región de `AWS_DEFAULT_REGION` (por defecto `us-east-1`) se usa para los
servicios globales y para listar regiones; el check de EC2 recorre todas las
regiones habilitadas en la cuenta, salvo que se limite con `--regions`.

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

> **Cambio respecto a la versión 1.x:** `AZURE_STORAGE_ACCOUNT_URL` ya no se usa.
> Consulta el [CHANGELOG](CHANGELOG.md).

## 🛠️ Uso de la CLI

```bash
# Instalación desde PyPI (instala el comando `cloudtriage`, alias `cspm`).
# Con pipx queda aislado del resto de paquetes.
pipx install cloudtriage

# Ejecución por defecto (AWS, todas las regiones, todos los formatos y severidades)
cloudtriage

# AWS limitado a dos regiones, fallando (código 1) si hay hallazgos CRITICAL
cloudtriage --regions eu-west-1,us-east-1 --fail-on-severity CRITICAL

# Una suscripción de Azure, solo hallazgos críticos, en PDF
AZURE_SUBSCRIPTION_ID="00000000-0000-0000-0000-000000000000" \
  cloudtriage --provider azure --min-severity CRITICAL --format pdf

# AWS y Azure, con los reportes en una carpeta específica
cloudtriage --provider all --output-dir ./reportes

# Validar credenciales sin auditar
cloudtriage --provider all --dry-run
```

Desde un clon sin instalar, `python main.py` (o `python -m cloudtriage`) acepta las
mismas opciones, después de `pip install -r requirements.txt`.

## 📋 Opciones de la CLI

| Opción | Valores Permitidos | Valor por Defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `--provider` | `aws`, `azure`, `all` | `aws` | Proveedor cloud a auditar |
| `--format` | `csv`, `pdf`, `json`, `html`, `all` | `all` | Formato de generación del reporte |
| `--min-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | `INFO` (todos) | Severidad mínima incluida en los reportes |
| `--fail-on-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | — | Devuelve 1 si aparece esta severidad o una superior |
| `--regions` | Regiones separadas por comas | Todas las habilitadas | Regiones de AWS para el check de EC2 |
| `--azure-subscription` | Id de suscripción (GUID) | `AZURE_SUBSCRIPTION_ID` o todas | Suscripción de Azure a auditar |
| `--output-dir` | Ruta de directorio | `.` | Carpeta donde se guardarán los reportes |
| `--fail-on-errors` | Flag | Desactivado | Devuelve 2 si hubo errores parciales (algún recurso, región o check sin auditar) |
| `--dry-run` | Flag | Desactivado | Valida credenciales sin auditar recursos |
| `--verbose`, `-v` | Flag | Desactivado | Logging detallado y traza completa de los errores |
| `--version` | Flag | — | Muestra la versión instalada y sale |

Los valores antiguos en español (`Crítico`, `Alto`, `Medio`, `Bajo`, `Todos`) se
siguen aceptando en `--min-severity` y `--fail-on-severity`, pero están obsoletos:
se muestra un aviso y se eliminarán en una versión futura.

`--fail-on-severity` evalúa todos los hallazgos, independientemente de
`--min-severity`.

### Variables de entorno

| Variable | Uso |
| :--- | :--- |
| `AWS_DEFAULT_REGION` | Región para servicios globales y para listar regiones (por defecto `us-east-1`). |
| `AZURE_SUBSCRIPTION_ID` | Suscripción de Azure a auditar. |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET` | Credenciales de un service principal (opcionales, vía `DefaultAzureCredential`). |
| `CSPM_PDF_FONT` | Ruta a una fuente TrueType (`.ttf`) para el PDF. |

### Códigos de salida

- `0`: Ejecución correcta; no se alcanzó el umbral de `--fail-on-severity`.
- `1`: Se alcanzó el umbral configurado con `--fail-on-severity`.
- `2`: Error de configuración o de credenciales (mensaje de una línea; usa
  `--verbose` para ver la traza), o **todos** los checks fallaron. Si solo hubo
  errores parciales, el código lo deciden los hallazgos, salvo con
  `--fail-on-errors`, que devuelve 2. Úsalo en auditorías programadas para que
  una falta de permisos no pase desapercibida.

Si se cumplen a la vez el umbral de `--fail-on-severity` y `--fail-on-errors`,
gana el `1`: una exposición real no queda oculta tras un error de permisos.

## 📄 Formato de los reportes

Los ficheros se llaman `reporte_seguridad_<AAAAMMDD_HHMMSS>.<ext>` (hora UTC) y se
generan siempre, también cuando no hay hallazgos.

- **HTML:** para personas. Una nota global (de A a F, con asterisco si algo no se pudo
  auditar), los 5 arreglos prioritarios con los hallazgos agrupados por tipo y una ficha por
  arreglo con por qué importa, recursos afectados, pasos en consola, comandos CLI y control
  CIS. Un solo fichero sin scripts ni recursos externos: se abre sin conexión y se puede
  mandar por correo. Mira el [ejemplo](https://github.com/juaanmgg/cloudtriage/blob/main/docs/example-report.es.html) (descárgalo y ábrelo en
  el navegador).
- **CSV:** una fila por hallazgo (`id`, `provider`, `service`, `resource`,
  `severity`, `description`, `remediation`, `timestamp`, `check_id`). No incluye los errores.
- **PDF:** hallazgos coloreados por severidad y, al final, la sección
  *Errores durante el escaneo*.
- **JSON:**

  ```json
  {
    "metadata": {
      "tool_version": "2.0.0",
      "generated_at": "2026-12-02T10:00:00+00:00",
      "providers": ["AWS"],
      "regions": ["eu-west-1", "us-east-1"],
      "azure_subscriptions": []
    },
    "findings": [
      {
        "id": "aws-open-ssh-eu-west-1-sg-0123456789abcdef0",
        "provider": "AWS",
        "service": "EC2",
        "resource": "Security Group: web (sg-0123456789abcdef0) [eu-west-1]",
        "severity": "CRITICAL",
        "description": "El puerto 22 (SSH) está expuesto a todo Internet.",
        "timestamp": "2026-12-02T10:00:00+00:00",
        "remediation": "Restringe el puerto 22 a redes de administración conocidas o usa un bastión / Session Manager.",
        "check_id": "open-ssh"
      }
    ],
    "errors": [
      {
        "provider": "AWS",
        "check": "public-s3",
        "resource": "mi-bucket",
        "message": "An error occurred (AccessDenied) when calling the GetBucketPolicyStatus operation: Access Denied"
      }
    ]
  }
  ```

  > Desde la versión 2.0.0 el JSON es un objeto, no una lista. Ver el
  > [CHANGELOG](CHANGELOG.md).

## 🧪 Ejecución de Pruebas Unitarias

Las herramientas de desarrollo (pytest, pytest-cov, ruff, mypy y moto) están en
`requirements-dev.txt`, que incluye también `requirements.txt`. Los tests no hacen
llamadas reales a la nube (mocks, `botocore.stub.Stubber` y `moto`).

```bash
pip install -r requirements-dev.txt
ruff check .
mypy .
pytest -v --cov=. --cov-report=term-missing --cov-fail-under=85
```

## 🐳 Ejecución con Docker

Cada versión se publica en GitHub Container Registry:

```bash
docker pull ghcr.io/juaanmgg/cloudtriage:latest
```

También puedes construirla desde la raíz del proyecto con
`docker build -t cloudtriage .`.

La imagen se ejecuta con un usuario sin privilegios (UID 10001) e incluye la fuente
DejaVu para el PDF. Para conservar los reportes, monta un directorio del host en el
que ese usuario pueda escribir, y pasa las credenciales por variables de entorno:

```bash
mkdir -p reportes && sudo chown 10001:10001 reportes

docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -e AWS_DEFAULT_REGION=eu-west-1 \
  -v "$PWD/reportes:/reportes" \
  ghcr.io/juaanmgg/cloudtriage:latest --provider aws --format all --output-dir /reportes
```

Sin argumentos, el contenedor ejecuta `--provider aws --format all` y escribe los
reportes en `/app`, dentro del propio contenedor.

Fuera de Docker, si el sistema no tiene una fuente Unicode conocida para el PDF,
instala DejaVu (`apt-get install fonts-dejavu-core`) o indica la ruta a un `.ttf`
con `CSPM_PDF_FONT=/ruta/a/fuente.ttf`.

## ⚙️ GitHub Actions

- **`ci.yml`** (en cada push y pull request): instala `requirements-dev.txt` y ejecuta
  `ruff`, `mypy` y `pytest` con cobertura mínima del 85 % en Python 3.11 y 3.12.
  No usa credenciales: los tests trabajan con mocks, `Stubber` y `moto`.
- **`aws-audit.yml`** (los lunes a las 06:17 UTC y manualmente con *Run workflow*):
  audita la cuenta de AWS, sube `reportes/` (CSV, JSON, PDF y HTML) como artefacto aunque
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
   `s3:GetBucketPolicyStatus`, `s3:GetAccountPublicAccessBlock`,
   `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` y
   `cloudtrail:GetEventSelectors`.
4. En el repositorio, guarda el ARN del rol en el secreto **`AWS_ROLE_ARN`**.
   Opcionalmente, define la variable `AWS_REGION` (por defecto `us-east-1`).
