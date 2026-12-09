# Changelog

Todos los cambios relevantes de este proyecto se documentan en este fichero.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
proyecto usa [Versionado Semántico](https://semver.org/lang/es/).

## [Sin publicar]

### Añadido

- **Informe HTML** (`--format html`, incluido en `all`): nota global de A a F
  (con asterisco si la auditoría está incompleta), los 5 arreglos prioritarios
  con los hallazgos agrupados por tipo y una ficha por arreglo con por qué
  importa, recursos afectados, pasos en consola, comandos CLI, control CIS y
  documentación. Un solo fichero sin JavaScript ni recursos externos; todo lo
  que viene de la cuenta se escapa. Nueva dependencia: Jinja2.

- Campo `check_id` en cada hallazgo (JSON) y columna `check_id` al final del
  CSV: el tipo de hallazgo (`open-ssh`, `root-mfa`...), igual en todos los
  idiomas. Es aditivo: los ids y el resto de campos no cambian.
- Informes de ejemplo con datos ficticios en `docs/` (`python -m scripts.example_report`).
- Catálogo de textos por check en inglés y español (`cloudtriage/catalog/`):
  título, por qué importa, pasos en consola, comandos CLI, control CIS y
  documentación oficial. Lo usarán el informe HTML y `--lang`.

## [2.0.0] - 2026-12-08

### ⚠️ Cambios incompatibles

- **Python 3.11 o superior.** Se deja de soportar Python 3.10, que llegó al
  final de su vida en octubre de 2026 y ya no lo admiten las versiones nuevas
  de `fpdf2`, `fonttools` y `pycparser`. La imagen Docker pasa a
  `python:3.11-slim` y el CI prueba en 3.11 y 3.12.
  Migración: quien instale con `pip` en 3.10 debe usar Python 3.11+; con
  Docker no hay que hacer nada.
- **Formato del reporte JSON.** El fichero deja de ser una lista de hallazgos y
  pasa a ser un objeto:

  ```json
  {
    "metadata": {
      "tool_version": "2.0.0",
      "generated_at": "2026-12-02T10:00:00+00:00",
      "providers": ["AWS"],
      "regions": ["eu-west-1", "us-east-1"],
      "azure_subscriptions": []
    },
    "findings": [ { "id": "...", "severity": "CRITICAL", "...": "..." } ],
    "errors": [ { "provider": "AWS", "check": "...", "resource": "...", "message": "..." } ]
  }
  ```

  Migración: quien leía `payload[i]` debe leer `payload["findings"][i]`.
- **Ids de hallazgos de EC2.** Incluyen la región para evitar colisiones:
  `aws-open-ssh-{region}-{sg-id}` (antes `aws-open-ssh-{sg-id}`), y el campo
  `resource` termina en `[{region}]`.

- **Azure: se elimina `AZURE_STORAGE_ACCOUNT_URL`.** El auditor de Azure
  pasa del plano de datos (`azure-storage-blob`, una sola cuenta) al plano de
  gestión (`azure-mgmt-storage`): audita todas las cuentas de almacenamiento de
  la suscripción indicada en `AZURE_SUBSCRIPTION_ID` o `--azure-subscription`,
  o de todas las suscripciones accesibles si no se indica ninguna. El check de
  cuenta pública (`allowBlobPublicAccess`) nunca se disparaba con la versión
  anterior, porque esa propiedad no existe en el plano de datos.
  Migración: sustituye `AZURE_STORAGE_ACCOUNT_URL` por `AZURE_SUBSCRIPTION_ID`
  (opcional) y concede el rol `Reader` en la suscripción.
- **Ids y servicio de los hallazgos de Azure.** `service` pasa de `Azure Blob`
  a `Azure Storage`; los ids pasan a ser
  `azure-account-public-{suscripción}-{cuenta}` y
  `azure-container-public-{suscripción}-{cuenta}-{contenedor}`.
- **Severidades de Azure Storage.** Una cuenta que no deshabilita el acceso
  anónimo (`allowBlobPublicAccess` true **o sin definir**, como el script de
  remediación y la Azure Policy de Microsoft) es HIGH. Un contenedor
  `Blob`/`Container` es CRITICAL si su cuenta lo permite explícitamente y HIGH
  si el valor está sin definir. Con `allowBlobPublicAccess = false` el nivel
  del contenedor no tiene efecto y ya no se lista. Tampoco se listan los
  contenedores de las cuentas `FileStorage`, que no tienen servicio de blobs.
- **Dependencias.** Se eliminan `azure-storage-blob` y `azure-mgmt-resource`
  (desde su versión 24 ya no incluye `SubscriptionClient`) y se añade
  `azure-mgmt-resource-subscriptions`.

- **Hallazgos de S3.** Nueva matriz de severidad y nuevos ids:
  `aws-s3-public-policy-{bucket}` (CRITICAL, bucket público por política) y
  `aws-s3-public-access-block-{bucket}` (MEDIUM, Block Public Access
  incompleto). Antes se emitía `aws-public-s3-{bucket}` como CRITICAL/HIGH
  aunque el bucket no fuera público.

### Añadido

- **Nuevo nombre: cloudtriage.** El proyecto se empaqueta como `cloudtriage`
  (`pyproject.toml`): `pip install .` (o `pipx install .`) instala el comando
  `cloudtriage`, con las mismas opciones que `python main.py`, que sigue
  funcionando desde un clon. `cspm` queda como alias del comando y también vale
  `python -m cloudtriage`.
- `--version`: muestra la versión instalada.
- Cada versión se publica en PyPI (`pip install cloudtriage`) y como imagen
  Docker en `ghcr.io/juaanmgg/cloudtriage`.
- README en inglés (`README.md`, también la página de PyPI) y en español
  (`README.es.md`).

- Nuevo check `cloudtrail-disabled` (CIS AWS 3.1): HIGH si la cuenta no tiene
  ninguna trail multirregión activa y MEDIUM si la tiene pero no registra todos
  los eventos de gestión de lectura y escritura. Cuentan las trails de
  organización; si una no se puede leer desde una cuenta miembro, se registra
  como error parcial y no como CloudTrail desactivado. Necesita
  `cloudtrail:DescribeTrails`, `GetTrailStatus` y `GetEventSelectors`
  (incluidos en `SecurityAudit`).

- `--fail-on-errors`: código de salida 2 si hubo errores parciales. La
  auditoría semanal de GitHub Actions lo usa para no fallar en silencio. Si
  también se alcanza `--fail-on-severity`, prevalece el código 1.
- Dependabot para las GitHub Actions y las dependencias de pip.

- Nuevo check `root-mfa` (CRITICAL): cuenta raíz sin MFA.
- Variable de entorno `CSPM_PDF_FONT` para indicar la fuente TTF del PDF.
- EC2 multi-región: se auditan todas las regiones habilitadas en la cuenta
  (`ec2:DescribeRegions`), en paralelo. Nuevo flag `--regions` para limitarlas.
- Nuevo check `open-rdp` (CRITICAL): puerto 3389 abierto a `0.0.0.0/0` o `::/0`.
- Errores parciales (`ScanError`): un fallo en un recurso, región o check se
  registra como WARNING, aparece en el JSON (`errors`) y en una sección final
  del PDF, y la auditoría continúa. Las credenciales inválidas siguen abortando.
- Resumen al final de la ejecución con el número de hallazgos por severidad y
  el número de errores.
- `ConfigurationError` para errores de configuración, que terminan con código 2
  y un mensaje de una línea (la traza solo aparece con `--verbose`).

### Cambiado

- GitHub Actions fijadas por SHA de commit, con la versión en un comentario.
  El CI se ejecuta en los pull requests y en los push a `main` (antes, en los
  push a cualquier rama, lo que duplicaba ejecuciones).
- `.dockerignore` excluye los reportes generados, las cachés, los tests y la
  configuración de desarrollo: un `docker build` hecho tras una auditoría local
  ya no mete reportes con datos reales en la imagen.

- `--min-severity` acepta `CRITICAL|HIGH|MEDIUM|LOW|INFO` (por defecto `INFO`),
  igual que `--fail-on-severity`.
- Un Security Group genera un único hallazgo por puerto aunque varias reglas
  lo abran (antes, uno por regla y con ids duplicados).
- Los reportes se generan siempre, también cuando no hay hallazgos, para dejar
  constancia del escaneo y de sus errores.
- El timestamp del nombre de los reportes pasa a ser UTC (antes, hora local).
- Código de salida 2 si **todos** los checks fallaron.
- `pytest` sale de `requirements.txt`; las herramientas de desarrollo están en
  `requirements-dev.txt`.

### Obsoleto

- Los valores en español de `--min-severity` / `--fail-on-severity`
  (`Crítico`, `Alto`, `Medio`, `Bajo`, `Todos`): siguen funcionando con un aviso.

### Corregido

- El PDF fallaba en Docker (`python:3.10-slim` no trae fuentes): la imagen
  instala `fonts-dejavu-core`. Si no hay fuente se muestra un error de
  configuración que explica cómo solucionarlo, en lugar de un traceback.
- S3: falsos positivos. Se tiene en cuenta el Block Public Access de la cuenta
  (`s3control:GetPublicAccessBlock`) combinado opción a opción con el del
  bucket, y el estado de la política (`GetBucketPolicyStatus`). Las llamadas
  por bucket usan un cliente en la región del bucket. Un `AccessDenied` en un
  bucket es un error parcial; si fallan todos los buckets, el check se marca
  como fallido. Una política pública con `RestrictPublicBuckets` efectivo ya no
  es CRITICAL (solo da acceso a la propia cuenta), sino MEDIUM, y el hallazgo
  avisa de que la política es pública.
- IAM MFA: falsos positivos. Se usa el credential report de IAM: solo se
  reportan usuarios con contraseña de consola (`password_enabled`) y sin MFA;
  los usuarios con solo claves programáticas ya no se marcan.
