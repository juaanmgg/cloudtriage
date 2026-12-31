# CLAUDE.md — cloudtriage

CSPM ligero de línea de comandos: audita malas configuraciones de seguridad en **AWS** y
**Azure** (solo lectura) y genera reportes CSV, JSON y PDF. Python 3.11+, licencia MIT.
Para quién: equipos pequeños sin especialista en seguridad y los consultores que les auditan.
Roadmap en `docs/roadmap.md`; decisiones tomadas (con su porqué) en `docs/decisions.md`.

## Comandos

```bash
pip install -r requirements-dev.txt      # incluye las dependencias de ejecución
python -m scripts.verify                  # todo lo que exige el CI: ruff, mypy, pytest, cobertura, Bandit, gitleaks y pip-audit
ruff check .                              # lint (target py311)
mypy .                                    # strict; excluye tests/
pytest                                    # solo los tests, sin cobertura
python main.py --provider all --dry-run   # valida credenciales sin auditar (o `cloudtriage` si está instalado)
python -m build && twine check dist/*     # construye y valida el paquete, como el job `package` del CI
python -m scripts.example_report          # regenera los informes de ejemplo de docs/ (datos ficticios)
python -m scripts.lab_check REPORTE.json lab/aws/outputs.json   # compara una auditoría con el laboratorio (lab/README.md)
```

El código vive en el paquete `cloudtriage/` (`cli.py`, `cspm_auditor.py`, `azure_auditor.py`,
`core/`, `reporters/`). `main.py` en la raíz es solo un atajo para ejecutar desde un clon.

Antes de dar una tarea por terminada, `python -m scripts.verify` debe terminar en `PASS`.
Es el mismo comando que ejecuta `.github/workflows/ci.yml` en Python 3.11 y 3.12. Una comprobación
nueva se añade a ese script, no al workflow. Un aviso de `pip-audit` sin arreglo se acepta solo con el
sí de Juan, en `AUDIT_EXCEPTIONS`, con motivo y fecha de caducidad.
Cobertura exigida: 97 % de `cloudtriage/` (líneas y ramas) y 90 % de las líneas cambiadas respecto a
`origin/main` (haz antes `git fetch origin`). Estos umbrales no se bajan.
Hace falta gitleaks 8.30.1 en el PATH (en Windows, `winget install Gitleaks.Gitleaks`). Si salta por una
clave real, borrarla del fichero no basta: hay que revocarla.

## Documentación
`README.md` está en inglés y es también la página de PyPI (por eso sus enlaces son absolutos).
Cualquier cambio de checks, flags o permisos va en él. No hay versión en español.

## Publicar una versión
1. PR que sube `__version__` en `cloudtriage/core/__init__.py` y pone fecha a la sección del
   CHANGELOG (`## [X.Y.Z] - AAAA-MM-DD`).
2. Tras el merge, Juan crea y empuja el tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. `.github/workflows/release.yml` comprueba tag, versión y CHANGELOG, publica en PyPI
   (Trusted Publishing, entorno `pypi`), sube la imagen a `ghcr.io/juaanmgg/cloudtriage` y crea
   la release de GitHub. Una versión publicada en PyPI no se puede sustituir: si falla algo, se sube el parche.

## Cómo trabajar
- **Ramas y PRs.** Nunca commits directos a `main`. Una rama por tarea (`tipo/descripcion-corta`)
  y un PR por rama, con la plantilla de `.github/pull_request_template.md`. El merge lo hace Juan.
- **Plan antes de código** si la tarea tiene decisiones de producto (check nuevo, severidad,
  cambio de formato o de CLI): propón las opciones con una recomendación y espera respuesta.
  Una tarea pequeña (bug, texto, test) va directa.
- **Pregunta en vez de suponer** cuando dudes de una severidad, un falso positivo o un cambio incompatible.
- **Definición de hecho:** `python -m scripts.verify` en verde; CHANGELOG actualizado si el cambio
  es visible para el usuario; README actualizado si cambian checks, flags o permisos; PR abierto
  con resumen en español; y `CLAUDE.md`, una skill o `docs/decisions.md` actualizados si
  aprendiste algo o te corrigieron. Si hay que repetirle algo a Claude dos veces, falta una línea en algún fichero.

## Modelo de errores (no romperlo)
- `AuthenticationError` y `ConfigurationError` **paran** la auditoría de ese proveedor (código de salida 2).
  Las credenciales de todos los proveedores se validan antes de auditar: si una falla, no se audita nada.
  Si el error llega a mitad, `run_audits` conserva lo ya auditado, lo anota como error y sigue con el
  siguiente proveedor. Si aún no se había auditado nada, aborta sin informe.
- Si falla un recurso, una región o una suscripción, se llama a
  `self.handle_resource_error(check, recurso, error)` y la auditoría continúa como error parcial.
- Si no se puede auditar nada en un check, se lanza `ResourceAccessError`. `run_check` lo
  convierte en `mark_check_failed`. Si fallan todos los checks, el código de salida es 2.
- Las excepciones del SDK se traducen en `translate_error` de cada auditor.
  En AWS, los códigos de `AWS_AUTH_ERROR_CODES` son errores de autenticación.
- Nunca captures `Exception` en un check para silenciarla.

## Convenciones de un check
Para añadir uno, usa la skill `.claude/skills/cspm-nuevo-check`.
- Se registra en `audit()` con `yield from self.run_check("<check>", self.check_xxx)`.
- Es un generador de `Finding`. En AWS se construye con `self._finding(check_id, resource_id, ...)`;
  todo `Finding` lleva su `check_id`, que es la clave en el catálogo (`cloudtriage/catalog/`:
  `CHECK_IDS` y una entrada en `checks.json`).
- Formato del id: `aws-<check-id>-<resource-id>` / `azure-<check-id>-<...>`.
  Debe ser **estable y único** (incluye la región o la suscripción si hace falta), porque es la clave entre ejecuciones.
- Los recursos regionales de AWS recorren `self.resolve_regions()` en paralelo con
  `self._audit_regions`. Cualquier otro paralelismo usa `self.run_parallel`, que no pierde lo leído si caduca la sesión.
  Los clientes se obtienen con `self._client(servicio, región)`, que usa `AWS_CLIENT_CONFIG` y una caché.
- Solo se permiten llamadas de lectura (`Describe*`, `Get*`, `List*`). Cualquier permiso nuevo
  debe estar dentro de `SecurityAudit` (AWS) o `Reader` (Azure), y se documenta en la tabla de permisos del README.
- Severidades: `Severity` en inglés (CRITICAL/HIGH/MEDIUM/LOW/INFO). Cada severidad se justifica
  en el docstring del check (ver la «severity matrix» de `check_public_s3_buckets`).

## Idioma y estilo
- **El producto es solo en inglés** (decisión de Juan, ver `docs/decisions.md`): docstrings,
  comentarios, mensajes de log, descripciones y remediaciones de los hallazgos, textos de la
  CLI y de los informes, catálogo, README y CHANGELOG. No se añade un segundo idioma.
- El trabajo interno con Juan sigue en español: este fichero, `docs/decisions.md`,
  `docs/roadmap.md`, los mensajes de commit y la descripción de los PR.
- Type hints completos (mypy strict). Los modelos son `@dataclass(frozen=True, slots=True)`.
- Commits: Conventional Commits en español, por ejemplo `fix(azure): ...`, `feat(aws): ...`, `ci: ...`, `docs: ...`.
- Si un cambio es visible para el usuario, se añade al `CHANGELOG.md` (Keep a Changelog, SemVer).
  Los cambios incompatibles van en «⚠️ Breaking changes» con su migración; la sección
  sin publicar se llama `## [Unreleased]`.

## Tests
- Ningún test llega a la nube real. `conftest.py` pone credenciales ficticias y prohíbe el
  `time.sleep` real (inyecta `auditor.sleep` / `auditor.monotonic`).
- AWS: usa `FakeSession` (un MagicMock por servicio y región) para la lógica, o `moto`
  (`mock_aws`) para comprobar llamadas reales al SDK.
- Azure: inyecta `storage_client_factory` con dobles.
- Cada check nuevo necesita: caso positivo, caso negativo, paginación o varias regiones
  si aplica, error parcial (AccessDenied → ScanError, la auditoría continúa) y error de
  autenticación (aborta).
- Y en el laboratorio (`lab/aws` o `lab/azure`): un recurso mal configurado, otro bien
  configurado, el id esperado en `expected_findings` y ambos en `lab_resources`.
  Lo ejecuta Juan en sus cuentas de pruebas; el CI solo hace `terraform validate`.

## Qué no hacer
- No añadir dependencias sin fijarlas con versión exacta en `requirements*.txt`.
- No cambiar los ids de los hallazgos ni el esquema JSON sin anotarlo como cambio incompatible.
- No subir reportes generados (`cloudtriage_report_*`, `reports/` y los antiguos `reporte_seguridad_*`, `reportes/`): contienen datos reales de cuentas.
- No usar credenciales con permisos de escritura para probar.
