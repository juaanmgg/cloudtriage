# CLAUDE.md — cspm-ligero-aws

CSPM ligero de línea de comandos: audita malas configuraciones de seguridad en **AWS** y
**Azure** (solo lectura) y genera reportes CSV, JSON y PDF. Python 3.10+, licencia MIT.
El roadmap vive en el proyecto de Claude «CSPM - Multi Cloud» (`claude/roadmap.md`).

## Comandos

```bash
pip install -r requirements-dev.txt      # incluye las dependencias de ejecución
ruff check .                              # lint (target py310)
mypy .                                    # strict; excluye tests/
pytest --cov=. --cov-fail-under=85        # el CI exige ≥85 % de cobertura
python main.py --provider all --dry-run   # valida credenciales sin auditar
```

Antes de dar una tarea por terminada, los tres comandos (ruff, mypy y pytest) deben pasar.
Es lo mismo que comprueba `.github/workflows/ci.yml` en Python 3.10 y 3.12.

## Modelo de errores (no romperlo)
- `AuthenticationError` y `ConfigurationError` **abortan** la ejecución (código de salida 2).
- Si falla un recurso, una región o una suscripción, se llama a
  `self.handle_resource_error(check, recurso, error)` y la auditoría continúa como error parcial.
- Si no se puede auditar nada en un check, se lanza `ResourceAccessError`. `run_check` lo
  convierte en `mark_check_failed`. Si fallan todos los checks, el código de salida es 2.
- Las excepciones del SDK se traducen en `translate_error` de cada auditor.
  En AWS, los códigos de `AWS_AUTH_ERROR_CODES` son errores de autenticación.
- Nunca captures `Exception` en un check para silenciarla.

## Convenciones de un check
Para añadir uno, usa la skill `cspm-nuevo-check` si está disponible.
- Se registra en `audit()` con `yield from self.run_check("<check>", self.check_xxx)`.
- Es un generador de `Finding`. En AWS se construye con `self._finding(check_id, resource_id, ...)`.
- Formato del id: `aws-<check-id>-<resource-id>` / `azure-<check-id>-<...>`.
  Debe ser **estable y único** (incluye la región o la suscripción si hace falta), porque es la clave entre ejecuciones.
- Los recursos regionales de AWS recorren `self.resolve_regions()` en paralelo
  (`ThreadPoolExecutor`, `MAX_WORKERS`).
  Los clientes se obtienen con `self._client(servicio, región)`, que usa `AWS_CLIENT_CONFIG` y una caché.
- Solo se permiten llamadas de lectura (`Describe*`, `Get*`, `List*`). Cualquier permiso nuevo
  debe estar dentro de `SecurityAudit` (AWS) o `Reader` (Azure), y se documenta en la tabla de permisos del README.
- Severidades: `Severity` en inglés (CRITICAL/HIGH/MEDIUM/LOW/INFO). Cada severidad se justifica
  en el docstring del check (ver la «severity matrix» de `check_public_s3_buckets`).

## Idioma y estilo
- Docstrings en inglés. Comentarios, mensajes de log, descripciones y remediaciones de los
  hallazgos, y textos de la CLI en **español**. La Fase 2 del roadmap unificará el idioma;
  hasta entonces, sigue este criterio.
- Type hints completos (mypy strict). Los modelos son `@dataclass(frozen=True, slots=True)`.
- Commits: Conventional Commits en español, por ejemplo `fix(azure): ...`, `feat(aws): ...`, `ci: ...`, `docs: ...`.
- Si un cambio es visible para el usuario, se añade al `CHANGELOG.md` (Keep a Changelog, SemVer).
  Los cambios incompatibles van en «⚠️ Cambios incompatibles» con su migración.

## Tests
- Ningún test llega a la nube real. `conftest.py` pone credenciales ficticias y prohíbe el
  `time.sleep` real (inyecta `auditor.sleep` / `auditor.monotonic`).
- AWS: usa `FakeSession` (un MagicMock por servicio y región) para la lógica, o `moto`
  (`mock_aws`) para comprobar llamadas reales al SDK.
- Azure: inyecta `storage_client_factory` con dobles.
- Cada check nuevo necesita: caso positivo, caso negativo, paginación o varias regiones
  si aplica, error parcial (AccessDenied → ScanError, la auditoría continúa) y error de
  autenticación (aborta).

## Qué no hacer
- No añadir dependencias sin fijarlas con versión exacta en `requirements*.txt`.
- No cambiar los ids de los hallazgos ni el esquema JSON sin anotarlo como cambio incompatible.
- No subir reportes generados (`reporte_seguridad_*`, `reportes/`): contienen datos reales de cuentas.
- No usar credenciales con permisos de escritura para probar.
