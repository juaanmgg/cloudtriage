---
name: "cspm-nuevo-check"
description: "Añadir un check de seguridad nuevo (AWS o Azure) al repo cloudtriage: código, tests, permisos, README y CHANGELOG."
---

# Añadir un check nuevo a cloudtriage

Lee primero `CLAUDE.md` del repo (modelo de errores y convenciones). Sigue estos pasos en orden y no te saltes ninguno.

## 1. Diseño (antes de escribir código)
Escribe y confirma con el usuario:
- **check-id** en kebab-case (p. ej. `cloudtrail-disabled`) y el **id del hallazgo**: `aws-<check-id>-<resource-id>`. Tiene que ser estable y único; incluye la región o la suscripción si el recurso no es global.
- **Llamadas a la API**: solo lectura. Comprueba que están en la política gestionada `SecurityAudit` (AWS) o en el rol `Reader` (Azure). Si no lo están, avisa al usuario.
- **Matriz de severidad**: qué condición produce cada severidad y por qué. Cita la documentación del proveedor o el control CIS si lo hay. Piensa en los falsos positivos: ¿hay una configuración de cuenta que anule el problema (como el Public Access Block de S3 o allowBlobPublicAccess en Azure)?
- **Alcance**: global, por región (`self.resolve_regions()`) o por suscripción.

## 2. Implementación
- AWS: método `check_<nombre>(self) -> Iterator[Finding]` en `cloudtriage/cspm_auditor.py`, registrado en `audit()` con `yield from self.run_check("<check>", self.check_<nombre>)`.
- Azure: lo mismo en `cloudtriage/azure_auditor.py`, recorriendo `self.resolve_subscriptions()`.
- Clientes con `self._client(servicio, región)`. Usa paginadores siempre.
- Regional: `self._audit_regions(...)`, como hace `check_open_ports`. Otro paralelismo: `self.run_parallel(...)`. La función de cada región o recurso es un generador: así no se pierde lo leído si caduca la sesión.
- Error en un recurso o región → `self.handle_resource_error(check, recurso, error)`. Si falla todo → `raise ResourceAccessError(...)`.
- Hallazgos con `self._finding(...)`: descripción y remediación en inglés, concretas y accionables.
- Lógica pura (evaluar una regla o una política) en funciones de módulo, para testearlas sin mocks.
- Docstring en inglés con la matriz de severidad.
- Catálogo: añade el `check_id` a `CHECK_IDS` en `cloudtriage/catalog/__init__.py` (en su lugar de prioridad para el «Top 5») y una entrada en `cloudtriage/catalog/checks.json` con título, impacto en lenguaje de negocio, pasos en consola, comandos CLI (puede ser `[]`), enlace a la documentación oficial y control CIS. `tests/test_catalog.py` falla si falta.

## 3. Tests (`tests/test_<proveedor>_<servicio>.py`)
Como mínimo:
1. Caso positivo: genera el hallazgo con el id, la severidad y el recurso esperados.
2. Caso negativo: un recurso bien configurado no genera nada.
3. El caso que anula el problema (configuración de cuenta) no genera nada.
4. Paginación o varias regiones, si aplica.
5. `AccessDenied` en un recurso → `ScanError` y el resto sigue.
6. Fallo total → check en `checks_failed`.
7. Error de autenticación (`ExpiredToken`) → aborta con `AuthenticationError`.
Usa `FakeSession` para la lógica y `moto` cuando quieras validar la forma real de la respuesta del SDK. Nunca uses un `sleep` real.
Ojo con los valores por defecto de `moto`: no siempre coinciden con AWS (por ejemplo, una trail de CloudTrail nueva no tiene selectores de eventos en `moto` y en AWS sí). Fija explícitamente en el test lo que el check evalúa.
Un check de cuenta (no de recurso) usa el id de cuenta como `resource-id`: `aws-<check-id>-<account-id>`.

## 4. Documentación
- README (`README.md`, en inglés): fila en la tabla de checks (proveedor, id, severidad, qué detecta) y acciones nuevas en la tabla de permisos mínimos.
- CHANGELOG (en inglés): entrada en `### Added` de `## [Unreleased]`.

## 5. Verificación
```bash
python -m scripts.verify
```
Debe terminar en `PASS`. Commit: `feat(<proveedor>): añadir check <check-id>`.

## 6. Entrega
Resume para el usuario: qué detecta, la matriz de severidad, los permisos nuevos y los casos límite que decidiste. Así podrá revisar el criterio, no solo el código.