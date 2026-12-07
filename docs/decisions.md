# Registro de decisiones

Qué se decidió, cuándo y por qué, para no volver a discutirlo. La entrada más reciente va arriba.
Si una decisión deja de valer, no se borra: se añade una nueva que la sustituye.

| Fecha | Decisión | Por qué |
| :--- | :--- | :--- |
| 2026-12 | Se publica solo desde GitHub Actions al empujar un tag `vX.Y.Z`, con Trusted Publishing de PyPI (OIDC) y un entorno `pypi`; la imagen va a GHCR. El tag debe coincidir con `__version__` y con una sección fechada del CHANGELOG. | Sin tokens de PyPI guardados en ningún sitio, cada versión sale del mismo proceso reproducible y una versión no se publica a medias o con el número equivocado. |
| 2026-12 | Posicionamiento: pocos checks de alto impacto, cero falsos positivos e informe para no expertos y para consultores. Confirmado por Juan. | Prowler ya da gratis más de 2.500 checks y el marco ENS; competir en cantidad es perder. El hueco está en entender el resultado y saber qué arreglar primero. |
| 2026-12 | El inglés pasa a ser idioma de primera: README y página de PyPI en inglés (con versión en español) en la fase A y `--lang en\|es` para la CLI y los reportes en la fase B. | Decisión de Juan: el inglés es el idioma universal y limitar el público al español frena el crecimiento. |
| 2026-12 | Nombre del producto: **cloudtriage** (paquete de PyPI, paquete de Python y comando; `cspm` queda como alias). Elegido por Juan. | «Triage» es lo que hace la herramienta: ordenar por urgencia y decir qué arreglar primero. Se entiende en inglés y estaba libre en PyPI. |
| 2026-12 | El código vive en el paquete `cloudtriage/`. `main.py` en la raíz queda como atajo. | Instalar módulos sueltos llamados `core` o `reporters` en `site-packages` chocaría con otros paquetes. El atajo mantiene `python main.py`, Docker y el workflow semanal sin cambios. |
| 2026-12 | `pyproject.toml` declara solo las dependencias directas con rangos compatibles (`>=probada,<siguiente mayor`); `requirements.txt` sigue con versiones exactas para CI y Docker. | Fijar versiones exactas en un paquete de PyPI rompe la instalación junto a otros paquetes. El CI y la imagen siguen siendo reproducibles. |
| 2026-12 | Versión mínima: Python 3.11 (antes 3.10). | Python 3.10 llegó al final de su vida en octubre de 2026 y dependencias como `fpdf2`, `fonttools` y `pycparser` ya lo han abandonado. Mantenerlo obligaría a congelar versiones con `ignore` en Dependabot. |
| 2026-12 | El roadmap y las decisiones viven en el repo (`docs/`), no en un proyecto de Claude. | El roadmap anterior se perdió al borrar el proyecto donde estaba. El repo es lo único que perdura. |
| 2026-12 | Flujo de trabajo: una tarea = una rama = un PR, con CI obligatorio; el merge lo hace Juan. | Sustituye al flujo de copiar prompts entre un Claude «arquitecto» y otro «ejecutor»: el mismo Claude que lee el código planifica, implementa y abre el PR, y los tests deciden. |
| 2026-12 | Público objetivo (propuesto): equipos pequeños en AWS/Azure sin especialista en seguridad, y consultores que les auditan. | Prowler y ScoutSuite ya cubren al experto con cientos de checks. Aquí competimos con pocos checks de alto impacto, cero ruido y reportes que entiende alguien que no es de seguridad. |
| 2026-12 | Los commits usan el email noreply de GitHub. | Es un repo público y GitHub rechaza los push que exponen el email personal. |
| 2026-12 | Severidades en inglés (`CRITICAL`…`INFO`); los valores en español de los flags quedan obsoletos con aviso. | Estándar del sector y lo que esperan herramientas de terceros que lean el JSON. |
| 2026-12 | Textos para el usuario en español y docstrings en inglés, hasta que la fase 2 del roadmap unifique el idioma. | El público actual es hispanohablante; el código sigue la convención habitual. |
| 2026-12 | Los ids de hallazgo son estables y únicos, e incluyen región o suscripción cuando hace falta. | Son la clave para comparar ejecuciones (bases de referencia, supresiones, histórico). Cambiarlos es un cambio incompatible. |
| 2026-12 | Un fallo en un recurso, región o check es un error parcial y la auditoría sigue; solo las credenciales inválidas abortan. | Una cuenta real casi nunca da permisos en todo. Abortar por un bucket haría la herramienta inútil, y silenciar el error daría una falsa sensación de seguridad. |
| 2026-12 | Antes de marcar algo como CRITICAL se tienen en cuenta las configuraciones de cuenta que lo anulan (Block Public Access de S3, `allowBlobPublicAccess` en Azure). | Los falsos positivos son lo que hace que la gente deje de usar un CSPM. |
| Antes de 2026-12 | Solo llamadas de lectura, cubiertas por `SecurityAudit` (AWS) y `Reader` (Azure). | El usuario tiene que poder ejecutarla sin miedo y con una política estándar que su equipo ya conoce. |
| Antes de 2026-12 | Ningún test llega a la nube real. | CI rápido, gratuito y reproducible; sin riesgo de credenciales en el pipeline. |
| Antes de 2026-12 | No se suben reportes generados al repo. | Contienen datos reales de cuentas. |
| Antes de 2026-12 | Dependencias fijadas a versión exacta; Actions fijadas por SHA. | Builds reproducibles y menos superficie de ataque en la cadena de suministro. |
