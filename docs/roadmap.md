# Roadmap

> Versión del 2026-12-07, aprobada por Juan. Sustituye al borrador del 2026-12-05.
> El análisis completo (mercado, precios, monetización) está en el documento
> «CSPM Ligero: hoja de ruta del producto» del proyecto de Claude; este fichero es
> la referencia que perdura. Cada cambio de rumbo se anota en `docs/decisions.md`.

## Hacia dónde va

**En un minuto y con solo lectura, sabes las 5 cosas que más riesgo tienen en tu AWS o
Azure y cómo arreglarlas, sin ruido.** Para equipos pequeños sin especialista en
seguridad y para los consultores que les auditan, en inglés.

No competimos en número de checks con Prowler (2.500+ checks gratis). Competimos en
cero falsos positivos, en un informe que entiende alguien que no es de seguridad y en
un entregable que un consultor da a su cliente tal cual.

Cada fase termina en una versión publicada y en una condición que hay que cumplir
antes de pasar a la siguiente. Calendario orientativo con 8–10 horas a la semana.

## Fase A · v2.0 Lanzamiento (semanas 1–2)

- [x] Nombre **cloudtriage**: paquete `cloudtriage/`, `pyproject.toml` y comando `cloudtriage` (alias `cspm`).
- [ ] Renombrar el repo a `cloudtriage` (GitHub redirige los enlaces antiguos).
- [x] Workflow de publicación: PyPI con Trusted Publishing e imagen en GHCR al crear un tag.
- [ ] Configurar el Trusted Publisher en PyPI y el entorno `pypi` en GitHub (Juan).
- [x] README en inglés (con `README.es.md`) e inicio rápido de tres comandos.
- [ ] Informe de ejemplo anonimizado en el README.
- [x] Tag y release 2.0.0 en GitHub con el CHANGELOG.

Condición: alguien ajeno instala y ejecuta en menos de 5 minutos.

## Fase B · v3.0 El informe como producto (semanas 3–5)

- [x] Informe HTML de un solo fichero: «Top 5 de arreglos», nota de A a F y hallazgos por urgencia.
- [x] Remediación paso a paso por hallazgo (consola y CLI) y una frase de impacto en lenguaje de negocio.
- [x] ~~`--lang en|es`~~ Todo en inglés (decisión de Juan del 2026-12-09).

Condición: tres personas que no son de seguridad entienden su informe sin preguntar.

## Fase C · v3.1 Cobertura de alto impacto (semanas 5–9)

- [x] Laboratorio Terraform (cuenta AWS y suscripción Azure) con cada mala configuración conocida (`lab/`).
- [ ] Checks, en este orden (severidad a decidir antes de programar cada uno):
  1. AWS: cuenta raíz con claves de acceso.
  2. AWS: claves de acceso de más de 90 días o sin uso.
  3. AWS: puertos de bases de datos abiertos a internet (3306, 5432, 1433, 27017, 6379).
  4. Azure: NSG con SSH o RDP abiertos a internet.
  5. AWS: snapshots de EBS o RDS públicos.
  6. AWS: RDS accesible públicamente.
  7. Azure: firewall de SQL abierto a `0.0.0.0`.
  8. AWS: GuardDuty desactivado.
  9. Azure: Storage sin HTTPS obligatorio o con TLS < 1.2.
  10. AWS: instancias EC2 con IMDSv1.
  11. AWS: cifrado de EBS por defecto desactivado.
  12. AWS: política de contraseñas de IAM débil.
  13. ~~Azure: Defender for Cloud sin planes activos.~~ Descartado (ver `docs/decisions.md`).
- [ ] Cada check mapeado a su control CIS en el informe.

Condición: el laboratorio se detecta al 100 % y sin hallazgos de más.

## Fase D · v3.2 Integración continua (semanas 9–11)

- [ ] GitHub Action oficial con `--fail-on-severity`.
- [ ] Salida SARIF para la pestaña Security de GitHub.
- [ ] Línea base y supresiones con motivo y caducidad: fallar solo con hallazgos nuevos.

## Fase E · v4 Validación comercial (desde la semana 12)

- [ ] Entrevistas con 5–10 consultores o MSP pequeños (Juan no conoce ninguno todavía:
  buscar en comunidades de AWS/Azure y en LinkedIn).
- [ ] Comparativa entre dos auditorías (qué apareció, qué se arregló).
- [ ] AWS Organizations: todas las cuentas asumiendo un rol.

Condición para construir una edición Pro: 3 consultores dicen que la pagarían.

## Monetización (por validar)

La CLI sigue siendo libre (MIT). Primero, auditorías hechas por Juan con la herramienta;
después, una edición Pro para consultores (marca blanca, comparativas, varios clientes)
en un paquete aparte con licencia comercial. Fuera por ahora: SaaS con histórico.

## Fuera de alcance por ahora

GCP, Kubernetes y escaneo de IaC, hasta que AWS y Azure estén completos en lo que importa.
