# Roadmap

> Borrador del 2026-12-05. Se rehízo desde cero porque el anterior se perdió. Es una propuesta:
> el orden y el alcance los decide Juan, y cada cambio de rumbo se anota en `docs/decisions.md`.

## Hacia dónde va

Un CSPM que una empresa pequeña sin especialista en seguridad, o el consultor que la audita,
pueda ejecutar en un minuto con permisos de solo lectura y entender sin ayuda:
**pocos checks, todos de alto impacto, cero falsos positivos y una remediación que se puede seguir paso a paso.**

No competimos en número de checks con Prowler o ScoutSuite. Competimos en señal frente a ruido,
en claridad del reporte y en lo fácil que es meterlo en un pipeline.

## Fase 1: base sólida (hecha, pendiente de publicar como 2.0.0)

Modelo de errores parciales, AWS multi-región, Azure por plano de gestión, matriz de severidad
sin falsos positivos en S3 y Azure Storage, CI con ruff + mypy strict + pytest al 85 %.

- [ ] Publicar la 2.0.0: tag, release en GitHub con el CHANGELOG e imagen Docker.

## Fase 2: que cualquiera pueda usarla

- [ ] Instalación con `pip install` (`pyproject.toml` y publicación en PyPI) y un comando `cspm`.
- [ ] Idioma unificado: textos de usuario en inglés y español con `--lang`, para no limitar el público.
- [ ] README con un inicio rápido de tres comandos y un ejemplo de reporte real (anonimizado).
- [ ] Reporte HTML de un solo fichero, más fácil de compartir que el PDF.

## Fase 3: cobertura de lo que más importa

Checks priorizados por impacto real (incidentes frecuentes y controles CIS de nivel 1), no por cantidad.

- AWS: CloudTrail desactivado o sin multirregión, claves de acceso antiguas o sin uso,
  snapshots de EBS/RDS públicos, RDS accesible desde internet, GuardDuty desactivado,
  política de contraseñas de IAM débil.
- Azure: NSG con SSH/RDP abiertos a internet, firewall de SQL abierto a `0.0.0.0`,
  Storage sin HTTPS obligatorio o con TLS antiguo, Defender for Cloud desactivado.
- [ ] Mapear cada check a su control CIS en el reporte.

## Fase 4: integración continua

- [ ] GitHub Action oficial (`uses: juaanmgg/cspm-ligero-aws@v2`), con `--fail-on-severity`.
- [ ] Salida SARIF para verlo en la pestaña Security de GitHub.
- [ ] Línea base y supresiones: aceptar un hallazgo con motivo y fecha de caducidad,
  y fallar solo con hallazgos nuevos (los ids estables lo permiten).
- [ ] AWS Organizations: auditar todas las cuentas asumiendo un rol.

## Fase 5: lo que podría ser de pago (por validar)

Solo si las fases anteriores tienen usuarios. La CLI sigue siendo libre.

- Informe PDF con la marca del consultor y resumen ejecutivo para clientes.
- Modo continuo con histórico: qué apareció, qué se arregló y cuánto tardó.
- Paquetes de cumplimiento (CIS, ENS para el sector público español).

## Cómo medimos si mejora

- [ ] Una cuenta AWS y una suscripción Azure de laboratorio con malas configuraciones conocidas,
  montadas con Terraform, para comprobar en cada versión que se detecta todo y no sobra nada.
