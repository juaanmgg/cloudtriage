# Changelog

Todos los cambios relevantes de este proyecto se documentan en este fichero.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
proyecto usa [Versionado Semántico](https://semver.org/lang/es/).

## [2.0.0] - Sin publicar

### ⚠️ Cambios incompatibles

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

### Añadido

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

- Un Security Group genera un único hallazgo por puerto aunque varias reglas
  lo abran (antes, uno por regla y con ids duplicados).
- Los reportes se generan siempre, también cuando no hay hallazgos, para dejar
  constancia del escaneo y de sus errores.
- El timestamp del nombre de los reportes pasa a ser UTC (antes, hora local).
- Código de salida 2 si **todos** los checks fallaron.
- `pytest` sale de `requirements.txt`; las herramientas de desarrollo están en
  `requirements-dev.txt`.
