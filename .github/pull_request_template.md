## Qué cambia y por qué

<!-- Una o dos frases. Enlaza la decisión o el hilo si la hay. -->

## Cómo se ha probado

- [ ] `python -m scripts.verify` (ruff, mypy, pytest, cobertura, Bandit, gitleaks y pip-audit)

## Impacto para el usuario

- [ ] Checks nuevos o cambios de severidad (README actualizado)
- [ ] Permisos nuevos (dentro de `SecurityAudit` / `Reader`, tabla del README actualizada)
- [ ] Cambio incompatible: ids de hallazgos, esquema JSON o flags (anotado en el CHANGELOG con su migración)
- [ ] Ninguno

## Checklist

- [ ] Entrada en `CHANGELOG.md` si el cambio es visible para el usuario
- [ ] `CLAUDE.md`, skill o `docs/decisions.md` actualizados si se aprendió algo
