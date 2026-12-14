# Guía de trabajo del equipo — escenarios de validación

Cada integrante trabaja desde **su propia cuenta de GitHub** en una rama `feature/*` creada desde `dev`.
Así los commits, Pull Requests y evidencias quedan a nombre de quien hizo el trabajo (requisito del PDF:
la participación se evidencia con commits y solicitudes de integración).

## 0. Preparación (una vez por integrante)

```bash
git clone https://github.com/AlissonAyo/proyecto-integrador-devsecops.git
cd proyecto-integrador-devsecops
git config user.name  "<tu nombre>"
git config user.email "<el correo de tu cuenta de GitHub>"
git checkout dev && git pull
```

Flujo de cada tarea:

```bash
git checkout dev && git pull
git checkout -b feature/<nombre-corto>
# ... cambios ...
git add <archivos> && git commit -m "<tipo>: <descripción>"
git push -u origin feature/<nombre-corto>
gh pr create --base dev --title "<título>" --body "<qué y por qué>"
```

Para cada escenario guarda en `docs/evidencias/EXX/`: enlace del PR, captura de los checks, el reporte
`reporte-seguridad` (JSON/HTML) y, si aplica, la captura del mensaje de Telegram.

---

## Reparto de escenarios

| Integrante | Escenarios | Microservicio |
|---|---|---|
| Alisson Ayo (`AlissonAyo`) | E01, E06, E07, E11 | `order` + flujo de promoción |
| Xavier Altamirano (`XavierAlt23`) | E02, E10, E03 | `ms-users-nestjs` |
| Yuliana Valencia (`Yulianavv`) | E09, E08, E12, E04, E05 | `product-service` |

### Alisson — E01 (feature → dev sin hallazgos)
Rama `feature/orden-resumen`: agrega en `order` una mejora sin riesgos (p. ej. un método de servicio que
calcule el total de ítems usando datos ya validados, con su prueba unitaria). PR a `dev` → todos los
controles en verde → merge.

### Xavier — E02 y E10 (vulnerabilidad detectada y corrección)
Rama `feature/usuarios-busqueda`, en `ms-users-nestjs`:
1. **E02:** agrega un endpoint que construya SQL con la entrada del usuario, p. ej.
   `this.dataSource.query(\`SELECT id, email FROM users WHERE nombres = '${nombre}'\`)`, o que decodifique
   un JWT con `jwt.decode()` sin verificar la firma. PR a `dev` → **merge bloqueado + Telegram**.
2. **E10:** en la misma rama, corrige (consulta parametrizada `WHERE nombres = $1` con `[nombre]`,
   o `jwtService.verifyAsync`) → commit + push al **mismo PR** → el pipeline se ejecuta de nuevo y aprueba.

### Xavier — E03 (feature → test)
Desde cualquier rama `feature/*`: `gh pr create --base test` → **Validación de ramas** falla.

### Yuliana — E09 (fallo de pruebas)
Rama `feature/productos-precio`, en `product-service`: cambia una prueba o una validación de
`app/schemas/product.py` de forma que una prueba de `tests/` falle → PR a `dev` → **integración bloqueada**
por el job `product-service (Python) — compilación y pruebas`. Luego revierte.

### Yuliana — E08 y E12 (fallo del modelo / fallo de Telegram)
- **E08:** en un PR abierto agrega la etiqueta `simular-fallo-modelo` → el modelo termina con código 2 →
  **bloqueo preventivo** + Telegram.
- **E12:** en un PR con hallazgos (p. ej. el de Xavier antes de corregir) agrega la etiqueta
  `simular-fallo-telegram` → en `Notificación Telegram` aparece la advertencia del fallo y el PR
  **sigue bloqueado**.

### Yuliana — E04 y E05 (integraciones prohibidas)
- **E04:** PR `feature/... → main` → bloqueado.
- **E05:** PR `dev → main` → bloqueado.

### Alisson — E06, E07 y E11 (promoción y push directo)
- **E06:** PR `dev → test` cuando dev tenga los cambios aprobados → controles + pruebas de sistema → merge.
- **E07:** PR `test → main` → validación final de seguridad → merge → se crea el release `vX.Y.0`.
- **E11:** `git checkout dev && git commit --allow-empty -m "prueba" && git push origin dev` → **rechazado**.

---

## Qué debe saber explicar cada integrante (defensa individual)

- El flujo `feature → dev → test → main` y por qué se bloquean las otras combinaciones.
- Qué hace cada job de `.github/workflows/devsecops-pr.yml` y cómo se decide el check obligatorio.
- Cómo VulnMiner detecta y clasifica (SEMMA, TF-IDF + 26 señales, LogisticRegression OvR, umbrales F0.5)
  y sus códigos de salida 0/1/2.
- Por qué el modelo y los scripts se toman de la rama protegida y por qué Telegram usa `workflow_run`.
- El escenario que ejecutó y cómo reproducirlo en vivo.
