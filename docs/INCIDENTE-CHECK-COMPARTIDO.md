# Incidente detectado en la validación: check obligatorio compartido entre etapas

## Qué pasó

Durante la ejecución de los escenarios, el PR #4 `dev → main` (escenario E05, debía quedar **bloqueado**)
pudo integrarse:

| Hora (UTC) | Evento |
|---|---|
| 01:26:12 | El pipeline del PR #4 (`dev → main`) falla en **Validación de ramas** → check `Resultado del control DevSecOps` = ❌ |
| 01:29:32 | El pipeline del PR #2 (`dev → test`) termina en ✅ sobre **el mismo commit** (`2d2fe88`), porque ambos PR parten de `dev` |
| 01:31:12 | GitHub considera cumplido el check obligatorio del PR #4 y se habilita su merge |

## Causa raíz

GitHub evalúa los *required status checks* **por commit**, no por Pull Request. Ambos PR tenían el mismo commit
de origen y el check obligatorio tenía el **mismo nombre** en todas las etapas, así que el resultado más reciente
(el ✅ de la promoción a `test`) satisfizo también la regla de `main`.

No hubo bypass: el ruleset se cumplió tal como estaba configurado. El fallo era de diseño.

## Corrección

1. El job de decisión se llama según la rama destino: `Resultado del control DevSecOps (dev|test|main)`.
2. Un ruleset por rama (`.github/rulesets/rama-dev.json`, `rama-test.json`, `rama-main.json`), cada uno exige
   **solo** el check de su etapa. Un ✅ de un PR hacia `test` ya no puede habilitar un merge hacia `main`.
3. El escenario E05 se vuelve a ejecutar tras la corrección para demostrar el bloqueo.

## Lección

Los controles por etapa deben estar **ligados a la etapa** (nombre del check + regla de la rama), no solo al
commit. Es un ejemplo de por qué la validación con escenarios reales (sección 4.6 del PDF) es necesaria: el
pipeline pasaba todas las pruebas locales y la falla solo apareció con dos PR concurrentes sobre el mismo commit.
