# Animación de entrada Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mostrar al abrir la app una de tres animaciones de marca (A flechas y diana, B mirada de halcón, C una flecha), elegida al azar, que termina con la cara de Hawkeye viajando al logo de la barra superior.

**Architecture:** Un overlay a pantalla completa creado por JS sobre la SPA, con un SVG compartido (diana y flecha como `<symbol>`) y keyframes CSS por variante. La lógica de elección, duraciones y cierre vive en módulos ES puros e inyectables, testeables con `node --test` sin DOM real. La carga de datos de la app no espera a la animación.

**Tech Stack:** HTML/CSS/ES modules sin bundler, SVG, `node:test` (se corre con `make test-frontend` en Docker).

**Spec:** `docs/superpowers/specs/2026-12-23-intro-animation-design.md`

## Global Constraints

- Fondo plano `#6B238F`; solo papel `#F7F6F2` y tinta `#141517` en diana, flechas, trazos y texto. Sin bermellón (`#B8331F`), gradientes, `box-shadow` ni emojis.
- Sin librerías nuevas ni assets rasterizados nuevos; la cara es `/static/assets/hawkeye-logo.png`, mostrada a ≤ 200 px.
- CSP `script-src 'self'`: sin scripts ni handlers inline; JS en módulos.
- Duraciones totales: A ≈ 2500 ms, B ≈ 1800 ms, C ≈ 900 ms, incluyendo el cierre común de 450 ms.
- Se salta con clic o cualquier tecla; respeta `prefers-reduced-motion` (solo logo estático sobre el morado, sin movimiento).
- Una vez por apertura de la app (marca en `sessionStorage`); aleatoria uniforme entre A, B y C sin repetir la última (`localStorage`).
- Targets táctiles ≥ 44 px; el `body` no hace scroll mientras el overlay está activo; tipografía de la palabra `HAWKEYE`: Newsreader.
- Nombres de variante (usados en código, CSS y query): `arrows`, `hawk-eye`, `single-arrow`.

## Review Focus

- `localStorage`/`sessionStorage` que lanzan excepción (modo privado, cuota): la animación igual se reproduce y no rompe la app.
- Valor guardado de "última variante" corrupto o desconocido: se trata como sin historial.
- El logo de la barra superior no existe o mide 0×0 en el momento del cierre: no hay viaje, solo desvanecido; nunca queda el overlay colgado.
- Saltar dos veces, o saltar durante el cierre: la limpieza es idempotente (la clase del `body` y el overlay se quitan una sola vez y la promesa se resuelve una vez).
- Ventana angosta (360 px) y redimensionado durante la animación: el SVG usa `viewBox` y el overlay `position: fixed; inset: 0`, sin desbordar ni mover la interfaz.
- Recarga o vuelta a la pestaña: no se reproduce de nuevo en la misma sesión.

---

## File Structure

- `frontend/modules/intro-logic.js` (nuevo): funciones puras de elección y decisión.
- `frontend/modules/intro-art.js` (nuevo): constantes de arte compartidas y generadores de markup SVG.
- `frontend/modules/intro.js` (nuevo): controlador `playIntro` (montaje, temporizadores, saltar, cierre, limpieza).
- `frontend/intro.css` (nuevo): overlay, sistema de arte compartido, keyframes de A, B y C, estado reducido.
- `frontend/index.html`, `frontend/app.js` (modificar): enganche.
- `tests/frontend/intro-logic.test.mjs`, `intro-art.test.mjs`, `intro.test.mjs` (nuevos).
- `CLAUDE.md`, `README.md` (modificar): documentar la regla.

### Task 1: Lógica de elección

**Files:**
- Create: `frontend/modules/intro-logic.js`
- Test: `tests/frontend/intro-logic.test.mjs`

**Interfaces:**
- Produces:
  - `export const INTRO_VARIANTS: readonly ["arrows", "hawk-eye", "single-arrow"]`
  - `export const INTRO_DURATIONS_MS: { arrows: 2500, "hawk-eye": 1800, "single-arrow": 900 }` (total, incluye cierre)
  - `export const HANDOFF_MS = 450`
  - `export function pickIntroVariant(last: string | null | undefined, random: () => number): string`
  - `export function forcedIntroVariant(search: string): string | null` (lee `?intro=<variante>`; solo devuelve variantes válidas)
  - `export function decideIntroMode(opts: { reducedMotion: boolean; alreadyPlayed: boolean }): "full" | "static" | "skip"`

- [ ] **Step 1: Write the failing tests**
  - `pickIntroVariant never repeats last`: para cada variante `v` y `random` recorriendo `0, 0.34, 0.67, 0.999`, el resultado ≠ `v` y pertenece a `INTRO_VARIANTS`.
  - `pickIntroVariant ignores unknown or corrupt last`: con `last` = `"zzz"`, `null`, `undefined`, `""` devuelve una variante válida para `random()` en `0` y `0.999`.
  - `pickIntroVariant is uniform enough`: 3000 llamadas con `Math.random` y `last = null` dan cada variante entre 800 y 1200 veces.
  - `forcedIntroVariant`: `"?intro=hawk-eye"` → `"hawk-eye"`; `"?intro=nope"`, `""`, `"?x=1"` → `null`.
  - `decideIntroMode`: `{reducedMotion:false, alreadyPlayed:false}` → `"full"`; `{true,false}` → `"static"`; `alreadyPlayed:true` → `"skip"` en ambos casos de `reducedMotion`.
  - `durations`: `INTRO_DURATIONS_MS.arrows === 2500`, `"hawk-eye" === 1800`, `"single-arrow" === 900`, `HANDOFF_MS === 450`.

- [ ] **Step 2: Run to verify failure**

Run: `make test-frontend`
Expected: FAIL (`intro-logic.js` no existe).

- [ ] **Step 3: Implement the module** con los exports de arriba. Elegir entre las variantes distintas de `last` usando `Math.floor(random() * candidatos.length)`.

- [ ] **Step 4: Run to verify pass**

Run: `make test-frontend`
Expected: todos los tests en verde.

- [ ] **Step 5: Commit** `frontend/modules/intro-logic.js tests/frontend/intro-logic.test.mjs` con mensaje `feat(frontend): intro animation selection logic`.

### Task 2: Sistema de arte compartido y overlay base

**Files:**
- Create: `frontend/modules/intro-art.js`, `frontend/intro.css`
- Test: `tests/frontend/intro-art.test.mjs`

**Interfaces:**
- Consumes: `INTRO_VARIANTS` de Task 1.
- Produces:
  - `export const INTRO_COLORS = { purple: "#6B238F", paper: "#F7F6F2", ink: "#141517" }`
  - `export const INTRO_RING_RADII = [120, 92, 64, 36, 10]` (viewBox `0 0 400 400`, centro `200,200`, relleno alternado papel/tinta empezando por papel en el anillo exterior; trazo de tinta de 3 px)
  - `export function introSymbolsSvg(): string` (SVG oculto con `<symbol id="intro-bullseye">` y `<symbol id="intro-arrow">`; la flecha: astil papel de 150×6, punta triangular papel con trazo de tinta 3 px, dos plumas papel con trazo de tinta 3 px; apunta hacia la derecha)
  - `export function introStageMarkup(variant: string): string` (devuelve el `<svg class="intro-stage" viewBox="0 0 400 400" aria-hidden="true">` con `<use>` de los símbolos, más `<img class="intro-face" src="/static/assets/hawkeye-logo.png" alt="">` y `<p class="intro-wordmark">HAWKEYE</p>`; lanza `Error` si `variant` no es válida)
- Variables CSS en `intro.css` (`:root`): `--intro-ease: cubic-bezier(0.2, 0.8, 0.2, 1)`, `--intro-handoff: 450ms`.

- [ ] **Step 1: Write the failing tests**
  - `introStageMarkup rejects unknown variant` (assert.throws con `"nope"`).
  - `introStageMarkup includes face, wordmark and symbols for every variant`: contiene `intro-face`, `HAWKEYE`, `href="#intro-bullseye"`.
  - `palette stays flat and on-brand`: leyendo con `fs` `frontend/intro.css` y `frontend/modules/intro-art.js`, todos los colores hex (`/#[0-9a-f]{3,8}\b/gi`) pertenecen a `INTRO_COLORS` (comparando en minúsculas); ninguno contiene `gradient`, `box-shadow` ni `b8331f`.
  - `no inline script or handlers`: el markup no contiene `<script` ni `onclick=`/`onerror=`.

- [ ] **Step 2: Run to verify failure** (`make test-frontend`; esperado: FAIL).

- [ ] **Step 3: Implement** `intro-art.js` y la parte base de `intro.css`: `.intro-overlay` (`position: fixed; inset: 0; z-index: 100; background: #6B238F`), `.intro-stage` (centrado, `width: min(70vmin, 400px)`), `.intro-face` (`width: min(40vmin, 200px)`, centrada, `opacity: 0`), `.intro-wordmark` (Newsreader, papel, bajo la cara, `opacity: 0`), `body.intro-active { overflow: hidden }`, `body.intro-active .brand-logo { visibility: hidden }`, `.intro-overlay.is-static .intro-face { opacity: 1 }`, y el cierre (`.intro-overlay.is-closing` desvanece el fondo en `--intro-handoff`; la cara se mueve con `transform` y `transition` en `--intro-handoff`).

- [ ] **Step 4: Run to verify pass** (`make test-frontend`).

- [ ] **Step 5: Commit** `feat(frontend): shared intro art system`.

### Task 3: Controlador `playIntro`

**Files:**
- Create: `frontend/modules/intro.js`
- Test: `tests/frontend/intro.test.mjs`

**Interfaces:**
- Consumes: `pickIntroVariant`, `forcedIntroVariant`, `decideIntroMode`, `INTRO_DURATIONS_MS`, `HANDOFF_MS` (Task 1); `introSymbolsSvg`, `introStageMarkup` (Task 2).
- Produces:
  - `export const INTRO_LAST_KEY = "hawkeye.intro.last"` y `export const INTRO_PLAYED_KEY = "hawkeye.intro.played"`
  - `export function playIntro(env: { document: Document; localStore: Storage; sessionStore: Storage; reducedMotion: boolean; search: string; random: () => number; setTimeout: (fn: () => void, ms: number) => unknown; logoRect: () => { left: number; top: number; width: number; height: number } | null }): { variant: string | null; mode: "full" | "static" | "skip"; skip(): void; done: Promise<void> }`

Comportamiento: modo `skip` → no crea nada y `done` ya resuelta. En `full`/`static`: marca `INTRO_PLAYED_KEY` en `sessionStore` y guarda `INTRO_LAST_KEY` (solo en `full`); añade `intro-active` al `body`; monta el overlay con `introSymbolsSvg()` + `introStageMarkup(variant)` y la clase `intro-<variant>`; en `static` programa el cierre a los 600 ms; en `full` el cierre a `INTRO_DURATIONS_MS[variant] - HANDOFF_MS`. El cierre añade `is-closing` y, si `logoRect()` devuelve un rectángulo con ancho y alto > 0, fija en la cara la `transform` hacia ese rectángulo (traslación al centro del logo y escala `logo.width / cara.width`); luego, tras `HANDOFF_MS`, quita el overlay, quita `intro-active` y resuelve `done`. `skip()` y los eventos `click`/`keydown` del overlay llevan al cierre inmediato si no ha empezado, y no hacen nada si ya está cerrando. Todo acceso a `localStore`/`sessionStore` va en `try/catch`.

- [ ] **Step 1: Write the failing tests** (con `document` falso mínimo: `body.classList`, `createElement`, `body.appendChild`, `addEventListener`; `setTimeout` falso que acumula callbacks y un `flush(ms)`):
  - `plays full intro, marks session and stores last variant`.
  - `skips when already played this session` (`mode === "skip"`, `document.body` sin cambios).
  - `static mode under reduced motion shows no variant markup animation class and closes at 600ms`.
  - `?intro=single-arrow forces that variant`.
  - `survives throwing storage` (ambos stores lanzan): `mode === "full"` y `done` se resuelve.
  - `corrupt last value is ignored`.
  - `skip is idempotent`: llamar `skip()` tres veces y disparar un `click` deja `intro-active` quitada una vez y `done` resuelta una vez.
  - `missing or zero-size logo rect closes without travel and without hanging`: con `logoRect: () => null` y con ancho 0, `done` se resuelve tras `HANDOFF_MS`.
  - `closing does not wait for data`: el módulo no importa nada de `app.js` ni hace `fetch` (assert sobre el código fuente leído con `fs`: no contiene `fetch(` ni `EventSource`).

- [ ] **Step 2: Run to verify failure** (`make test-frontend`).

- [ ] **Step 3: Implement `playIntro`** según el comportamiento descrito; `done` es una `Promise` con un único `resolve` protegido por bandera.

- [ ] **Step 4: Run to verify pass** (`make test-frontend`).

- [ ] **Step 5: Commit** `feat(frontend): intro animation controller`.

### Task 4: Variante A, Flechas y diana

**Files:**
- Modify: `frontend/modules/intro-art.js` (markup de A), `frontend/intro.css`
- Test: `tests/frontend/intro-art.test.mjs`

**Interfaces:**
- Consumes: `introStageMarkup("arrows")`.
- Produces: clases `.intro-arrows .ia-bullseye`, `.ia-arrow-1`, `.ia-arrow-2`, `.ia-arrow-3`, y animaciones CSS correspondientes.

Coreografía (ms desde el inicio, total de juego 2050 + cierre 450): diana escala de 0,6 a 1 entre 100 y 400; flechas llegan en 450, 800 y 1150 (viaje de 250 ms con `--intro-ease`) desde ángulos −35°, 0° y +30° y se clavan en `(200,160)`, `(236,210)` y `(170,230)` del `viewBox`; cada impacto agita `.intro-stage` ±3 px durante 120 ms; entre 1500 y 1750 desvanecen anillos y flechas; la cara y la palabra `HAWKEYE` aparecen entre 1550 y 1900 y se mantienen hasta el cierre.

- [ ] **Step 1: Write the failing tests:** `arrows stage has one bullseye and exactly three arrows` (cuenta de `class="ia-arrow-`), y `arrows keyframes exist in intro.css` (el CSS contiene `@keyframes ia-` y los selectores `.intro-arrows .ia-arrow-3`).
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** markup y keyframes en el sistema compartido (mismos `INTRO_RING_RADII`, easing y colores).
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** `feat(frontend): intro variant A (arrows and bullseye)`.

### Task 5: Variante B, Mirada de halcón

**Files:**
- Modify: `frontend/modules/intro-art.js`, `frontend/intro.css`
- Test: `tests/frontend/intro-art.test.mjs`

**Interfaces:**
- Produces: clases `.intro-hawk-eye .ib-grid` (6 filas), `.ib-reticle`, `.ib-bullseye`.

Coreografía (juego 1350 + cierre 450): grilla de 6 filas de papel con opacidad 0,25 visible desde 0; la mira (anillo de radio 28 más cuatro marcas, trazo papel) recorre desde arriba a la izquierda hasta la fila 4 entre 100 y 700, con pasos discretos; a 700 "fija" con un pulso de escala (1 → 1,15 → 1, 150 ms); entre 700 y 1000 las filas se desvanecen y los anillos de la diana se cierran desde radio 160 hasta `INTRO_RING_RADII`; la cara aparece entre 1000 y 1350.

- [ ] **Step 1: Write the failing tests:** `hawk-eye stage has six grid rows, one reticle and one bullseye`; `hawk-eye keyframes exist in intro.css`.
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** markup y keyframes.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** `feat(frontend): intro variant B (hawk eye)`.

### Task 6: Variante C, Una flecha

**Files:**
- Modify: `frontend/modules/intro-art.js`, `frontend/intro.css`
- Test: `tests/frontend/intro-art.test.mjs`

**Interfaces:**
- Produces: clases `.intro-single-arrow .ic-arrow`, `.ic-ripple`, `.ic-bullseye`.

Coreografía (juego 450 + cierre 450): diana visible desde 0; la flecha cruza de izquierda al centro entre 0 y 250 y se clava en `(200,200)`; en 250 sale la onda (círculo con trazo papel de 4 px que crece de radio 0 a cubrir el `viewBox` en 350 ms mientras desvanece); la cara aparece entre 300 y 450.

- [ ] **Step 1: Write the failing tests:** `single-arrow stage has one arrow, one ripple and one bullseye`; `single-arrow keyframes exist`.
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** markup y keyframes.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** `feat(frontend): intro variant C (single arrow)`.

### Task 7: Enganche en la app, documentación y verificación visual

**Files:**
- Modify: `frontend/index.html` (enlazar `/static/intro.css` en `<head>`), `frontend/app.js` (importar `playIntro` y llamarlo antes de `loadSnapshot`), `CLAUDE.md`, `README.md`

**Interfaces:**
- Consumes: `playIntro` (Task 3).

En `app.js`, justo antes de `bindEvents();`: llamar `playIntro({ document, localStore: window.localStorage, sessionStore: window.sessionStorage, reducedMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches, search: window.location.search, random: Math.random, setTimeout: window.setTimeout.bind(window), logoRect: () => document.querySelector(".brand-logo")?.getBoundingClientRect() ?? null })`. No esperar su `done`: `loadSnapshot().then(connectSSE)` sigue igual. Acceder a `localStorage`/`sessionStorage` puede lanzar: envolver la obtención de ambos en una función auxiliar que devuelva un `Storage` falso vacío si falla.

- [ ] **Step 1: Wire it** según lo anterior.
- [ ] **Step 2: Document** en `CLAUDE.md` (sección Frontend) la regla: la animación de entrada vive en `frontend/modules/intro*.js` e `intro.css`, usa solo morado/papel/tinta, no bloquea la carga, se prueba con `?intro=<variante>`; y una línea en `README.md`.
- [ ] **Step 3: Run the whole suite**

Run: `make test && make test-frontend`
Expected: 131+ tests de Python y todos los de frontend en verde.

- [ ] **Step 4: Visual check** con `./run.sh` y el navegador (skill `claude-in-chrome` o ventana de escritorio): abrir `http://127.0.0.1:8787/?intro=arrows`, `?intro=hawk-eye` y `?intro=single-arrow` en sesiones nuevas (o limpiando `sessionStorage`), tomar capturas de la mitad y del final de cada una y confirmar: colores solo morado/papel/tinta, el logo de la barra no queda duplicado, el overlay desaparece y la interfaz responde; repetir con `prefers-reduced-motion` y con ancho 360 px.
- [ ] **Step 5: Commit** `feat(frontend): play intro animation on app start`.

---

## Self-review

- **Cobertura del spec:** tres variantes (Tasks 4 a 6), rotación sin repetir y una vez por apertura (Tasks 1 y 3), arte compartido y paleta (Task 2), saltar y reducción de movimiento (Task 3), cierre común (Tasks 2 y 3), documentación (Task 7). El destino del logo con `getBoundingClientRect` queda en Task 3 y 7.
- **Consistencia de tipos:** nombres de variante idénticos en todas las tareas (`arrows`, `hawk-eye`, `single-arrow`); `HANDOFF_MS` y `INTRO_DURATIONS_MS` definidos en Task 1 y usados en Task 3.
- **Riesgo conocido:** la coreografía fina (posiciones, tiempos) se ajusta en la verificación visual de Task 7; los números de las tareas 4 a 6 son el punto de partida.
