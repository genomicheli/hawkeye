# Animación de entrada de Hawkeye

## Intención
Dar identidad a la apertura de la app con una animación de marca: fondo morado, flechas y diana que terminan en la cara de Hawkeye. Pedido por el dueño del proyecto (ver conversación del 2026-12-23); no hay un problema funcional que resolver.

## Objetivos
- Tres animaciones distintas que rotan de forma aleatoria en cada apertura de la app:
  - **A, Flechas y diana (~2,5 s):** aparece la diana; tres flechas la golpean una tras otra, con un temblor leve en cada impacto; los anillos se desvanecen y la cara aparece en su lugar.
  - **B, Mirada de halcón (~1,8 s):** una mira recorre una grilla tenue de filas de proyectos, fija una, los anillos se cierran en la diana y aparece la cara.
  - **C, Una flecha (<1 s):** una flecha cruza la pantalla, clava en el centro y una onda desde el impacto revela la cara y la interfaz.
- **Consistencia de arte:** las tres comparten el mismo sistema visual (ver abajo) y terminan igual: la cara centrada, el logo viajando a su lugar en la barra superior y la interfaz entrando.
- Se puede saltar con un clic o cualquier tecla.
- Respeta `prefers-reduced-motion`: se muestra solo el logo sobre el fondo morado, sin movimiento, y pasa a la interfaz.

## No objetivos
- No es una pantalla de carga: no espera al escaneo ni muestra progreso real (descartado el enfoque D).
- No cambia la pantalla Tk de actualización previa al arranque (`desktop/launcher.py`).
- No agrega assets rasterizados nuevos; no hay configuración de usuario por ahora.

## Antiobjetivos
- Que retrase el uso real: la animación nunca bloquea la carga de datos, que ocurre en paralelo debajo.
- Que viole el estándar visual de `CLAUDE.md`: gradientes, `box-shadow`, emojis, bermellón fuera de alertas.
- Que se repita la misma animación dos veces seguidas.

## Sistema de arte compartido
- Fondo plano `#6B238F`. Solo papel `#F7F6F2` y tinta `#141517` para diana, flechas y trazos. Sin bermellón, sin gradientes, sin sombras.
- Una única definición SVG (`<symbol>`) de la diana (anillos concéntricos, mismo grosor de trazo) y una única de flecha (astil, punta y plumas), reutilizadas por A, B y C.
- Mismas curvas de easing y mismos tiempos de impacto, desvanecido y transición final en las tres.
- La cara es `frontend/assets/hawkeye-logo.png`, mostrada a ≤ 200 px para que no se vea blanda. La palabra `HAWKEYE` en Newsreader aparece bajo la cara al final.
- Cierre común: la cara viaja desde el centro a la posición del logo de la barra superior (`.brand-logo`) y el overlay se desvanece.

## Restricciones
- Frontend estático sin bundler: HTML, CSS y ES modules en `frontend/`; sin librerías nuevas.
- La CSP es `script-src 'self'`: nada de scripts ni handlers inline; el JS va en un módulo propio.
- Targets ≥ 44 px en móvil para cualquier control; `body` sin scroll mientras el overlay está activo.
- Los tests de frontend corren con `make test-frontend` (Docker); la lógica de elección debe ser una función pura testeable.

## Aproximaciones consideradas
1. **SVG + CSS con un módulo JS corto (elegida):** una sola capa overlay con SVG; CSS maneja los keyframes y JS solo elige la variante, la salta y limpia. Sin dependencias, respeta la CSP y el estándar visual.
2. **Canvas/JS imperativo:** más control para efectos, pero más código, peor accesibilidad y más difícil de mantener consistente.
3. **Video o Lottie:** exige assets pesados y una librería; contradice "sin assets" y la paleta exacta.

## Decisiones del dueño
- Las tres variantes, rotación aleatoria, consistencia de arte.
- Se descartó que dependa de la carga real.

## Decisiones mías (para revisar)
- Aleatoria uniforme entre A, B y C, sin repetir la última (guardada en `sessionStorage`... no: en `localStorage` para que valga entre aperturas).
- Se muestra una vez por apertura de la app, no al recargar ni al volver a la pestaña (marca en `sessionStorage`).
- Sin ajuste de usuario para apagarla; si cansa, se agrega después un interruptor en Entorno.
- La cara se sirve desde el PNG existente; si se ve blanda se puede regenerar a mayor resolución más adelante.

## Pendiente para quien construya
- Trazado exacto de las flechas y la diana, y la coreografía fina de tiempos.
- Cómo calcular el destino del logo de la barra superior con `getBoundingClientRect`.
