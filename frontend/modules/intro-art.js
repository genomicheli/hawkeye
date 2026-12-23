/* Shared art system for the intro animation: one bullseye, one arrow, one palette. */

import { INTRO_VARIANTS } from "./intro-logic.js";

export const INTRO_COLORS = Object.freeze({
  purple: "#6B238F",
  paper: "#F7F6F2",
  ink: "#141517",
});

/** Bullseye ring radii in the 400x400 stage viewBox (centre 200,200), outermost first. */
export const INTRO_RING_RADII = Object.freeze([120, 92, 64, 36, 10]);

const STROKE = 3;

function bullseyeSymbol() {
  const rings = INTRO_RING_RADII.map((r, i) => {
    const fill = i % 2 === 0 ? INTRO_COLORS.paper : INTRO_COLORS.ink;
    return `<circle class="ring ring-${i}" cx="200" cy="200" r="${r}" fill="${fill}" stroke="${INTRO_COLORS.ink}" stroke-width="${STROKE}"/>`;
  }).join("");
  return `<symbol id="intro-bullseye" viewBox="0 0 400 400">${rings}</symbol>`;
}

function arrowSymbol() {
  const s = `fill="${INTRO_COLORS.paper}" stroke="${INTRO_COLORS.ink}" stroke-width="${STROKE}" stroke-linejoin="round"`;
  return (
    `<symbol id="intro-arrow" viewBox="0 0 180 32">` +
    `<rect x="10" y="13" width="150" height="6" ${s}/>` +
    `<polygon points="156,2 178,16 156,30" ${s}/>` +
    `<polygon points="2,2 22,13 12,16 2,16" ${s}/>` +
    `<polygon points="2,30 22,19 12,16 2,16" ${s}/>` +
    `</symbol>`
  );
}

/** Hidden SVG holding the shared symbols; mounted once inside the overlay. */
export function introSymbolsSvg() {
  return (
    `<svg class="intro-symbols" width="0" height="0" aria-hidden="true" focusable="false">` +
    `<defs>${bullseyeSymbol()}${arrowSymbol()}</defs></svg>`
  );
}

/** Outer ring left behind when the bullseye dissolves: the paper disc the face sits on. */
const DISC = `<circle class="intro-disc" cx="200" cy="200" r="${INTRO_RING_RADII[0]}" fill="${INTRO_COLORS.paper}" stroke="${INTRO_COLORS.ink}" stroke-width="${STROKE}"/>`;

const BULLSEYE_USE = `<use class="intro-bullseye" href="#intro-bullseye" width="400" height="400"/>`;

/** Variant A: tip positions (stage units) and approach angles of the three arrows. */
const ARROWS_A = [
  { tip: [200, 160], angle: -35 },
  { tip: [236, 210], angle: 0 },
  { tip: [170, 230], angle: 30 },
];

function arrowsContent() {
  const arrows = ARROWS_A.map(
    ({ tip, angle }, i) =>
      `<g class="ia-arrow ia-arrow-${i + 1}" transform="translate(${tip[0]} ${tip[1]}) rotate(${angle})">` +
      `<g class="ia-fly"><use href="#intro-arrow" x="-178" y="-16" width="180" height="32"/></g></g>`,
  ).join("");
  return `<g class="ia-art">${BULLSEYE_USE}${arrows}</g>`;
}

/** Variant B: six faint project rows, a sweeping reticle and the bullseye closing in. */
function hawkEyeContent() {
  const rows = Array.from({ length: 6 }, (_, i) => {
    return `<rect class="ib-row ib-row-${i + 1}" x="40" y="${60 + i * 50}" width="320" height="18" rx="2" fill="${INTRO_COLORS.paper}"/>`;
  }).join("");
  const ticks = [
    [0, -38, 0, -28],
    [0, 28, 0, 38],
    [-38, 0, -28, 0],
    [28, 0, 38, 0],
  ]
    .map(([x1, y1, x2, y2]) => `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/>`)
    .join("");
  const reticle =
    `<g class="ib-reticle" fill="none" stroke="${INTRO_COLORS.paper}" stroke-width="3">` +
    `<circle r="28"/>${ticks}</g>`;
  return `<g class="ib-grid">${rows}</g><g class="ib-art">${BULLSEYE_USE}</g>${reticle}`;
}

/** Variant C: one arrow into the centre and a ripple from the impact. */
function singleArrowContent() {
  return (
    `<g class="ic-art">${BULLSEYE_USE}` +
    `<g class="ic-arrow" transform="translate(200 200)"><g class="ic-fly">` +
    `<use href="#intro-arrow" x="-178" y="-16" width="180" height="32"/></g></g></g>` +
    `<circle class="ic-ripple" cx="200" cy="200" r="10" fill="none" stroke="${INTRO_COLORS.paper}" stroke-width="4"/>`
  );
}

/** Per-variant stage content. */
const VARIANT_CONTENT = {
  arrows: arrowsContent,
  "hawk-eye": hawkEyeContent,
  "single-arrow": singleArrowContent,
};

export function introStageMarkup(variant) {
  if (!INTRO_VARIANTS.includes(variant)) throw new Error(`Unknown intro variant: ${variant}`);
  return (
    `<svg class="intro-stage" viewBox="0 0 400 400" aria-hidden="true">${DISC}${VARIANT_CONTENT[variant]()}</svg>` +
    `<img class="intro-face" src="/static/assets/hawkeye-logo.png" alt="" width="200" height="200"/>` +
    `<p class="intro-wordmark">HAWKEYE</p>`
  );
}
