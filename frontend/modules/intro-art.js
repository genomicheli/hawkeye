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

/** Per-variant stage content (variants A, B and C extend this map). */
const VARIANT_CONTENT = {
  arrows: () => `<use class="intro-bullseye" href="#intro-bullseye" width="400" height="400"/>`,
  "hawk-eye": () => `<use class="intro-bullseye" href="#intro-bullseye" width="400" height="400"/>`,
  "single-arrow": () => `<use class="intro-bullseye" href="#intro-bullseye" width="400" height="400"/>`,
};

export function introStageMarkup(variant) {
  if (!INTRO_VARIANTS.includes(variant)) throw new Error(`Unknown intro variant: ${variant}`);
  return (
    `<svg class="intro-stage" viewBox="0 0 400 400" aria-hidden="true">${VARIANT_CONTENT[variant]()}</svg>` +
    `<img class="intro-face" src="/static/assets/hawkeye-logo.png" alt="" width="200" height="200"/>` +
    `<p class="intro-wordmark">HAWKEYE</p>`
  );
}
