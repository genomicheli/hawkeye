/* Pure selection logic for the app intro animation (no DOM access). */

export const INTRO_VARIANTS = Object.freeze(["arrows", "hawk-eye", "single-arrow"]);

/** Total duration per variant, including the shared closing handoff. */
export const INTRO_DURATIONS_MS = Object.freeze({
  arrows: 2500,
  "hawk-eye": 1800,
  "single-arrow": 900,
});

export const HANDOFF_MS = 450;

export function pickIntroVariant(last, random) {
  const candidates = INTRO_VARIANTS.filter((v) => v !== last);
  const idx = Math.min(candidates.length - 1, Math.floor(random() * candidates.length));
  return candidates[idx];
}

export function forcedIntroVariant(search) {
  const value = new URLSearchParams(search || "").get("intro");
  return INTRO_VARIANTS.includes(value) ? value : null;
}

export function decideIntroMode({ reducedMotion, alreadyPlayed }) {
  if (alreadyPlayed) return "skip";
  return reducedMotion ? "static" : "full";
}
