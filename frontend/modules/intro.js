/* Intro animation controller: mounts the overlay, runs timers, handles skip and the logo handoff. */

import { introStageMarkup, introSymbolsSvg } from "./intro-art.js";
import {
  HANDOFF_MS,
  INTRO_DURATIONS_MS,
  decideIntroMode,
  forcedIntroVariant,
  pickIntroVariant,
} from "./intro-logic.js";

export const INTRO_LAST_KEY = "hawkeye.intro.last";
export const INTRO_PLAYED_KEY = "hawkeye.intro.played";

const STATIC_HOLD_MS = 600;

function safeGet(store, key) {
  try {
    return store.getItem(key);
  } catch (_err) {
    return null;
  }
}

function safeSet(store, key, value) {
  try {
    store.setItem(key, value);
  } catch (_err) {
    // Storage may be disabled; the intro still works.
  }
}

function travelTransform(faceRect, logoRect) {
  if (!faceRect || !logoRect || !(logoRect.width > 0) || !(logoRect.height > 0) || !(faceRect.width > 0)) {
    return null;
  }
  const dx = logoRect.left + logoRect.width / 2 - (faceRect.left + faceRect.width / 2);
  const dy = logoRect.top + logoRect.height / 2 - (faceRect.top + faceRect.height / 2);
  const scale = logoRect.width / faceRect.width;
  return `translate(${dx}px, ${dy}px) scale(${scale})`;
}

function clearPending(doc) {
  if (doc.documentElement) doc.documentElement.classList.remove("intro-pending");
}

export function playIntro(env) {
  const alreadyPlayed = safeGet(env.sessionStore, INTRO_PLAYED_KEY) === "1";
  const mode = decideIntroMode({ reducedMotion: env.reducedMotion, alreadyPlayed });
  if (mode === "skip") {
    clearPending(env.document);
    return { variant: null, mode, skip() {}, done: Promise.resolve() };
  }

  const forced = forcedIntroVariant(env.search);
  const variant =
    mode === "full" ? forced || pickIntroVariant(safeGet(env.localStore, INTRO_LAST_KEY), env.random) : null;

  safeSet(env.sessionStore, INTRO_PLAYED_KEY, "1");
  if (variant) safeSet(env.localStore, INTRO_LAST_KEY, variant);

  const doc = env.document;
  const overlay = doc.createElement("div");
  overlay.classList.add("intro-overlay");
  overlay.classList.add(mode === "static" ? "is-static" : `intro-${variant}`);
  overlay.setAttribute("aria-hidden", "true");
  overlay.innerHTML = introSymbolsSvg() + introStageMarkup(variant || "arrows");
  doc.body.classList.add("intro-active");
  doc.body.appendChild(overlay);
  clearPending(doc);

  let resolveDone;
  const done = new Promise((resolve) => {
    resolveDone = resolve;
  });
  let closing = false;
  let finished = false;

  const onKey = () => skip();

  function finish() {
    if (finished) return;
    finished = true;
    overlay.remove();
    doc.body.classList.remove("intro-active");
    doc.removeEventListener("keydown", onKey);
    resolveDone();
  }

  function close() {
    if (closing) return;
    closing = true;
    overlay.classList.add("is-closing");
    const face = overlay.querySelector(".intro-face");
    if (face) {
      const transform = travelTransform(face.getBoundingClientRect(), env.logoRect());
      if (transform) face.style.transform = transform;
    }
    env.setTimeout(finish, HANDOFF_MS);
  }

  function skip() {
    close();
  }

  overlay.addEventListener("click", skip);
  doc.addEventListener("keydown", onKey);
  const playMs = mode === "static" ? STATIC_HOLD_MS : INTRO_DURATIONS_MS[variant] - HANDOFF_MS;
  env.setTimeout(close, playMs);

  return { variant, mode, skip, done };
}
