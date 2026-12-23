import assert from "node:assert/strict";
import test from "node:test";

import {
  HANDOFF_MS,
  INTRO_DURATIONS_MS,
  INTRO_VARIANTS,
  decideIntroMode,
  forcedIntroVariant,
  pickIntroVariant,
} from "../../frontend/modules/intro-logic.js";

test("pickIntroVariant never repeats the last variant", () => {
  for (const last of INTRO_VARIANTS) {
    for (const r of [0, 0.34, 0.67, 0.999]) {
      const picked = pickIntroVariant(last, () => r);
      assert.notEqual(picked, last);
      assert.ok(INTRO_VARIANTS.includes(picked));
    }
  }
});

test("pickIntroVariant ignores unknown or corrupt last values", () => {
  for (const last of ["zzz", null, undefined, ""]) {
    for (const r of [0, 0.999]) {
      assert.ok(INTRO_VARIANTS.includes(pickIntroVariant(last, () => r)));
    }
  }
});

test("pickIntroVariant is uniform enough without history", () => {
  const counts = { arrows: 0, "hawk-eye": 0, "single-arrow": 0 };
  for (let i = 0; i < 3000; i += 1) counts[pickIntroVariant(null, Math.random)] += 1;
  for (const v of INTRO_VARIANTS) assert.ok(counts[v] > 800 && counts[v] < 1200, `${v}: ${counts[v]}`);
});

test("forcedIntroVariant only accepts valid variants", () => {
  assert.equal(forcedIntroVariant("?intro=hawk-eye"), "hawk-eye");
  assert.equal(forcedIntroVariant("?intro=nope"), null);
  assert.equal(forcedIntroVariant(""), null);
  assert.equal(forcedIntroVariant("?x=1"), null);
});

test("decideIntroMode resolves full, static and skip", () => {
  assert.equal(decideIntroMode({ reducedMotion: false, alreadyPlayed: false }), "full");
  assert.equal(decideIntroMode({ reducedMotion: true, alreadyPlayed: false }), "static");
  assert.equal(decideIntroMode({ reducedMotion: false, alreadyPlayed: true }), "skip");
  assert.equal(decideIntroMode({ reducedMotion: true, alreadyPlayed: true }), "skip");
});

test("durations match the design", () => {
  assert.equal(INTRO_DURATIONS_MS.arrows, 2500);
  assert.equal(INTRO_DURATIONS_MS["hawk-eye"], 1800);
  assert.equal(INTRO_DURATIONS_MS["single-arrow"], 900);
  assert.equal(HANDOFF_MS, 450);
});
