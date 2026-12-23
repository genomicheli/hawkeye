import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { INTRO_VARIANTS } from "../../frontend/modules/intro-logic.js";
import {
  INTRO_COLORS,
  INTRO_RING_RADII,
  introStageMarkup,
  introSymbolsSvg,
} from "../../frontend/modules/intro-art.js";

const css = readFileSync(new URL("../../frontend/intro.css", import.meta.url), "utf8");
const artSource = readFileSync(new URL("../../frontend/modules/intro-art.js", import.meta.url), "utf8");

test("introStageMarkup rejects unknown variant", () => {
  assert.throws(() => introStageMarkup("nope"));
});

test("introStageMarkup includes face, wordmark and symbol use for every variant", () => {
  for (const v of INTRO_VARIANTS) {
    const html = introStageMarkup(v);
    assert.ok(html.includes("intro-face"), v);
    assert.ok(html.includes("HAWKEYE"), v);
    assert.ok(html.includes('href="#intro-bullseye"'), v);
  }
});

test("symbols define the shared bullseye and arrow", () => {
  const svg = introSymbolsSvg();
  assert.ok(svg.includes('id="intro-bullseye"'));
  assert.ok(svg.includes('id="intro-arrow"'));
  assert.equal(INTRO_RING_RADII.length, 5);
});

test("palette stays flat and on-brand", () => {
  const allowed = new Set(Object.values(INTRO_COLORS).map((c) => c.toLowerCase()));
  for (const [name, src] of [["intro.css", css], ["intro-art.js", artSource]]) {
    for (const hex of src.match(/#[0-9a-f]{3,8}\b/gi) || []) {
      assert.ok(allowed.has(hex.toLowerCase()), `${name}: unexpected color ${hex}`);
    }
    assert.ok(!/gradient/i.test(src), `${name}: gradient`);
    assert.ok(!/box-shadow/i.test(src), `${name}: box-shadow`);
  }
});

test("markup has no inline script or handlers", () => {
  for (const v of INTRO_VARIANTS) {
    const html = introStageMarkup(v) + introSymbolsSvg();
    assert.ok(!/<script/i.test(html));
    assert.ok(!/\son[a-z]+=/i.test(html));
  }
});

test("arrows stage has one bullseye and exactly three arrows", () => {
  const html = introStageMarkup("arrows");
  assert.equal((html.match(/class="intro-bullseye"/g) || []).length, 1);
  assert.equal((html.match(/class="ia-arrow ia-arrow-[123]"/g) || []).length, 3);
});

test("arrows keyframes and per-arrow selectors exist in intro.css", () => {
  for (const needle of ["@keyframes ia-fly", "@keyframes ia-shake", "@keyframes ia-face", ".intro-arrows .ia-arrow-3"]) {
    assert.ok(css.includes(needle), needle);
  }
});
