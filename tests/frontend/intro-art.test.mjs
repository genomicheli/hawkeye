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

test("hawk-eye stage has six grid rows, one reticle and one bullseye", () => {
  const html = introStageMarkup("hawk-eye");
  assert.equal((html.match(/class="ib-row ib-row-[1-6]"/g) || []).length, 6);
  assert.equal((html.match(/class="ib-reticle"/g) || []).length, 1);
  assert.equal((html.match(/class="intro-bullseye"/g) || []).length, 1);
});

test("hawk-eye keyframes exist in intro.css", () => {
  for (const needle of ["@keyframes ib-sweep", "@keyframes ib-lock", "@keyframes ib-close", "@keyframes ib-face"]) {
    assert.ok(css.includes(needle), needle);
  }
});

test("single-arrow stage has one arrow, one ripple and one bullseye", () => {
  const html = introStageMarkup("single-arrow");
  assert.equal((html.match(/class="ic-arrow"/g) || []).length, 1);
  assert.equal((html.match(/class="ic-ripple"/g) || []).length, 1);
  assert.equal((html.match(/class="intro-bullseye"/g) || []).length, 1);
});

test("single-arrow keyframes exist in intro.css", () => {
  for (const needle of ["@keyframes ic-fly", "@keyframes ic-ripple", "@keyframes ic-face"]) {
    assert.ok(css.includes(needle), needle);
  }
});

test("every variant leaves a paper disc for the face to sit on", () => {
  for (const v of INTRO_VARIANTS) {
    assert.equal((introStageMarkup(v).match(/class="intro-disc"/g) || []).length, 1, v);
    assert.ok(css.includes(`.intro-${v} .intro-disc`), v);
  }
});
