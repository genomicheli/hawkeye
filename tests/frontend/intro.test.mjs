import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { HANDOFF_MS, INTRO_DURATIONS_MS, INTRO_VARIANTS } from "../../frontend/modules/intro-logic.js";
import { INTRO_LAST_KEY, INTRO_PLAYED_KEY, playIntro } from "../../frontend/modules/intro.js";

function fakeStore(initial = {}) {
  const data = { ...initial };
  return {
    data,
    getItem: (k) => (k in data ? data[k] : null),
    setItem: (k, v) => {
      data[k] = String(v);
    },
  };
}

function throwingStore() {
  const boom = () => {
    throw new Error("storage disabled");
  };
  return { getItem: boom, setItem: boom };
}

function fakeEl(tag = "div") {
  const classes = new Set();
  const listeners = {};
  return {
    tag,
    children: [],
    style: {},
    innerHTML: "",
    removed: 0,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    },
    addEventListener: (type, fn) => {
      (listeners[type] ||= []).push(fn);
    },
    removeEventListener: () => {},
    dispatch: (type) => (listeners[type] || []).forEach((fn) => fn({ type })),
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    querySelector(sel) {
      return sel === ".intro-face" ? this.face : null;
    },
    remove() {
      this.removed += 1;
    },
    getBoundingClientRect: () => ({ left: 100, top: 100, width: 200, height: 200 }),
    attrs: {},
    setAttribute(name, value) {
      this.attrs[name] = value;
    },
    face: { style: {}, getBoundingClientRect: () => ({ left: 400, top: 300, width: 200, height: 200 }) },
  };
}

function fakeEnv(over = {}) {
  const body = fakeEl("body");
  const documentElement = fakeEl("html");
  documentElement.classList.add("intro-pending");
  const documentRef = {
    body,
    documentElement,
    createElement: (tag) => fakeEl(tag),
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  const timers = [];
  let now = 0;
  const env = {
    document: documentRef,
    localStore: fakeStore(),
    sessionStore: fakeStore(),
    reducedMotion: false,
    search: "",
    random: () => 0.5,
    setTimeout: (fn, ms) => {
      timers.push({ fn, at: now + ms });
      return timers.length;
    },
    logoRect: () => ({ left: 10, top: 10, width: 30, height: 30 }),
    ...over,
  };
  const flush = (ms) => {
    const target = now + ms;
    for (;;) {
      const next = timers.filter((t) => !t.done && t.at <= target).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      next.done = true;
      now = next.at;
      next.fn();
    }
    now = target;
  };
  return { env, flush, body, documentRef };
}

test("plays full intro, marks session and stores last variant", async () => {
  const { env, flush, body } = fakeEnv();
  const intro = playIntro(env);
  assert.equal(intro.mode, "full");
  assert.ok(INTRO_VARIANTS.includes(intro.variant));
  assert.ok(body.classList.contains("intro-active"));
  assert.equal(env.sessionStore.data[INTRO_PLAYED_KEY], "1");
  assert.equal(env.localStore.data[INTRO_LAST_KEY], intro.variant);
  flush(INTRO_DURATIONS_MS[intro.variant]);
  await intro.done;
  assert.ok(!body.classList.contains("intro-active"));
});

test("skips when already played this session", async () => {
  const { env, body } = fakeEnv({ sessionStore: fakeStore({ [INTRO_PLAYED_KEY]: "1" }) });
  const intro = playIntro(env);
  assert.equal(intro.mode, "skip");
  assert.equal(body.children.length, 0);
  assert.ok(!body.classList.contains("intro-active"));
  await intro.done;
});

test("static mode under reduced motion closes at 600ms and stores no variant", async () => {
  const { env, flush, body } = fakeEnv({ reducedMotion: true });
  const intro = playIntro(env);
  assert.equal(intro.mode, "static");
  assert.equal(intro.variant, null);
  assert.ok(body.children[0].classList.contains("is-static"));
  assert.equal(env.localStore.data[INTRO_LAST_KEY], undefined);
  flush(600 + HANDOFF_MS);
  await intro.done;
  assert.ok(!body.classList.contains("intro-active"));
});

test("?intro=single-arrow forces that variant", () => {
  const { env } = fakeEnv({ search: "?intro=single-arrow" });
  assert.equal(playIntro(env).variant, "single-arrow");
});

test("survives throwing storage", async () => {
  const { env, flush } = fakeEnv({ localStore: throwingStore(), sessionStore: throwingStore() });
  const intro = playIntro(env);
  assert.equal(intro.mode, "full");
  flush(INTRO_DURATIONS_MS[intro.variant]);
  await intro.done;
});

test("corrupt last value is ignored", () => {
  const { env } = fakeEnv({ localStore: fakeStore({ [INTRO_LAST_KEY]: "garbage" }) });
  assert.ok(INTRO_VARIANTS.includes(playIntro(env).variant));
});

test("never repeats the stored last variant", () => {
  const { env } = fakeEnv({ localStore: fakeStore({ [INTRO_LAST_KEY]: "arrows" }), random: () => 0 });
  assert.notEqual(playIntro(env).variant, "arrows");
});

test("skip is idempotent and resolves done once", async () => {
  const { env, flush, body } = fakeEnv();
  const intro = playIntro(env);
  let resolved = 0;
  intro.done.then(() => {
    resolved += 1;
  });
  intro.skip();
  intro.skip();
  intro.skip();
  body.children[0].dispatch("click");
  flush(HANDOFF_MS);
  await intro.done;
  assert.ok(!body.classList.contains("intro-active"));
  assert.equal(body.children[0].removed, 1);
  assert.equal(resolved, 1);
});

test("missing or zero-size logo closes without travel and without hanging", async () => {
  for (const logoRect of [() => null, () => ({ left: 0, top: 0, width: 0, height: 0 })]) {
    const { env, flush, body } = fakeEnv({ logoRect });
    const intro = playIntro(env);
    intro.skip();
    flush(HANDOFF_MS);
    await intro.done;
    assert.ok(!body.classList.contains("intro-active"));
    assert.equal(body.children[0].face.style.transform, undefined);
  }
});

test("travel transform is set when the logo has a size", () => {
  const { env, body } = fakeEnv();
  const intro = playIntro(env);
  intro.skip();
  assert.match(body.children[0].face.style.transform, /translate\(.*\) scale\(.*\)/);
});

test("controller never touches the network or app state", () => {
  const src = readFileSync(new URL("../../frontend/modules/intro.js", import.meta.url), "utf8");
  assert.ok(!src.includes("fetch("));
  assert.ok(!src.includes("EventSource"));
});

test("overlay is hidden from assistive technology", () => {
  const { env, body } = fakeEnv();
  playIntro(env);
  assert.equal(body.children[0].attrs["aria-hidden"], "true");
});

test("intro-pending is cleared once the overlay is mounted, in every mode", () => {
  for (const over of [{}, { reducedMotion: true }, { sessionStore: fakeStore({ [INTRO_PLAYED_KEY]: "1" }) }]) {
    const { env, documentRef } = fakeEnv(over);
    playIntro(env);
    assert.ok(!documentRef.documentElement.classList.contains("intro-pending"));
  }
});

test("boot script hides the page only until the intro starts, with a safety timeout", () => {
  const boot = readFileSync(new URL("../../frontend/intro-boot.js", import.meta.url), "utf8");
  const index = readFileSync(new URL("../../frontend/index.html", import.meta.url), "utf8");
  const stylesheet = readFileSync(new URL("../../frontend/intro.css", import.meta.url), "utf8");
  assert.ok(boot.includes(INTRO_PLAYED_KEY));
  assert.ok(boot.includes("intro-pending"));
  assert.ok(/setTimeout\(/.test(boot));
  assert.ok(index.includes('src="/static/intro-boot.js"'));
  assert.ok(stylesheet.includes("html.intro-pending body"));
});
