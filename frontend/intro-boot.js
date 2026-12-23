/* Classic blocking script (CSP-safe, no inline JS): hides the page until the intro overlay mounts. */
(function () {
  try {
    if (window.sessionStorage.getItem("hawkeye.intro.played") === "1") return;
  } catch (_err) {
    // Storage unavailable: the intro will play, so hide the page as usual.
  }
  var root = document.documentElement;
  root.classList.add("intro-pending");
  // Safety net: never leave the app hidden if the intro module fails to load.
  window.setTimeout(function () {
    root.classList.remove("intro-pending");
  }, 3000);
})();
