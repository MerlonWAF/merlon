// SPDX-License-Identifier: Apache-2.0
// Theme switch for the review UI: Auto (follow the system) -> Light -> Dark. The choice is kept in
// this browser only. Runs in <head>, so the saved theme is applied before the first paint.
(function () {
  var KEY = "merlon-theme";
  var ORDER = [null, "light", "dark"];
  var root = document.documentElement;

  function saved() {
    try {
      var v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch (e) {
      return null;
    }
  }

  function apply(theme) {
    if (theme) root.setAttribute("data-theme", theme);
    else root.removeAttribute("data-theme");
  }

  function label(button, theme) {
    var name = theme || "auto";
    button.textContent = "Theme: " + name;
    button.setAttribute("aria-label", "Colour theme: " + name + ". Activate to change.");
  }

  apply(saved());

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("theme-toggle");
    if (!button) return;
    label(button, saved());
    button.addEventListener("click", function () {
      var next = ORDER[(ORDER.indexOf(saved()) + 1) % ORDER.length];
      try {
        if (next) localStorage.setItem(KEY, next);
        else localStorage.removeItem(KEY);
      } catch (e) {
        /* storage blocked: the theme still changes for this page */
      }
      apply(next);
      label(button, next);
    });
  });
})();
