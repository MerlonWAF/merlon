// SPDX-License-Identifier: Apache-2.0
//
// Merlon proof-of-work challenge solver (ADR 0028).
//
// Finds a number n such that SHA-256("<challenge>:<n>") starts with `difficulty` zero bits,
// posts it to Merlon, and gets a pass cookie back. Uses only the browser's built-in crypto,
// which needs a secure context (HTTPS, or localhost).
//
// On Merlon's challenge page this runs by itself. An application's own JavaScript can call
// it too, after a request comes back 403 with `x-merlon-challenge: pow` and a JSON body:
//
//   const c = await response.json();
//   if (await window.merlonChallenge.verify(c.challenge, c.difficulty, c.verify)) { retry(); }
(function () {
  "use strict";

  var encoder = new TextEncoder();
  var BATCH = 64;

  function hasZeroBits(buffer, bits) {
    var bytes = new Uint8Array(buffer);
    var i = 0;
    for (; bits >= 8; bits -= 8, i++) {
      if (bytes[i] !== 0) {
        return false;
      }
    }
    return bits === 0 || bytes[i] >> (8 - bits) === 0;
  }

  async function solve(challenge, difficulty) {
    for (var start = 0; ; start += BATCH) {
      var tries = [];
      for (var n = start; n < start + BATCH; n++) {
        tries.push(crypto.subtle.digest("SHA-256", encoder.encode(challenge + ":" + n)));
      }
      var hashes = await Promise.all(tries);
      for (var j = 0; j < hashes.length; j++) {
        if (hasZeroBits(hashes[j], difficulty)) {
          return String(start + j);
        }
      }
    }
  }

  async function verify(challenge, difficulty, url) {
    var nonce = await solve(challenge, Number(difficulty));
    var response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "challenge=" + encodeURIComponent(challenge) + "&nonce=" + nonce,
    });
    return response.ok;
  }

  window.merlonChallenge = { solve: solve, verify: verify };

  var page = document.getElementById("merlon-challenge");
  if (!page) {
    return;
  }
  var status = document.getElementById("merlon-status");
  function say(text) {
    if (status) {
      status.textContent = text;
    }
  }
  if (!window.crypto || !crypto.subtle) {
    say("This check needs a secure (HTTPS) connection.");
    return;
  }
  var d = page.dataset;
  verify(d.challenge, d.difficulty, d.verify).then(
    function (ok) {
      if (!ok) {
        say("The check didn't go through. Reload the page to try again.");
      } else if (d.reload === "1") {
        say("Done. Loading the page...");
        location.reload();
      } else {
        say("Done. Go back and submit again.");
      }
    },
    function () {
      say("The check didn't go through. Reload the page to try again.");
    }
  );
})();
