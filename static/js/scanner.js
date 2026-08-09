/* QRL venue scanner — self-hosted (CSP script-src 'self' compliant).
 * Uses the browser-native BarcodeDetector + getUserMedia (no third-party lib,
 * no CDN). Reads a QRL, extracts its code_id from the /c/<id> path, and runs
 * verify / authorize / authenticate against the hardened backend API. */
(function () {
  "use strict";

  var video = document.getElementById("cam");
  var canvas = document.getElementById("frame");
  var statusEl = document.getElementById("status");
  var resultEl = document.getElementById("result");
  var controls = document.getElementById("controls");
  var actionRow = document.getElementById("actionRow");
  var actionInput = document.getElementById("actionInput");
  var rescanBtn = document.getElementById("rescan");
  var startBtn = document.getElementById("start");

  var stream = null;
  var detector = null;
  var scanning = false;
  var currentId = null;

  function setStatus(msg) { statusEl.textContent = msg; }

  function showResult(ok, headline, detail, entity, extra) {
    resultEl.style.display = "block";
    resultEl.className = "result " + (ok ? "ok" : "bad");
    var rows = "";
    if (entity) rows += '<div class="row"><span>Entity</span><b>' + esc(entity) + "</b></div>";
    if (extra) rows += '<div class="row"><span>Detail</span><span>' + esc(extra) + "</span></div>";
    resultEl.innerHTML =
      '<div class="badge">' + (ok ? "✓" : "⚠") + "</div>" +
      '<div class="headline">' + esc(headline) + "</div>" +
      '<div class="sub">' + esc(detail) + "</div>" + rows;
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Extract the code_id from a scanned payload. Accepts a full resolver URL
  // (https://host/c/<id>) or a bare id. Returns null if it doesn't look like
  // a QRL code_id (12 hex chars).
  function extractCodeId(text) {
    if (!text) return null;
    var m = String(text).match(/\/c\/([0-9a-fA-F]{6,32})(?:[/?#]|$)/);
    if (m) return m[1];
    if (/^[0-9a-fA-F]{6,32}$/.test(text.trim())) return text.trim();
    return null;
  }

  async function startCamera() {
    if (!("BarcodeDetector" in window)) {
      setStatus("This browser can't scan QR codes natively. Use Chrome on Android, or a device with camera QR support.");
      return;
    }
    try {
      detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    } catch (e) {
      setStatus("QR detector unavailable on this device.");
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" }, audio: false
      });
    } catch (e) {
      setStatus("Camera permission denied or unavailable. Allow camera access and reload.");
      return;
    }
    video.srcObject = stream;
    await video.play();
    startBtn.style.display = "none";
    scanning = true;
    setStatus("Point the camera at a QRL…");
    tick();
  }

  async function tick() {
    if (!scanning) return;
    try {
      var codes = await detector.detect(video);
      if (codes && codes.length) {
        var id = extractCodeId(codes[0].rawValue);
        if (id) { onDetected(id); return; }
      }
    } catch (e) { /* transient detect errors are fine; keep scanning */ }
    requestAnimationFrame(tick);
  }

  function stopCamera() {
    scanning = false;
    if (stream) { stream.getTracks().forEach(function (t) { t.stop(); }); stream = null; }
  }

  function onDetected(id) {
    currentId = id;
    stopCamera();
    setStatus("Detected credential " + id);
    controls.style.display = "block";
    video.style.display = "none";
  }

  async function api(path, body) {
    var opts = { method: body === undefined ? "GET" : "POST", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var r = await fetch(path, opts);
    try { return { status: r.status, json: await r.json() }; }
    catch (e) { return { status: r.status, json: {} }; }
  }

  async function doVerify() {
    var r = await api("/api/verify/" + currentId);
    var j = r.json;
    if (j.ok) showResult(true, "Verified", "Genuine, registry-verified credential.", j.entity, j.assurance);
    else showResult(false, "NOT valid (" + (j.reason || "unknown") + ")", "Trust withdrawn or unknown code.", j.entity, j.status);
  }

  async function doAuthorize() {
    var action = (actionInput.value || "").trim();
    if (!action) { setStatus("Enter an action to authorize (e.g. entry)."); return; }
    var r = await api("/api/authorize/" + currentId, { action: action });
    var j = r.json;
    if (j.ok) showResult(true, "Authorized: " + action, "Credential is permitted for this action.", j.entity, j.assurance);
    else showResult(false, "Denied: " + action, "Reason: " + (j.reason || "not authorized") + ".", j.entity, j.status);
  }

  async function doAuthenticate() {
    var s = await api("/api/authenticate/start/" + currentId, {});
    if (s.status !== 200 || !s.json.challenge_id) {
      showResult(false, "Cannot authenticate", "This credential does not support authenticate, or is unknown.", null, null);
      return;
    }
    var c = await api("/api/authenticate/check/" + currentId, { challenge_id: s.json.challenge_id });
    var j = c.json;
    if (j.ok) showResult(true, "Authenticated", "Live proof-of-possession confirmed (single-use).", j.entity, j.assurance);
    else showResult(false, "Authentication failed", "Reason: " + (j.reason || "invalid") + ".", j.entity, j.status);
  }

  function resetScan() {
    currentId = null;
    resultEl.style.display = "none";
    controls.style.display = "none";
    actionRow.style.display = "none";
    video.style.display = "block";
    startCamera();
  }

  // wire up buttons (no inline handlers -> CSP-safe)
  document.getElementById("start").addEventListener("click", startCamera);
  document.getElementById("btnVerify").addEventListener("click", doVerify);
  document.getElementById("btnAuthorize").addEventListener("click", function () {
    actionRow.style.display = "flex";
    if ((actionInput.value || "").trim()) doAuthorize();
  });
  document.getElementById("btnAuthGo").addEventListener("click", doAuthorize);
  document.getElementById("btnAuthenticate").addEventListener("click", doAuthenticate);
  rescanBtn.addEventListener("click", resetScan);
})();
