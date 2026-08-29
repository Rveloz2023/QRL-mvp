/* QRL issuer app logic — externalized from intake.html so it runs under the
 * strict CSP (script-src 'self'). Reads the CSRF token from the page meta tag;
 * no server-side templating is needed inside this file. */
(function () {
  const CSRF_TOKEN = document.querySelector('meta[name="csrf-token"]').content;
  let kycProof = null;

  const entityEl = document.getElementById('entity');
  const contactEl = document.getElementById('contact');
  const sendCodeBtn = document.getElementById('sendCodeBtn');
  const kycChallenge = document.getElementById('kycChallenge');
  const kycCodeEl = document.getElementById('kycCode');
  const verifyCodeBtn = document.getElementById('verifyCodeBtn');
  const kycStatus = document.getElementById('kycStatus');
  const consentEl = document.getElementById('consent');
  const issueBtn = document.getElementById('issueBtn');
  const gateHint = document.getElementById('gateHint');
  const resultEl = document.getElementById('result');
  const form = document.getElementById('intakeForm');
  const formError = document.getElementById('formError');
  const modeAuthorizeEl = document.getElementById('modeAuthorize');
  const authorizeActionsWrap = document.getElementById('authorizeActionsWrap');
  const authorizedActionsEl = document.getElementById('authorizedActions');
  const destinationEl = document.getElementById('destination');
  const photoEl = document.getElementById('photo');
  const photoLegend = document.getElementById('photoLegend');
  const photoHint = document.getElementById('photoHint');

  let challengeId = null;

  modeAuthorizeEl.addEventListener('change', function () {
    authorizeActionsWrap.hidden = !modeAuthorizeEl.checked;
    if (!modeAuthorizeEl.checked) authorizedActionsEl.value = '';
    // Member photo is OPTIONAL for every usage mode, including Authorize
    // (reversed 2026-08-28 -- Access Control now behaves like Authenticate/
    // Verify here: issuance always succeeds with or without a photo). If
    // provided, it's still used to embed identity in the QR graphic --
    // see app.py's use_cover_fit branch -- just never required.
  });

  function setStatus(el, msg, cls) {
    el.textContent = msg;
    el.className = 'status' + (cls ? ' ' + cls : '');
  }

  function updateGate() {
    const ready = !!kycProof && consentEl.checked;
    issueBtn.disabled = !ready;
    gateHint.style.display = ready ? 'none' : 'block';
  }

  consentEl.addEventListener('change', updateGate);

  sendCodeBtn.addEventListener('click', async function () {
    const contact = contactEl.value.trim();
    if (!contact) { setStatus(kycStatus, 'Enter a contact (email/phone) first.', 'err'); return; }
    sendCodeBtn.disabled = true;
    setStatus(kycStatus, 'Sending code…', '');
    try {
      const res = await fetch('/register/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': CSRF_TOKEN },
        body: JSON.stringify({ contact: contact }),
      });
      const data = await res.json();
      if (!res.ok) { setStatus(kycStatus, data.error || 'Could not send code.', 'err'); return; }
      challengeId = data.challenge_id;
      kycChallenge.hidden = false;
      let msg = 'Code sent via ' + data.method + '.';
      if (data.demo_code) msg += ' (demo code: ' + data.demo_code + ')';
      setStatus(kycStatus, msg, 'ok');
    } catch (e) {
      setStatus(kycStatus, 'Network error sending code.', 'err');
    } finally {
      sendCodeBtn.disabled = false;
    }
  });

  verifyCodeBtn.addEventListener('click', async function () {
    const code = kycCodeEl.value.trim();
    if (!challengeId || !code) { setStatus(kycStatus, 'Request a code and enter it first.', 'err'); return; }
    verifyCodeBtn.disabled = true;
    setStatus(kycStatus, 'Verifying…', '');
    try {
      const res = await fetch('/register/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': CSRF_TOKEN },
        body: JSON.stringify({ challenge_id: challengeId, code: code }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) { setStatus(kycStatus, data.error || 'Verification failed.', 'err'); kycProof = null; updateGate(); return; }
      kycProof = data.kyc_proof;
      setStatus(kycStatus, 'Verified as ' + data.verified_contact + '.', 'ok');
      updateGate();
    } catch (e) {
      setStatus(kycStatus, 'Network error verifying code.', 'err');
    } finally {
      verifyCodeBtn.disabled = false;
    }
  });

  form.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    resultEl.className = '';
    resultEl.innerHTML = '';
    setStatus(formError, '', '');
    if (!kycProof) { setStatus(kycStatus, 'Complete identity verification first.', 'err'); return; }
    if (!consentEl.checked) return;

    const entity = entityEl.value.trim();
    const destination = destinationEl.value.trim();
    if (!entity) { setStatus(formError, 'Entity / organization name is required.', 'err'); entityEl.focus(); return; }
    if (!destination) { setStatus(formError, 'Destination URL is required.', 'err'); destinationEl.focus(); return; }
    if (modeAuthorizeEl.checked && !authorizedActionsEl.value.trim()) {
      setStatus(formError, 'Authorize is checked but no actions are listed -- add at least one action, or uncheck Authorize.', 'err');
      authorizedActionsEl.focus();
      return;
    }

    const modes = Array.from(document.querySelectorAll('.usageMode:checked')).map(function (c) { return c.value; });
    if (modes.indexOf('verify') === -1) modes.push('verify');

    const fd = new FormData();
    fd.append('csrf_token', CSRF_TOKEN);
    fd.append('kyc_proof', kycProof);
    fd.append('entity', entity);
    fd.append('destination', destination);
    fd.append('usage_modes', modes.join(','));
    fd.append('assurance', document.getElementById('assurance').value);
    if (modeAuthorizeEl.checked) fd.append('authorized_actions', authorizedActionsEl.value.trim());
    const marketingConsentEl = document.getElementById('marketingConsent');
    fd.append('marketing_consent', (marketingConsentEl && marketingConsentEl.checked) ? 'true' : 'false');
    const logoFile = document.getElementById('logo').files[0];
    if (logoFile) fd.append('logo', logoFile);
    const photoFile = photoEl.files[0];
    if (photoFile) fd.append('photo', photoFile);

    issueBtn.disabled = true;
    issueBtn.textContent = 'Issuing…';
    try {
      const res = await fetch('/issue_form', { method: 'POST', body: fd });
      const data = await res.json();
      if (!res.ok) {
        resultEl.className = 'err';
        resultEl.innerHTML = '<div class="card"><b>Could not issue credential</b><p>' + (data.error || 'Unknown error') + '</p></div>';
        return;
      }
      resultEl.innerHTML = '<div class="card"><b>Issued</b>' +
        '<p>ID: <code class="small">' + data.id + '</code></p>' +
        '<p>Resolver: <a href="' + data.resolver_url + '" target="_blank" rel="noopener">' + data.resolver_url + '</a></p>' +
        '<img src="' + data.image_url + '" alt="QRL code">' +
        (data.has_photo ? '<p style="color:#0a7d33;font-size:13px">&#10003; Member photo captured -- will display on the scan page.</p>' : '') +
        '</div>';
    } catch (e) {
      resultEl.className = 'err';
      resultEl.innerHTML = '<div class="card"><b>Network error</b><p>Could not reach the server.</p></div>';
    } finally {
      issueBtn.textContent = 'Issue QRL';
      updateGate();
    }
  });

  updateGate();
})();
