'use strict';

const $ = (id) => document.getElementById(id);
const state = {
  claimId: sessionStorage.getItem('claimId') || null,
  inviteUrl: sessionStorage.getItem('inviteUrl') || null,
  turnstileSiteKey: null,
  turnstileWidgets: {},
};

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? {} : { 'content-type': 'application/json', 'x-requested-with': 'fetch' },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  });
  let data = {};
  try { data = await res.json(); } catch (_) {}
  return { status: res.status, data };
}

function showResult(el, message, kind = 'info') {
  el.innerHTML = '';
  const div = document.createElement('div');
  div.className = `msg ${kind}`;
  div.textContent = message;
  el.appendChild(div);
  return div;
}

function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) { bits += 8; continue; }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

/* Proof-of-work: find a nonce whose SHA-256(prefix:nonce) starts with
 * `difficulty` zero bits. ~17 bits ≈ 130k hashes: a second or two on a
 * phone, but expensive for a bot farm harvesting invites. */
async function solvePow(prefix, difficulty, onProgress) {
  const encoder = new TextEncoder();
  let nonce = 0;
  for (;;) {
    const digest = await crypto.subtle.digest('SHA-256', encoder.encode(`${prefix}:${nonce}`));
    if (leadingZeroBits(new Uint8Array(digest)) >= difficulty) return nonce;
    nonce += 1;
    if (nonce % 20000 === 0 && onProgress) onProgress(nonce);
  }
}

async function prepareProof(purpose, statusEl) {
  const { data } = await api('/api/challenge', { purpose });
  if (!data.ok) throw new Error(data.message || 'التحقق ما بدأش. جرّب تاني.');
  // Respect the minimum form-fill time without making the user retry.
  const waitMs = Math.max(0, data.formTokenIssuedAt + data.minFormMs - Date.now());
  let powNonce;
  if (purpose === 'claim' || purpose === 'donate') {
    if (statusEl) showResult(statusEl, 'بنعمل تحقق سريع إنك مش روبوت… ثواني.', 'info');
    powNonce = await solvePow(data.prefix, data.difficulty);
  }
  if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
  return { challengeId: data.challengeId, formToken: data.formToken, powNonce };
}

function turnstileToken(purpose) {
  if (!state.turnstileSiteKey || !window.turnstile) return undefined;
  const widgetId = state.turnstileWidgets[purpose];
  if (widgetId === undefined) return undefined;
  return window.turnstile.getResponse(widgetId) || undefined;
}
function resetTurnstile(purpose) {
  if (window.turnstile && state.turnstileWidgets[purpose] !== undefined) {
    try { window.turnstile.reset(state.turnstileWidgets[purpose]); } catch (_) {}
  }
}

async function loadStats() {
  try {
    const { data } = await api('/api/stats');
    if (!data.ok) return;
    $('stat-spots').textContent = data.availableSpots;
    $('stat-helped').textContent = data.helped;
    $('stat-links').textContent = data.activeLinks;
    const board = $('leaderboard');
    board.innerHTML = '';
    $('board-empty').style.display = data.leaderboard.length ? 'none' : '';
    data.leaderboard.forEach((row, i) => {
      const li = document.createElement('li');
      const who = document.createElement('span');
      who.className = 'who';
      who.textContent = `${i + 1}. ${row.name}`;
      const nums = document.createElement('span');
      nums.className = 'nums';
      nums.textContent = `ساعد ${row.helped} · مرّر ${row.donatedSpots}`;
      li.append(who, nums);
      board.appendChild(li);
    });
    if (data.availableSpots > 0) {
      $('waitlist-text').textContent = 'فيه دعوات متاحة دلوقتي، فمش محتاج تنتظر — ارجع لخطوة ١ وخد واحدة. الإيميل هنا للحالات اللي الدعوات تخلص فيها.';
    }
    if (data.turnstileSiteKey && !state.turnstileSiteKey) {
      state.turnstileSiteKey = data.turnstileSiteKey;
      const script = document.createElement('script');
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      script.async = true;
      script.onload = () => {
        for (const purpose of ['claim', 'donate', 'waitlist']) {
          const el = $(`turnstile-${purpose}`);
          if (el) state.turnstileWidgets[purpose] = window.turnstile.render(el, { sitekey: state.turnstileSiteKey });
        }
      };
      document.head.appendChild(script);
    }
  } catch (_) { /* stats are progressive enhancement */ }
}

function renderInvite(inviteUrl, claimId) {
  state.claimId = claimId;
  state.inviteUrl = inviteUrl;
  sessionStorage.setItem('claimId', claimId);
  sessionStorage.setItem('inviteUrl', inviteUrl);
  $('worked-btn').disabled = false;
  $('failed-btn').disabled = false;
  const box = document.createElement('div');
  box.className = 'invite-box';
  const code = document.createElement('code');
  code.textContent = inviteUrl;
  const actions = document.createElement('div');
  actions.className = 'invite-actions';
  const open = document.createElement('a');
  open.href = inviteUrl;
  open.target = '_blank';
  open.rel = 'noopener noreferrer';
  open.textContent = 'افتح الدعوة وسجّل';
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.textContent = 'انسخ اللينك';
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(inviteUrl); copy.textContent = 'اتنسخ ✓'; }
    catch (_) { copy.textContent = 'انسخه يدويًا من فوق'; }
  });
  actions.append(open, copy);
  box.append(code, actions);
  $('claim-result').appendChild(box);
}

function clearClaim() {
  state.claimId = null;
  state.inviteUrl = null;
  sessionStorage.removeItem('claimId');
  sessionStorage.removeItem('inviteUrl');
  $('worked-btn').disabled = true;
  $('failed-btn').disabled = true;
}

async function onClaim() {
  const btn = $('claim-btn');
  const result = $('claim-result');
  if (!$('promise').checked) {
    showResult(result, 'علّم على الوعد الأول: لما تدخل، ترجّع دعواتك للي بعدك.', 'err');
    $('promise').focus();
    return;
  }
  btn.disabled = true;
  try {
    const proof = await prepareProof('claim', result);
    const { data } = await api('/api/claim', {
      promise: true,
      website: $('claim-website').value,
      turnstileToken: turnstileToken('claim'),
      ...proof,
    });
    if (data.ok && data.inviteUrl) {
      showResult(result, data.message, 'ok');
      renderInvite(data.inviteUrl, data.claimId);
      $('report-card').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } else {
      showResult(result, data.message || 'حصلت مشكلة. جرّب تاني.', data.code === 'no_invites' ? 'info' : 'err');
      if (data.code === 'no_invites') $('waitlist-card').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  } catch (err) {
    showResult(result, err.message || 'حصلت مشكلة في الاتصال. جرّب تاني.', 'err');
  } finally {
    btn.disabled = false;
    resetTurnstile('claim');
    loadStats();
  }
}

async function onReport(outcome) {
  const result = $('report-result');
  if (!state.claimId) {
    showResult(result, 'خد دعوة الأول من خطوة ١، وبعد التسجيل ارجع بلّغنا هنا.', 'err');
    return;
  }
  $('worked-btn').disabled = true;
  $('failed-btn').disabled = true;
  try {
    const { data } = await api('/api/report', { claimId: state.claimId, outcome, website: '' });
    if (data.ok && data.inviteUrl) {
      // One-time replacement arrived.
      showResult(result, data.message, 'ok');
      showResult($('claim-result'), 'ده لينك البديل بتاعك:', 'ok');
      renderInvite(data.inviteUrl, data.claimId);
    } else if (data.ok) {
      showResult(result, data.message, 'ok');
      if (data.code === 'worked' || data.code === 'already_worked' || data.code === 'failed_no_replacement') clearClaim();
      if (data.code === 'failed_awaiting_replacement') {
        clearClaim();
        $('claim-card').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    } else {
      showResult(result, data.message || 'حصلت مشكلة. جرّب تاني.', 'err');
      $('worked-btn').disabled = false;
      $('failed-btn').disabled = false;
    }
  } catch (_) {
    showResult(result, 'حصلت مشكلة في الاتصال. جرّب تاني.', 'err');
    $('worked-btn').disabled = false;
    $('failed-btn').disabled = false;
  } finally {
    loadStats();
  }
}

async function onDonate() {
  const btn = $('donate-btn');
  const result = $('donate-result');
  const links = $('donate-links').value.trim();
  if (!links) {
    showResult(result, 'الصق لينك دعوة واحد على الأقل.', 'err');
    $('donate-links').focus();
    return;
  }
  btn.disabled = true;
  try {
    const proof = await prepareProof('donate', result);
    const { data } = await api('/api/donate', {
      links,
      donorName: $('donor-name').value.trim(),
      website: $('donate-website').value,
      turnstileToken: turnstileToken('donate'),
      ...proof,
    });
    showResult(result, data.message || 'حصلت مشكلة. جرّب تاني.', data.ok ? 'ok' : 'err');
    if (data.ok) $('donate-links').value = '';
  } catch (err) {
    showResult(result, err.message || 'حصلت مشكلة في الاتصال. جرّب تاني.', 'err');
  } finally {
    btn.disabled = false;
    resetTurnstile('donate');
    loadStats();
  }
}

async function onWaitlist() {
  const btn = $('waitlist-btn');
  const result = $('waitlist-result');
  const email = $('waitlist-email').value.trim();
  if (!email) {
    showResult(result, 'اكتب إيميلك الأول.', 'err');
    $('waitlist-email').focus();
    return;
  }
  btn.disabled = true;
  try {
    const proof = await prepareProof('waitlist', null);
    const { data } = await api('/api/waitlist', {
      email,
      website: $('waitlist-website').value,
      turnstileToken: turnstileToken('waitlist'),
      challengeId: proof.challengeId,
      formToken: proof.formToken,
    });
    showResult(result, data.message || 'حصلت مشكلة. جرّب تاني.', data.ok ? 'ok' : 'info');
    if (data.ok) $('waitlist-email').value = '';
  } catch (err) {
    showResult(result, err.message || 'حصلت مشكلة في الاتصال. جرّب تاني.', 'err');
  } finally {
    btn.disabled = false;
    resetTurnstile('waitlist');
  }
}

$('claim-btn').addEventListener('click', onClaim);
$('worked-btn').addEventListener('click', () => onReport('worked'));
$('failed-btn').addEventListener('click', () => onReport('failed'));
$('donate-btn').addEventListener('click', onDonate);
$('waitlist-btn').addEventListener('click', onWaitlist);

if (state.claimId && state.inviteUrl) {
  showResult($('claim-result'), 'عندك دعوة محجوزة من زيارتك اللي فاتت في نفس المتصفح:', 'info');
  renderInvite(state.inviteUrl, state.claimId);
}
loadStats();
