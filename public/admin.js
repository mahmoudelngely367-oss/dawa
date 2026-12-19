'use strict';
const $ = (id) => document.getElementById(id);

async function adminApi(body) {
  const token = $('admin-token').value.trim();
  const res = await fetch('/api/admin', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-requested-with': 'fetch',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
    credentials: 'same-origin',
  });
  let data = {};
  try { data = await res.json(); } catch (_) {}
  return { status: res.status, data };
}

function show(message, ok) {
  const el = $('admin-result');
  el.innerHTML = '';
  const div = document.createElement('div');
  div.className = `msg ${ok ? 'ok' : 'err'}`;
  div.textContent = message;
  el.appendChild(div);
}

$('load-btn').addEventListener('click', async () => {
  const { data } = await adminApi({ action: 'stats' });
  if (data.ok) {
    show(`أماكن متاحة: ${data.availableSpots} · ساعد: ${data.helped} · قائمة الانتظار: ${data.waitlistCount}`, true);
    $('admin-stats').textContent = JSON.stringify(data, null, 2);
  } else {
    show(data.message || 'حصلت مشكلة.', false);
  }
});

$('seed-btn').addEventListener('click', async () => {
  const { data } = await adminApi({
    action: 'seed',
    links: $('seed-links').value,
    donorName: $('seed-name').value.trim() || undefined,
  });
  if (data.ok) {
    show(`اتقبل ${data.accepted} لينك واترفض ${data.rejected}. الأماكن المتاحة: ${data.availableSpots}`, true);
    $('seed-links').value = '';
  } else show(data.message || 'حصلت مشكلة.', false);
});

$('retire-btn').addEventListener('click', async () => {
  const value = $('retire-id').value.trim();
  const body = value.length <= 8
    ? { action: 'retire', hashPrefix: value }
    : { action: 'retire', linkId: value };
  const { data } = await adminApi(body);
  show(data.ok ? `اتسحب اللينك. الأماكن المتاحة: ${data.availableSpots}` : (data.message || 'حصلت مشكلة.'), data.ok);
});

$('purge-btn').addEventListener('click', async () => {
  const { data } = await adminApi({ action: 'purge' });
  show(data.ok ? 'اتنظفت البيانات المنتهية.' : (data.message || 'حصلت مشكلة.'), data.ok);
});
