'use strict';

const STATUS_COLORS = {
  PASS: '#2e7d32', FAIL: '#c62828', WARN: '#ef6c00', INFO: '#1565c0', NA: '#9e9e9e',
  WAIVED: '#6a1b9a', ERROR: '#37474f',
};

function showError(message) {
  const box = document.getElementById('flash');
  box.textContent = message;
  box.hidden = false;
}

// Изменяющие запросы требуют X-API-Key, если сервер запущен с DOCKCIS_API_TOKEN.
async function postJSON(url, body) {
  const headers = { 'Content-Type': 'application/json' };
  const send = () => fetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
  const saved = sessionStorage.getItem('dockcis-token');
  if (saved) headers['X-API-Key'] = saved;
  let resp = await send();
  if (resp.status === 401) {
    const token = window.prompt('Введите токен API (DOCKCIS_API_TOKEN):');
    if (token) {
      sessionStorage.setItem('dockcis-token', token);
      headers['X-API-Key'] = token;
      resp = await send();
    }
  }
  return resp;
}

async function errorText(resp) {
  try {
    const data = await resp.json();
    return typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
  } catch {
    return resp.statusText;
  }
}

document.querySelectorAll('[data-run-scan]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Сканирование…';
    try {
      const resp = await postJSON('/api/scans', {});
      if (resp.ok) {
        const data = await resp.json();
        window.location.href = `/scans/${data.id}`;
        return;
      }
      showError(`Сканирование не выполнено: ${await errorText(resp)}`);
    } catch (err) {
      showError(`Ошибка сети: ${err}`);
    }
    btn.disabled = false;
    btn.textContent = label;
  });
});

const lintButton = document.getElementById('df-run');
if (lintButton) {
  lintButton.addEventListener('click', async () => {
    const content = document.getElementById('df-content').value;
    const resp = await fetch('/api/dockerfile/lint', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content, name: 'Dockerfile' }),
    });
    if (!resp.ok) {
      showError(`Проверка не выполнена: ${await errorText(resp)}`);
      return;
    }
    const data = await resp.json();
    document.getElementById('flash').hidden = true;
    document.getElementById('df-score').textContent =
      `Соответствие ${data.score.compliance.toFixed(1)}%, оценка ${data.score.grade}, ` +
      `нарушений ${data.score.by_status.FAIL || 0}`;
    const table = document.getElementById('df-table');
    const body = table.querySelector('tbody');
    body.replaceChildren();
    for (const f of data.findings) {
      const tr = document.createElement('tr');
      const badge = document.createElement('span');
      badge.className = 'st';
      badge.style.background = STATUS_COLORS[f.status];
      badge.textContent = f.status;
      const cells = [badge, f.rule_id, f.line ?? '—', `${f.title} — ${f.evidence}`];
      for (const value of cells) {
        const td = document.createElement('td');
        if (value instanceof Node) td.appendChild(value); else td.textContent = value;
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
    table.hidden = false;
  });
}
