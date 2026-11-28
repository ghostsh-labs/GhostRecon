// Dedup calibration labeling (#calibration). Reads GET /api/calibration and saves one
// pair at a time with POST /api/calibration/pairs/{id}/label. Only the operator's label
// counts; the proposed label is shown as Claude's suggestion. No threshold is set here.
function createCalibration() {
  const el = id => document.getElementById(id);
  let data = null, filter = 'all', loading = false;

  function node(tag, text, cls) {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  }

  async function load() {
    if (loading) return;
    loading = true;
    el('cal-status').textContent = 'Loading calibration pairs…';
    try {
      const r = await fetch('/api/calibration', {cache: 'no-store'});
      const body = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(body.error || ('HTTP ' + r.status));
      data = body;
      el('cal-status').textContent = '';
      draw();
    } catch (err) {
      data = null;
      el('cal-progress').textContent = '';
      el('cal-list').replaceChildren();
      el('cal-status').textContent = 'Calibration pairs unavailable: ' + err.message;
    } finally {
      loading = false;
    }
  }

  function side(label, a) {
    const box = node('div', null, 'cal-side');
    box.append(node('div', label, 'cal-side-label'), node('strong', a.title || '(no title)'));
    box.append(node('p', a.summary || '', 'cal-summary'));
    const meta = [a.component, a.issue_class, a.host].filter(Boolean).join(' · ');
    if (meta) box.append(node('small', meta, 'cal-meta'));
    return box;
  }

  function pairCard(p) {
    const card = node('article', null, 'cal-pair');
    card.dataset.id = p.id;
    const head = node('div', null, 'cal-head');
    head.append(node('code', p.id));
    const state = p.operator_label
      ? node('span', 'Your label: ' + p.operator_label.replace('_', ' '), 'badge ready')
      : node('span', 'Not labelled', 'badge');
    state.classList.add('cal-state');
    head.append(state);
    if (p.operator_label && p.operator_label !== p.proposed_label) head.append(node('span', 'differs from suggestion', 'badge cal-differs'));
    card.append(head);
    const sides = node('div', null, 'cal-sides');
    sides.append(side('Finding A', p.a || {}), side('Finding B', p.b || {}));
    card.append(sides);
    card.append(node('p', 'Suggested (Claude, not counted): ' + p.proposed_label.replace('_', ' ') + ' — ' + p.rationale, 'cal-suggest'));
    const note = node('textarea');
    note.className = 'cal-note';
    note.placeholder = 'Optional note (why this label)';
    note.maxLength = 2000;
    note.value = p.operator_note || '';
    note.setAttribute('aria-label', 'Note for ' + p.id);
    const actions = node('div', null, 'cal-actions');
    actions.setAttribute('role', 'group');
    actions.setAttribute('aria-label', 'Label for ' + p.id);
    for (const l of data.labels) {
      const b = node('button', l.replace('_', ' '));
      b.type = 'button';
      b.dataset.label = l;
      b.setAttribute('aria-pressed', String(p.operator_label === l));
      b.addEventListener('click', () => save(p, l, note.value, card));
      actions.append(b);
    }
    if (p.operator_label) {
      const clear = node('button', 'Clear');
      clear.type = 'button';
      clear.className = 'cal-clear';
      clear.addEventListener('click', () => save(p, null, '', card));
      actions.append(clear);
    }
    const status = node('span', '', 'cal-save-status');
    status.setAttribute('role', 'status');
    actions.append(status);
    card.append(note, actions);
    return card;
  }

  async function save(p, label, note, card) {
    const status = card.querySelector('.cal-save-status');
    card.querySelectorAll('button').forEach(b => { b.disabled = true; });
    status.textContent = 'Saving…';
    try {
      const r = await fetch('/api/calibration/pairs/' + encodeURIComponent(p.id) + '/label', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({label, note})});
      const body = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(body.error || ('HTTP ' + r.status));
      Object.assign(p, body.pair);
      draw(p.id);
    } catch (err) {
      card.querySelectorAll('button').forEach(b => { b.disabled = false; });
      status.textContent = 'Not saved: ' + err.message;
    }
  }

  function draw(focusId) {
    if (!data) return;
    const labelled = data.pairs.filter(p => p.operator_label).length;
    el('cal-progress').textContent = `${labelled} of ${data.pairs.length} pairs labelled`;
    el('cal-bar').style.width = (data.pairs.length ? 100 * labelled / data.pairs.length : 0) + '%';
    const shown = data.pairs.filter(p =>
      filter === 'all' ? true :
      filter === 'todo' ? !p.operator_label :
      filter === 'done' ? !!p.operator_label :
      !!p.operator_label && p.operator_label !== p.proposed_label);
    el('cal-list').replaceChildren(...(shown.length ? shown.map(pairCard) : [node('p', 'No pairs match this filter.', 'empty')]));
    if (focusId) el('cal-list').querySelector(`[data-id="${CSS.escape(focusId)}"] .cal-actions button[aria-pressed="true"]`)?.focus();
  }

  el('cal-filter').addEventListener('change', e => { filter = e.target.value; draw(); });
  window.addEventListener('hashchange', () => { if (location.hash === '#calibration') load(); });
  if (location.hash === '#calibration') load();
  return {load};
}
