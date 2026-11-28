// hooks (all optional): openRecord(source,id) opens a record in the Conversation
// inspector; runView() and stop() expose the run controller; showErrors() filters the
// activity stream to errors.
function createWorkspace(openTask, getSnapshot, refresh, hooks = {}) {
  const el = id => document.getElementById(id);
  // Secondary views replace the mission-control center.
  const secondary = {scope:'Program scope', 'tasks-index':'Task index', intake:'New task', calibration:'Dedup calibration'};
  let tasks = [];

  function navigate() {
    const raw = location.hash.slice(1);
    const isSecondary = Object.hasOwn(secondary, raw);
    const active = isSecondary ? raw : 'overview';
    document.querySelectorAll('[data-secondary]').forEach(s => { s.hidden = s.id !== raw; });
    const center = el('mc-center');
    if (center) center.hidden = isSecondary;
    const title = isSecondary ? secondary[raw] : 'Mission control';
    el('page-title').textContent = title;
    document.title = title + ' · GHOST';
    document.querySelectorAll('.rail nav a').forEach(a => {
      if (a.getAttribute('href') === '#' + active) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    if (raw === 'tasks-index') drawTasks();
  }
  window.addEventListener('hashchange', navigate);
  navigate();

  function part(tag, value, cls) {
    const node = document.createElement(tag);
    node.textContent = value;
    if (cls) node.className = cls;
    return node;
  }

  function drawTasks() {
    const needle = el('task-search').value.toLowerCase().trim();
    const status = el('status-filter').value;
    const rows = tasks.filter(t => (!status || t.status === status) &&
      [t.id, t.company, t.title, t.goal].some(v => String(v ?? '').toLowerCase().includes(needle)));
    el('task-count').textContent = rows.length + ' of ' + tasks.length;
    const box = el('task-list');
    box.replaceChildren();
    for (const t of rows) {
      const row = part('div','','task-row');
      const info = part('div','');
      const label = t.company || t.title || 'Task ' + t.id;
      if (t.exploration_id) {
        const link = part('a', label);
        link.href = '?exp=' + t.exploration_id + '#overview';
        link.onclick = event => {
          if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          openTask(t);
          location.hash = 'overview';
        };
        info.append(link);
      } else info.append(part('strong',label));
      info.append(part('small',t.goal || t.title));
      row.append(part('span','#' + t.id,'record-id'),info,part('span',t.status,'badge'));
      box.append(row);
    }
    if (!rows.length) box.textContent = tasks.length ? 'No tasks match these filters.' : 'No tasks recorded. Choose New task to add a program.';
  }
  el('task-search').oninput = drawTasks;
  el('status-filter').onchange = drawTasks;
  function setTasks(items) {
    tasks = items;
    drawTasks();
  }

  function scopeList(id, values, empty) {
    const box = el(id);
    if (!values?.length) { box.textContent = empty; return; }
    const list = part('ul','');
    values.forEach(value => list.append(part('li',value)));
    box.replaceChildren(list);
  }

  function matchingFindings() {
    const needle = el('finding-search').value.toLowerCase().trim();
    const state = el('finding-state').value;
    return (getSnapshot()?.findings || []).filter(n => (!state || state === n.state) &&
      (n.summary + ' #' + n.id).toLowerCase().includes(needle));
  }
  const label = state => el('finding-state').querySelector('option[value="'+CSS.escape(state)+'"]')?.textContent || state;
  // Readiness comes from finding_reviews.submission_ready; never computed here.
  const readiness = row => row.submission_ready ? 'Submission ready' : 'Not submission ready';
  const duplicateStatus = () => getSnapshot()?.identity?.program_id ? 'Duplicates unchecked' : 'Duplicates unchecked · program unverified';
  const reviewable = row => row.state === 'pending_review' || row.state === 'legacy_confirmed';
  const evidenceHref = (row, exp) => '/api/tasks/'+row.task_id+'/records/nodes/'+row.id+'?exp='+exp;

  // One acceptance request for both the review dialog and the in-pane form: same
  // route, same fields, same errors.
  async function postReview(target, values) {
    const r = await fetch('/api/tasks/'+target.task+'/findings/'+target.id+'/accept', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({reviewer:values.reviewer.trim(), reproduction_attested:values.attested, note:values.note})
    });
    if (!r.ok) {
      let message = 'Review failed (HTTP '+r.status+').';
      try { message = (await r.json()).error || message; } catch {}
      throw new Error(message);
    }
  }
  async function afterReview(target) {
    if (getSnapshot()?.exploration_id === target.exp) {
      try { await refresh(); }
      catch { el('sync').textContent = 'Review saved · waiting for refreshed records'; }
    }
  }

  const dialog = el('finding-dialog');
  let editing = null;
  function openReview(row) {
    const exp = getSnapshot().exploration_id;
    editing = {task:row.task_id, id:row.id, exp};
    el('finding-form').reset();
    el('review-title').textContent = 'Review #' + row.id + ' · ' + row.summary;
    el('review-endpoint').textContent = row.endpoint || 'No endpoint recorded.';
    el('review-excerpt').textContent = row.excerpt || 'No excerpt recorded.';
    el('review-evidence').href = evidenceHref(row, exp);
    el('review-error').textContent = '';
    el('review-submit').disabled = false;
    el('review-identity').textContent = duplicateStatus();
    dialog.showModal();
  }
  el('review-cancel').onclick = () => dialog.close();
  dialog.onclose = () => { if (!dialog.open) editing = null; };
  el('finding-form').onsubmit = async event => {
    event.preventDefault();
    const target = editing;
    if (!target || el('review-submit').disabled) return;
    el('review-submit').disabled = true;
    el('review-error').textContent = '';
    try {
      await postReview(target, {reviewer:el('review-name').value, attested:el('review-attested').checked, note:el('review-note').value});
      if (editing === target) dialog.close();
      await afterReview(target);
    } catch (err) {
      if (editing === target) el('review-error').textContent = err.message;
    } finally {
      if (editing === target) el('review-submit').disabled = false;
    }
  };

  // Saved records read through the existing read-only record endpoint, cached per
  // exploration. A failed read is not cached.
  const recordCache = new Map();
  function readRecord(source, id) {
    const s = getSnapshot();
    if (!s?.identity?.task_id) return Promise.reject(new Error('task unavailable'));
    const key = s.exploration_id + ':' + source + ':' + id;
    if (!recordCache.has(key)) {
      const pending = fetch('/api/tasks/'+s.identity.task_id+'/records/'+source+'/'+id+'?exp='+s.exploration_id, {cache:'no-store'})
        .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .catch(err => { recordCache.delete(key); throw err; });
      recordCache.set(key, pending);
    }
    return recordCache.get(key);
  }

  const notRecorded = text => part('span', text, 'not-recorded');
  function chainStep(list, title) {
    const item = part('li','','chain-step');
    item.append(part('div', title, 'chain-title'));
    const body = part('div','','chain-body');
    body.append(part('small','Reading saved records…','muted'));
    item.append(body);
    list.append(item);
    return body;
  }
  function inspectButton(text, source, id) {
    const b = part('button', text, 'chain-inspect');
    b.type = 'button';
    b.onclick = () => hooks.openRecord?.(source, id);
    return b;
  }

  // The chain: entry point -> preconditions -> exploitation steps -> evidence packet.
  // Each step shows what was saved, or says plainly that it was not recorded.
  async function buildChain(row, chain, exp) {
    const steps = part('ol','','chain-steps');
    chain.append(steps);
    const entry = chainStep(steps, 'Entry point');
    entry.replaceChildren(row.endpoint ? part('code', row.endpoint) : notRecorded('Not recorded — no endpoint saved for this finding.'));
    const pre = chainStep(steps, 'Preconditions');
    pre.replaceChildren(notRecorded('Not recorded — GHOST does not save preconditions for findings.'));
    const exploit = chainStep(steps, 'Exploitation steps');
    const evidence = chainStep(steps, 'Evidence packet');
    if (reviewable(row)) chain.append(inlineReview(row));
    let d;
    try { d = await readRecord('nodes', row.id); }
    catch (err) {
      for (const box of [exploit, evidence]) box.replaceChildren(notRecorded('Saved record unavailable (' + err.message + ').'));
      return;
    }

    // Exploitation steps: the recorded intent that "proves" this finding and the
    // activity saved against that intent (its HTTP requests in order).
    const proving = d.links.filter(l => l.source === 'nodes' && l.kind === 'intent' && l.relation.includes('proves'));
    if (!proving.length) exploit.replaceChildren(notRecorded('Not recorded — no intent → finding lineage saved for this finding.'));
    else {
      const list = part('ol','','lineage');
      exploit.replaceChildren(list);
      for (const link of proving) {
        const intentItem = part('li','');
        list.append(intentItem);
        try {
          const intent = await readRecord('nodes', link.id);
          intentItem.append(part('span','Intent #' + link.id + ' · ' + (intent.summary || 'Summary unavailable') + ' '), inspectButton('Inspect', 'nodes', link.id));
          const events = intent.links.filter(l => l.source === 'events').slice(0, 20);
          const requests = part('ul','','requests');
          for (const ev of events) {
            try {
              const e = await readRecord('events', ev.id);
              if (e.kind !== 'http') continue;
              const li = part('li','');
              li.append(part('code', e.summary || 'request'), ' ', inspectButton('Receipt #' + e.id, 'events', e.id));
              requests.append(li);
            } catch { /* one unreadable event does not hide the rest */ }
          }
          intentItem.append(requests.childElementCount ? requests : part('div','No HTTP request recorded against this intent.','not-recorded'));
        } catch (err) {
          intentItem.append(notRecorded('Intent #' + link.id + ' unavailable (' + err.message + ').'));
        }
      }
    }

    // Evidence packet: the stored excerpt, evidence, verification note and receipt.
    const f = d.fields || {};
    const packet = document.createElement('dl');
    const add = (name, value, pre) => {
      if (!value) return;
      packet.append(part('dt', name));
      const dd = document.createElement('dd');
      if (pre) {
        const det = document.createElement('details');
        det.append(part('summary','Show receipt'), part('pre', value));
        dd.append(det);
      } else dd.textContent = value;
      packet.append(dd);
    };
    add('Excerpt', f.excerpt); add('Evidence', f.evidence); add('Verification', f.verified);
    add('Rationale', f.rationale); add('Receipt', f.receipt, true);
    const links = part('div','','chain-links');
    const raw = part('a','Open stored evidence record ↗');
    raw.href = evidenceHref(row, exp); raw.target = '_blank'; raw.rel = 'noopener';
    links.append(raw, ' ', inspectButton('Inspect in Conversation', 'nodes', row.id));
    evidence.replaceChildren(packet.childElementCount ? packet : notRecorded('Not recorded — no excerpt, evidence or receipt saved.'), links);
  }

  function inlineReview(row) {
    const form = part('form','','inline-review');
    form.setAttribute('aria-label', 'Review finding #' + row.id);
    const head = part('div','','inline-review-head');
    head.append(part('strong','Review finding'), part('span', duplicateStatus(), 'badge dup'));
    if (row.state === 'legacy_confirmed') head.append(part('span', label(row.state), 'badge'));
    const name = document.createElement('input');
    name.autocomplete = 'off'; name.required = true; name.name = 'reviewer';
    const nameLabel = part('label','Reviewer name'); nameLabel.append(name);
    const attested = document.createElement('input');
    attested.type = 'checkbox'; attested.required = true; attested.name = 'attested';
    const attestLabel = part('label',''); attestLabel.append(attested, ' I reproduced this finding.');
    const note = document.createElement('textarea'); note.name = 'note';
    const noteLabel = part('label','Review note (optional)'); noteLabel.append(note);
    const error = part('div','','inline-review-error'); error.setAttribute('role','alert');
    const submit = part('button','Accept finding'); submit.type = 'submit';
    form.append(head, nameLabel, attestLabel, noteLabel, error, submit);
    form.onsubmit = async event => {
      event.preventDefault();
      if (submit.disabled) return;
      const target = {task:row.task_id, id:row.id, exp:getSnapshot()?.exploration_id};
      submit.disabled = true;
      error.textContent = '';
      try {
        await postReview(target, {reviewer:name.value, attested:attested.checked, note:note.value});
        await afterReview(target);
      } catch (err) {
        error.textContent = err.message;
      } finally {
        submit.disabled = false;
      }
    };
    return form;
  }

  // Rows are rebuilt only when what they show changes, so the 3 s state poll never
  // collapses an open chain or wipes a half-typed review.
  const expanded = new Set();
  let drawnSignature = '';
  function findingRow(row, exp) {
    const item = part('div','','finding-row fs-' + String(row.state || '').replace(/[^a-z_]/g, ''));
    item.dataset.findingId = row.id;
    const details = part('div','','finding-details');
    const head = part('div','','chain-head');
    const severity = part('span','severity …','badge severity');
    head.append(part('span', label(row.state), 'badge state-badge'), severity);
    readRecord('nodes', row.id)
      .then(d => { severity.textContent = 'severity · ' + (d.fields?.severity || 'not recorded'); })
      .catch(() => { severity.textContent = 'severity · unavailable'; });
    details.append(head, part('strong', row.summary || 'Summary unavailable'), part('small', readiness(row)),
      part('code', row.endpoint || 'Endpoint not recorded', 'endpoint'), part('span', duplicateStatus(), 'badge dup'));
    if (row.reviewer && row.accepted_at) {
      details.append(part('small', row.reviewer + ' · ' + new Date(row.accepted_at).toLocaleString()));
    }
    const chain = part('div','','chain');
    chain.id = 'chain-' + row.id;
    const toggle = part('button','','chain-toggle');
    toggle.type = 'button';
    toggle.setAttribute('aria-controls', chain.id);
    function setOpen(open) {
      if (open) expanded.add(row.id); else expanded.delete(row.id);
      chain.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
      toggle.textContent = open ? 'Hide chain' : reviewable(row) ? 'Show chain · review here' : 'Show chain';
      if (open && !chain.childElementCount) buildChain(row, chain, exp);
    }
    toggle.onclick = () => setOpen(chain.hidden);
    const actions = part('div','','finding-actions');
    actions.append(toggle);
    if (reviewable(row)) {
      const button = part('button','Review finding');
      button.type = 'button';
      button.onclick = () => openReview(row);
      actions.append(button);
    }
    details.append(actions, chain);
    setOpen(expanded.has(row.id));
    item.append(part('span','#' + row.id,'record-id'), details);
    return item;
  }
  function drawFindings() {
    const box = el('findings');
    const s = getSnapshot();
    const rows = matchingFindings();
    el('download').disabled = !rows.length;
    const signature = JSON.stringify([s?.exploration_id ?? null, s?.findings?.length ?? null, duplicateStatus(), rows]);
    if (signature === drawnSignature) return;
    drawnSignature = signature;
    box.replaceChildren();
    for (const row of rows) box.append(findingRow(row, s.exploration_id));
    if (!rows.length) box.textContent = !s ? 'Waiting for task records.' :
      s.findings?.length ? 'No findings match these filters.' : 'No findings recorded for this task.';
  }
  el('finding-search').oninput = drawFindings;
  el('finding-state').onchange = drawFindings;
  el('download').onclick = () => {
    const s = getSnapshot();
    if (!s) return;
    const rows = matchingFindings();
    const body = [s.program || 'GHOST', 'Task ' + el('tasks').selectedOptions[0].dataset.taskid,
      'Goal: ' + s.goal, 'Task targets: ' + (s.scope?.selected || []).join(', '),
      'Exported: ' + new Date().toISOString(), 'Selected findings: ' + rows.length, '',
      ...rows.map(row => '#' + row.id + ' [' + label(row.state) + ' · ' + readiness(row) + '] ' + row.summary)].join('\n');
    const url = URL.createObjectURL(new Blob([body],{type:'text/plain;charset=utf-8'}));
    const link = document.createElement('a');
    link.href = url; link.download = 'ghost-exploration-' + s.exploration_id + '-findings.txt';
    link.click(); setTimeout(() => URL.revokeObjectURL(url),1000);
  };

  // Attention: derived entirely from the snapshot and the run controller. Every item
  // scrolls to or opens its destination and highlights it briefly (2 s), never
  // persistently. Empty says so plainly.
  let highlighted, highlightTimer;
  function clearHighlight() {
    clearTimeout(highlightTimer);
    highlighted?.classList.remove('attention-target');
    highlighted = null;
  }
  function highlight(target) {
    clearHighlight();
    if (!target) return;
    highlighted = target;
    target.scrollIntoView({block:'start', inline:'nearest'});
    target.classList.add('attention-target');
    highlightTimer = setTimeout(clearHighlight, 2000);
  }
  const showOverview = () => { if (location.hash && location.hash !== '#overview') location.hash = 'overview'; };
  el('attention-review').onclick = () => highlight(el('findings'));
  el('attention-program').onclick = () => {
    location.hash = 'scope';
    const open = el('link-program');
    if (!open.disabled && el('link-form').hidden) open.click();
    highlight(el('link-form').hidden ? el('scope') : el('link-form'));
  };
  el('attention-running-go').onclick = () => { showOverview(); highlight(el('run-card')); };
  el('attention-stop').onclick = () => { hooks.stop?.(); renderAttention(getSnapshot()); };
  el('attention-error').onclick = () => { showOverview(); hooks.showErrors?.(); highlight(el('activity')); };
  el('attention-notice').onclick = () => { showOverview(); highlight(el('activity')); };

  function renderAttention(s) {
    const findings = s?.findings || [];
    const needReview = findings.filter(reviewable).length;
    const review = el('attention-review');
    review.hidden = !needReview;
    review.firstElementChild.textContent = needReview;
    review.lastElementChild.textContent = needReview === 1 ? 'finding awaiting your acceptance' : 'findings awaiting your acceptance';
    el('attention-program').hidden = !s || Boolean(s.identity?.program_id);

    const running = s ? s.running_iteration_id : null;
    el('attention-running').hidden = !running;
    if (running) {
      el('attention-running-go').textContent = 'Iteration running — …' + String(running).slice(-4);
      const v = hooks.runView?.();
      const stop = el('attention-stop');
      stop.hidden = !(v && v.busy && v.target > 1);
      stop.disabled = !(v && v.canStop);
      stop.textContent = v?.stopping ? 'Stopping…' : 'Stop';
    }
    const failure = s?.last_completed_iteration_error || '';
    const error = el('attention-error');
    error.hidden = !failure;
    error.textContent = failure ? 'Last iteration errored: ' + (failure.length > 90 ? failure.slice(0, 90) + '…' : failure) : '';

    // A recon sweep that stopped at a safety ceiling is a notice, not an error. Show it
    // only when the sweep is not still running and did not end in an error.
    const notice = (!failure && !running) ? (s?.last_completed_iteration_notice || '') : '';
    const noticeEl = el('attention-notice');
    noticeEl.hidden = !notice;
    noticeEl.textContent = notice ? (notice.length > 110 ? notice.slice(0, 110) + '…' : notice) : '';

    const empty = el('attention-empty');
    empty.hidden = ['attention-review','attention-program','attention-running','attention-error','attention-notice'].some(id => !el(id).hidden);
    empty.textContent = s ? 'Nothing needs attention.' : 'Select a task.';
  }

  function update(s) {
    if (dialog.open) el('review-identity').textContent = duplicateStatus();
    const boundary = s?.scope;
    const included = boundary?.included;
    const excluded = boundary?.excluded;
    el('metric-in').textContent = included?.length ?? '—';
    el('metric-out').textContent = excluded?.length ?? '—';
    el('metric-findings').textContent = s ? (s.findings || []).filter(row => row.submission_ready).length : '—';
    scopeList('scope-selected',boundary?.selected,boundary ? 'No task-specific target recorded.' : 'Waiting for scope records.');
    scopeList('scope-in',included,boundary ? 'No inclusions recorded.' : 'Waiting for scope records.');
    scopeList('scope-out',excluded,boundary ? 'No explicit exclusions recorded.' : 'Waiting for scope records.');
    el('lock').classList.toggle('ready',Boolean(included?.length));
    el('lock').textContent = boundary ? included.length + ' in · ' + excluded.length + ' excl' : 'Scope unavailable';
    if (s && !s.identity?.program_id) el('lock').textContent += ' · Program unverified';
    el('task-status').textContent = s?.task_status || 'Awaiting status';
    const current = tasks.find(t => t.exploration_id === s?.exploration_id);
    if (current && s.task_status && current.status !== s.task_status) {
      current.status = s.task_status;
      const option = el('tasks').selectedOptions[0];
      option.textContent = '#' + current.id + ' ' + (current.company || current.title) + ' [' + current.status + ']';
      drawTasks();
    }
    drawFindings();
    renderAttention(s);
  }
  function reset() {
    clearHighlight();
    if (dialog.open) dialog.close();
    editing = null;
    expanded.clear();
    recordCache.clear();
    drawnSignature = '';
    el('finding-search').value = '';
    el('finding-state').value = '';
    el('latest').textContent = 'Waiting for recorded activity.';
    update(null);
  }
  return {setTasks, update, reset, attention: () => renderAttention(getSnapshot())};
}
