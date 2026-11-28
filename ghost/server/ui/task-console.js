function createTaskConsole(inspector, stateOf) {
  const byID = id => document.getElementById(id);
  const feed = byID('activity');
  const search = byID('search');
  const errors = byID('errors');
  const workerFilter = byID('worker-filter');
  const follow = byID('follow');
  const limit = 500;
  let exploration, events = [], lastID = 0;

  function element(tag, value, style) {
    const node = document.createElement(tag);
    node.textContent = value;
    if (style) node.className = style;
    return node;
  }

  function matches(event) {
    if (workerFilter.value && event.worker !== workerFilter.value) return false;
    if (errors.checked && !event.is_error) return false;
    const query = search.value.trim().toLowerCase();
    return !query || [event.worker, event.tool, event.kind, event.summary, event.detail]
      .some(value => value && value.toLowerCase().includes(query));
  }

  function showEvent(event) {
    const row = element('div', '', 'act k-' + String(event.kind || 'other').replace(/[^a-z_]/g, '') + (event.is_error ? ' err' : ''));
    row.dataset.id = event.id;
    if (event.node_id && event.kind === 'fact') { row.dataset.node = event.node_id; paintState(row); }
    row.append(element('time', new Date(event.created_at).toLocaleTimeString(), 't'), ' ',
      element('strong', event.worker || 'Worker', 'w'), ' ',
      element('span', [event.is_error && 'Error', event.kind, event.tool].filter(Boolean).join(' · '), 'muted'),
      ' ', event.summary || '');
    if (event.detail) {
      const details = document.createElement('details');
      details.append(element('summary', 'Details'), element('pre', event.detail));
      row.append(details);
    }
    const inspect = element('button','Inspect event','inspect-event');
    inspect.type = 'button';
    inspect.addEventListener('click', () => inspector.open('events',event.id));
    row.append(inspect);
    feed.append(row);
  }

  // Fact rows carry their node's current state (inferred / confirmed) for the accent bar.
  function paintState(row) {
    const state = stateOf ? stateOf(+row.dataset.node) : '';
    row.className = row.className.replace(/\s*fs-\S+/g, '') + (state ? ' fs-' + state.replace(/[^a-z_]/g, '') : '');
  }
  function restate() { for (const row of feed.querySelectorAll('.act.k-fact[data-node]')) paintState(row); }

  function feedPlaceholder() {
    if (!feed.childElementCount) {
      feed.append(element('p', events.length ? 'No matching output in the recent activity.' :
        'Waiting for recorded output…', 'empty'));
    }
  }

  function filterFeed() {
    if (!exploration) return;
    feed.replaceChildren();
    events.filter(matches).forEach(showEvent);
    feedPlaceholder();
    if (follow.checked) feed.scrollTop = feed.scrollHeight;
  }

  function receive(event) {
    if (event.exploration_id !== exploration || event.id <= lastID) return;
    lastID = event.id;
    byID('latest').textContent = eventLine(event);
    if (event.worker && !Array.from(workerFilter.options).some(o => o.value === event.worker)) {
      workerFilter.add(new Option(event.worker,event.worker));
      const link = element('a',event.worker,'worker-link');
      link.href = '#activity';
      link.addEventListener('click', () => {
        workerFilter.value = event.worker;
        search.value = '';
        errors.checked = false;
        filterFeed();
      });
      if (workerFilter.options.length === 2) byID('workers').replaceChildren();
      // One compact row per role: the role link and that role's latest recorded event.
      const row = element('div', '', 'agent-row');
      row.dataset.worker = event.worker;
      row.append(link, element('span', '', 'agent-last'));
      byID('workers').append(row);
    }
    if (event.worker) {
      const row = Array.from(byID('workers').children).find(r => r.dataset.worker === event.worker);
      const last = row?.querySelector('.agent-last');
      if (last) { last.textContent = eventLine(event); last.title = last.textContent; }
    }
    events.push(event);
    if (events.length > limit) {
      const removed = events.shift();
      if (feed.firstElementChild?.dataset.id === String(removed.id)) feed.firstElementChild.remove();
    }
    feed.querySelector('.empty')?.remove();
    if (matches(event)) showEvent(event);
    feedPlaceholder();
    if (follow.checked) feed.scrollTop = feed.scrollHeight;
  }

  function select(id) {
    exploration = id;
    events = [];
    lastID = 0;
    search.value = '';
    errors.checked = false;
    workerFilter.replaceChildren(new Option('All workers',''));
    byID('workers').textContent = 'Waiting for worker activity.';
    filterFeed();
  }

  function eventLine(event) {
    return '#' + event.id + ' · ' + new Date(event.created_at).toLocaleTimeString() + ' · ' +
      (event.worker || 'Worker') + ' · ' + (event.summary || event.kind || 'Activity');
  }

  search.addEventListener('input', filterFeed);
  errors.addEventListener('change', filterFeed);
  workerFilter.addEventListener('change', filterFeed);
  function updateFollowLabel() {
    byID('follow-label').textContent = follow.checked ? 'Following latest — click to pause' : 'Paused — jump to latest and follow';
  }
  updateFollowLabel();
  follow.addEventListener('change', () => {
    updateFollowLabel();
    if (follow.checked) feed.scrollTop = feed.scrollHeight;
  });
  return {select, receive, restate};
}

// stateOf(id) returns the stored state of a node in the current task snapshot (or '').
//
// Presentation: a chat-shaped thread of saved-record searches. Each exchange is the
// operator's request line ("Search" / "Record lookup") and a response bubble that
// shows only saved data. Nothing here reaches a worker, there is no agent voice and
// no typing indicator: an exchange is appended in one piece when its response (or
// error) arrives, so a superseded request leaves nothing behind. Queries, endpoints
// and abort handling are unchanged from the list inspector.
function createRecordInspector(stateOf) {
  const byID = id => document.getElementById(id);
  // Facts carry a small muted state tag: inferred (a hypothesis) or confirmed
  // (attributed by the analyzer to a fetched response).
  function stateTag(state) {
    const tag = document.createElement('span');
    tag.className = 'st fact-state ' + state;
    tag.textContent = state;
    return tag;
  }
  const source = byID('record-source');
  const query = byID('record-query');
  const status = byID('record-status');
  const body = byID('record-body');
  const more = byID('record-more');
  const back = byID('record-back');
  const drafts = new Map();
  const historyLimit = 30;
  const inquiry = createReasoningInquiry();
  let task, exploration, request, searchText = '', results = [], next = 0, showingList = false;
  let listSource = 'nodes', liveReply = null;

  function actions(showBack, showMore) {
    back.hidden = !showBack;
    more.hidden = !showMore;
    byID('record-actions').hidden = !showBack && !showMore;
  }

  function node(tag, text, cls) {
    const n = document.createElement(tag);
    if (text) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  }

  function recordButton(label, kind, id) {
    const button = node('button', label, 'record-link');
    button.type = 'button';
    button.onclick = () => open(kind, id);
    return button;
  }

  const sourceName = value => value === 'events' ? 'Activity events' : 'Task records';

  // Append one exchange and make its reply the live one. Earlier replies stay in the
  // thread, still clickable, but drop the live record-link class.
  function exchange(askLabel, askText, replyLabel, replyClass) {
    if (liveReply) {
      liveReply.classList.add('frozen');
      liveReply.querySelectorAll('.record-link').forEach(b => b.classList.replace('record-link', 'thread-link'));
    }
    const item = node('div', '', 'exchange');
    const ask = node('div', '', 'ask');
    ask.append(node('span', askLabel, 'ask-label'), node('span', askText, 'ask-text'));
    const reply = node('div', '', 'reply' + (replyClass ? ' ' + replyClass : ''));
    const head = node('div', '', 'reply-head');
    head.append(node('span', replyLabel, 'reply-label'));
    reply.append(head, node('div', '', 'reply-body'));
    item.append(ask, reply);
    body.append(item);
    while (body.childElementCount > historyLimit) body.firstElementChild.remove();
    liveReply = reply;
    // After the caller fills the reply (synchronously), show the new exchange's top.
    // #record-body is the offset parent, so offsetTop is already thread-relative.
    requestAnimationFrame(() => { if (item.isConnected) body.scrollTop = item.offsetTop - 8; });
    return reply;
  }
  const replyBody = reply => reply.querySelector('.reply-body');
  const replyHead = reply => reply.querySelector('.reply-head');

  function listAsk() {
    return sourceName(listSource) + ' · ' + (searchText ? '“' + searchText + '”' : 'latest records');
  }

  function fillList(reply) {
    showingList = true;
    const box = replyBody(reply);
    box.replaceChildren();
    replyHead(reply).querySelector('.reply-meta')?.remove();
    replyHead(reply).append(node('span', sourceName(listSource) + (searchText ? ' · “' + searchText + '”' : ' · latest'), 'reply-meta'));
    box.append(node('p', results.length ? 'Found ' + results.length + ' saved records · newest first' : 'No saved records match this selection.', 'reply-line'));
    for (const row of results) {
      const label = '#' + row.id + ' · ' + (row.kind || 'Event') + ' · ' + (row.summary || 'Summary unavailable');
      const button = recordButton(label, listSource, row.id);
      const state = listSource === 'nodes' && row.kind === 'fact' && stateOf ? stateOf(row.id) : '';
      if (state) button.prepend(stateTag(state), ' ');
      box.append(button);
    }
    status.textContent = results.length ? results.length + ' saved records shown · newest first' : 'No saved records match this selection.';
    actions(false, Boolean(next));
  }

  function drawDetail(d, reply) {
    showingList = false;
    const fields = document.createElement('dl');
    function field(name, value) {
      const label = document.createElement('dt');
      const text = document.createElement('dd');
      label.textContent = name; text.textContent = value;
      fields.append(label, text);
    }
    const type = d.source === 'events' ? (d.kind === 'http' ? 'HTTP receipt event' : 'Activity event') :
      ({intent:'Recorded intent', fact:'Parsed fact', finding:'Parsed finding'}[d.kind] || 'Task record');
    status.textContent = type + ' #' + d.id;
    const head = replyHead(reply);
    head.append(node('span', type + ' #' + d.id, 'reply-meta'));
    if (d.source === 'nodes' && d.kind === 'fact' && d.fields?.state) {
      status.append(' ', stateTag(d.fields.state));
      head.append(stateTag(d.fields.state));
    }
    field('Association', 'Task #' + d.task_id + ' · Exploration #' + d.exploration_id);
    field('Recorded at', new Date(d.created_at).toLocaleString() + ' · ' + d.created_at);
    field('Reporting role', (d.role || 'Unrecorded') + (d.role_event_id ? ' · event #' + d.role_event_id : ''));
    field('Kind', d.kind || 'Unrecorded');
    field('Summary', d.summary || 'Unrecorded');
    for (const [key, value] of Object.entries(d.fields || {})) {
      if (value) field(key === 'review' ? 'Review at creation' : key.replaceAll('_',' '), value);
    }
    const tr = d.transcript || {};
    const calls = tr.calls || [];
    if (tr.iteration_id && calls.length) {
      field('Exact model input and raw reply', 'Recorded · iteration ' + tr.iteration_id + ' · see Transcript below');
    } else {
      field('Exact model input and raw reply', notRecorded(tr.recorded_since));
    }
    const box = replyBody(reply);
    box.replaceChildren(fields);
    box.append(node('strong', d.links.length ? 'Linked records' : 'No linked records saved.'));
    for (const link of d.links) {
      box.append(recordButton(link.relation + ' · ' + (link.kind || link.source) + ' #' + link.id, link.source, link.id));
    }
    if (tr.iteration_id && calls.length) box.append(transcriptSection(tr.iteration_id, calls));
    actions(true, false);
  }

  // Historical records predate transcript recording; name the date it began.
  function notRecorded(since) {
    if (!since) return 'Not recorded for this step.';
    const t = new Date(since);
    const day = t.getFullYear() + '-' + String(t.getMonth() + 1).padStart(2, '0') + '-' + String(t.getDate()).padStart(2, '0');
    return 'Not recorded for this step (recorded from iteration ' + day + ')';
  }

  // The exact text each engine call sent to the CLI and what came back, for the
  // iteration that wrote this record. Read-only display.
  function transcriptSection(iteration, calls) {
    const section = node('div', '', 'transcript');
    section.append(node('strong', 'Transcript'),
      node('p', 'Iteration ' + iteration + ' · the iteration that wrote this record · ' + calls.length +
        (calls.length === 1 ? ' engine call' : ' engine calls'), 'transcript-head'));
    const time = v => new Date(v).toLocaleTimeString();
    for (const c of calls) {
      const call = node('details', '', 'transcript-call');
      call.append(node('summary', c.role + ' · ' + (c.model_name || 'model unrecorded') + ' · ' + time(c.started_at) +
        ' → ' + time(c.finished_at) + (c.error_text ? ' · call failed' : '')));
      call.append(node('h4', 'Exact input sent to the CLI'), node('pre', c.prompt_text, 'prompt'));
      if (c.error_text) {
        call.append(node('h4', 'Error'), node('pre', c.error_text, 'err'));
      } else {
        call.append(node('h4', 'Model reply'), node('pre', c.reply_text, 'response'));
        if (c.reply_text !== c.response_text) {
          const raw = node('details', '', 'raw-output');
          raw.append(node('summary', 'Raw CLI output'), node('pre', c.response_text, 'raw'));
          call.append(raw);
        }
      }
      section.append(call);
    }
    return section;
  }

  // A late response from another task, search or drill-down must never repaint the
  // inspector. ask = [label, text] of the exchange this load answers (null when
  // loading older rows into the live reply).
  async function load(path, params, apply, isDetail, ask) {
    request?.abort();
    const controller = new AbortController();
    request = controller;
    actions(isDetail, false);
    status.textContent = 'Reading saved records…';
    try {
      const url = '/api/tasks/' + task + '/records/' + path + '?' + new URLSearchParams({exp:exploration, ...params});
      const res = await fetch(url, {signal:controller.signal});
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      if (request === controller) apply(data);
    } catch (err) {
      if (request !== controller || controller.signal.aborted) return;
      const message = 'Record lookup failed (' + err.message + '). Search again to retry.';
      status.textContent = message;
      if (ask) replyBody(exchange(ask[0], ask[1], 'Lookup failed', 'error')).append(node('p', message, 'reply-line'));
      actions(isDetail, !isDetail && Boolean(next));
    }
  }

  function list(append = false) {
    if (!task) return;
    if (!append) {
      searchText = query.value.trim();
      listSource = source.value;
      results = []; next = 0;
    }
    const params = {q:searchText};
    if (append) params.before = next;
    const target = append ? liveReply : null;
    const scroll = body.scrollTop;
    load(listSource, params, data => {
      results.push(...data.records);
      next = data.next_before;
      if (target && target === liveReply) {
        fillList(target);
        body.scrollTop = scroll;
      } else fillList(exchange('Search', listAsk(), 'Search results'));
    }, false, append ? null : ['Search', listAsk()]);
  }

  function open(kind, id) {
    if (!task) return;
    showingList = false;
    const ask = (kind === 'events' ? 'Activity event' : 'Task record') + ' #' + id;
    load(kind + '/' + id, {}, d => drawDetail(d, exchange('Record lookup', ask, 'Record lookup')), true, ['Record lookup', ask]);
  }
  function select(taskID, expID) {
    if (exploration) drafts.set(exploration,{source:source.value,query:query.value});
    task = taskID; exploration = expID;
    const draft = drafts.get(expID);
    source.value = draft?.source || 'nodes';
    query.value = draft?.query || '';
    source.disabled = query.disabled = byID('record-submit').disabled = false;
    body.replaceChildren();
    liveReply = null;
    inquiry.select(taskID);
    list();
  }
  source.onchange = () => list();
  byID('record-search').onsubmit = event => { event.preventDefault(); list(); };
  more.onclick = () => list(true);
  back.onclick = () => {
    request?.abort();
    request = null;
    if (results.length) fillList(exchange('Back to results', listAsk(), 'Search results'));
    else list();
  };
  // Repaint the live result rows (state tags) once the task snapshot arrives after
  // the list did.
  function redrawList() { if (showingList && results.length && liveReply) fillList(liveReply); }
  return {select, open, redrawList};
}

// Phase 6: "Ask about reasoning", the Conversation pane's second mode. READ-ONLY: a
// question is answered by one Claude CLI call over the task's recorded transcripts
// (POST /api/tasks/{id}/ask). The answer is shown here and nowhere else; it is not
// stored and never reaches a planner or worker. Like the record search, an exchange
// is appended in one piece when its answer (or error) arrives: no typing indicator,
// and a superseded question (task switch) leaves nothing behind.
function createReasoningInquiry() {
  const byID = id => document.getElementById(id);
  const searchTab = byID('mode-search'), askTab = byID('mode-ask');
  const recordBody = byID('record-body'), askBody = byID('ask-body');
  const searchComposer = byID('search-composer'), askComposer = byID('ask-composer');
  const searchNote = document.querySelector('#convo .inspector-note'), askNote = byID('ask-note');
  const form = byID('ask-form'), question = byID('ask-question'), submit = byID('ask-submit');
  const status = byID('ask-status');
  const historyLimit = 30;
  let task = 0, request = null;

  function node(tag, text, cls) {
    const n = document.createElement(tag);
    if (text) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  }

  function mode(ask) {
    searchTab.setAttribute('aria-selected', String(!ask));
    askTab.setAttribute('aria-selected', String(ask));
    recordBody.hidden = searchComposer.hidden = searchNote.hidden = ask;
    askBody.hidden = askComposer.hidden = askNote.hidden = !ask;
  }
  searchTab.onclick = () => mode(false);
  askTab.onclick = () => mode(true);

  function exchange(askText, replyLabel, replyClass) {
    askBody.querySelectorAll('.reply').forEach(r => r.classList.add('frozen'));
    const item = node('div', '', 'exchange');
    const ask = node('div', '', 'ask');
    ask.append(node('span', 'Question', 'ask-label'), node('span', askText, 'ask-text'));
    const reply = node('div', '', 'reply ' + replyClass);
    const head = node('div', '', 'reply-head');
    head.append(node('span', replyLabel, 'reply-label'));
    reply.append(head, node('div', '', 'reply-body'));
    item.append(ask, reply);
    askBody.append(item);
    while (askBody.childElementCount > historyLimit) askBody.firstElementChild.remove();
    requestAnimationFrame(() => { if (item.isConnected) askBody.scrollTop = item.offsetTop - 8; });
    return reply.querySelector('.reply-body');
  }

  function select(taskID) {
    request?.abort();
    request = null;
    task = taskID;
    askBody.replaceChildren();
    question.disabled = submit.disabled = !task;
    status.textContent = task ? 'Ask about this task’s recorded transcripts.' : 'Select a task to ask about its recorded reasoning.';
  }

  form.onsubmit = async event => {
    event.preventDefault();
    const text = question.value.trim();
    if (!task || !text || request) return;
    const controller = new AbortController();
    request = controller;
    submit.disabled = true;
    status.textContent = 'Question sent · waiting for the Claude CLI reply (one LLM call).';
    let data = {}, ok = false, failure = '';
    try {
      const res = await fetch('/api/tasks/' + task + '/ask', {method:'POST', signal:controller.signal,
        headers:{'Content-Type':'application/json'}, body:JSON.stringify({question:text})});
      try { data = await res.json(); } catch (_) {}
      ok = res.ok;
      if (!ok) failure = data.error || ('HTTP ' + res.status);
    } catch (err) {
      if (controller.signal.aborted) return;
      failure = 'Request failed (' + err.message + ').';
    }
    if (request !== controller) return;
    request = null;
    submit.disabled = false;
    if (ok) {
      const box = exchange(text, 'Agent explanation (from transcripts)', 'explanation');
      box.append(node('p', data.answer, 'explanation-text'));
      const cited = data.cited_iterations || [];
      box.append(node('p', 'Cited iterations: ' + (cited.length ? cited.join(', ') : 'none'), 'cited'));
      const n = (data.context_iterations || []).length;
      if (n) box.append(node('p', 'Answered from the last ' + n + ' recorded iteration' + (n === 1 ? '' : 's') + '.', 'cited'));
      question.value = '';
      status.textContent = 'Answered from recorded transcripts. Explanation only; nothing was sent to the agents.';
    } else {
      const box = exchange(text, data.no_transcripts ? 'No transcripts' : 'Ask failed', 'error');
      box.append(node('p', failure, 'reply-line'));
      status.textContent = failure;
    }
  };
  mode(false);
  return {select};
}
