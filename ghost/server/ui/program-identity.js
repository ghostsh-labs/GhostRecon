function createProgramIdentity(snapshot, refresh) {
  const el = id => document.getElementById(id);
  function picker(root, optional) {
    root.append(el('program-choice').content.cloneNode(true));
    const field = name => root.querySelector('[name="'+name+'"]');
    const entry = field('entry');
    if (!optional) {
      entry.options[0].textContent = 'Select a program…';
      entry.required = true;
    }
    function changed() {
      const create = entry.value === 'new';
      root.querySelector('[data-create]').hidden = !create;
      root.querySelector('[data-confirm]').hidden = !entry.value;
      for (const name of ['registryName','platform','reference']) field(name).required = create;
      field('verifier').required = Boolean(entry.value);
    }
    entry.onchange = changed;
    function options(rows) {
      const value = entry.value;
      while (entry.options.length > 2) entry.remove(2);
      for (const p of rows) {
        const refs = [p.reference,...p.aliases].join(' · ');
        entry.add(new Option(p.name+' · '+p.platform+' · '+refs,String(p.id)));
      }
      entry.value = value;
      changed();
    }
    function choice() {
      if (!entry.value) return null;
      const result = {verified_by:field('verifier').value.trim(),
        aliases:field('aliases').value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean)};
      if (entry.value === 'new') {
        result.name = field('registryName').value;
        result.platform = field('platform').value;
        result.reference = field('reference').value;
      } else result.id = Number(entry.value);
      return result;
    }
    return {options,choice,changed};
  }
  const intake = picker(el('intake-choice'),true);
  const link = picker(el('link-choice'),false);
  let request = 0;
  async function loadRegistry() {
    const version = ++request;
    try {
      const r = await fetch('/api/programs',{cache:'no-store'});
      if (!r.ok) throw new Error();
      const rows = await r.json();
      if (version !== request) return;
      intake.options(rows); link.options(rows);
      document.querySelectorAll('[data-registry-status]').forEach(node=>node.textContent='');
    } catch {
      if (version !== request) return;
      document.querySelectorAll('[data-registry-status]').forEach(node=>node.textContent='Registry unavailable. Reopen this form to retry.');
    }
  }
  let target = null;
  function close() {
    target = null;
    el('link-form').hidden = true;
    el('link-form').reset();
    link.changed();
  }
  el('link-program').onclick = () => {
    const s = snapshot();
    if (!s) return;
    close();
    target = {task:s.identity.task_id,expected:s.identity.program_id};
    el('link-status').textContent = '';
    el('link-form').hidden = false;
    el('link-form').querySelector('[type=submit]').disabled = false;
    loadRegistry();
  };
  el('link-cancel').onclick = close;
  el('link-form').onsubmit = async event => {
    event.preventDefault();
    const action = target;
    if (!action) return;
    const submit = event.target.querySelector('[type=submit]');
    submit.disabled = true;
    try {
      const r = await fetch('/api/tasks/'+action.task+'/program', {method:'POST',
        headers:{'Content-Type':'application/json'},body:JSON.stringify({...link.choice(),expected_id:action.expected})});
      if (!r.ok) throw new Error((await r.json()).error || 'Could not save program link.');
      loadRegistry();
      if (target === action) {
        close();
        try { await refresh(); } catch { el('sync').textContent = 'Link saved · waiting for refreshed records'; }
      }
    } catch (err) {
      if (target === action) el('link-status').textContent = err.message;
    } finally {
      if (target === action) submit.disabled = false;
    }
  };
  window.addEventListener('hashchange',()=>{if (location.hash==='#intake') loadRegistry();});
  loadRegistry();
  function update(s) {
    const i = s.identity;
    el('identity-warning').hidden = Boolean(i.program_id);
    el('intake-record').textContent = 'Saved intake · '+[s.program,i.intake_platform,s.program_url].filter(Boolean).join(' · ');
    el('registry-record').textContent = i.program_id ? 'Verified · '+[i.name,i.platform,i.reference].join(' · ') : 'No verified registry association.';
    el('link-program').disabled = false;
    el('link-program').textContent = i.program_id ? 'Change verified program' : 'Link verified program';
  }
  function reset() {
    close();
    el('identity-warning').hidden = true;
    el('intake-record').textContent = '';
    el('registry-record').textContent = '';
    el('link-program').disabled = true;
  }
  return {update,reset,intakeChoice:intake.choice,resetIntake:()=>{intake.changed();loadRegistry();}};
}
