// Run control: Run 1, Run N and Run until Stop for one selected task.
//
// Each iteration is still one POST /api/tasks/{id}/run = one engine.RunOnce. The loop
// only fires the next POST after the server acknowledges the specific iteration it
// started: /api/state must report last_completed_iteration_id equal to the ID the POST
// returned. task_status ("paused") is never treated as an acknowledgement, because a
// task reads paused both before and after a step.
//
// Mode gate: only "live": false (reasoning-only) permits more than one iteration per
// click. "live": true allows Run 1 only. A missing or malformed "live" field allows
// Run 1 only as well and is never assumed to be reasoning-only.
//
// deps.post(taskId) -> Promise<{iteration_id}>; rejects with Error(message) on refusal.
// deps.onChange(view) is called after every state change.
function createRunControl(deps) {
  const MAX_N = 100;
  let task = 0;           // selected task ID
  let gen = 0;            // bumps on task switch; stale async work checks it
  let mode = 'unknown';   // 'reasoning' | 'live' | 'unknown'
  let serverRunning = null;
  let target = 0;         // iterations requested in this run (Infinity = until Stop)
  let done = 0;           // acknowledged iterations in this run
  let inFlight = 0;       // iteration ID awaiting acknowledgement (0 = none)
  let posting = false;    // POST sent, response not yet received
  let ackEpoch = 0;       // bumps when a POST resolves; state fetched before it is stale for loss detection
  let stopping = false;
  let message = '';
  let error = false;
  let total = 0;          // acknowledged iterations for this task in this page session
  let runMode = 'step';   // 'step' = one RunOnce; 'recon' = a recon sweep (one long POST)

  function modeOf(s) {
    if (!s || typeof s !== 'object' || !('live' in s)) return 'unknown';
    if (s.live === false) return 'reasoning';
    if (s.live === true) return 'live';
    return 'unknown';
  }

  function busy() { return posting || inFlight !== 0; }

  function view() {
    return {
      task, mode, runMode, busy: busy(), stopping, message, error, done, target, total, inFlight,
      serverRunning,
      canRun1: !!task && !busy() && !serverRunning,
      // A recon sweep is one long POST, allowed in every mode (including live), since it
      // is GET-only and never exploits.
      canSweep: !!task && !busy() && !serverRunning,
      canAuto: !!task && !busy() && !serverRunning && mode === 'reasoning',
      canStop: busy() && target > 1 && !stopping,
    };
  }
  function emit() { if (deps.onChange) deps.onChange(view()); }

  function halt(msg, isError) {
    target = 0;
    stopping = false;
    message = msg;
    error = !!isError;
  }

  async function fire() {
    const g = gen;
    posting = true;
    message = progress('Sending step request…');
    emit();
    let res;
    try {
      res = await deps.post(task, runMode);
    } catch (err) {
      if (g !== gen) return;
      posting = false;
      halt('Step not started · ' + (err && err.message ? err.message : String(err)), true);
      emit();
      return;
    }
    if (g !== gen) return;
    posting = false;
    const id = res && Number(res.iteration_id);
    if (!id) {
      halt('Step started but the server returned no iteration ID; loop stopped. Reload to see its progress.', true);
      emit();
      return;
    }
    inFlight = id;
    ackEpoch++;
    message = runMode === 'recon'
      ? 'Recon sweep running… (one click, many rounds — Activity shows progress)'
      : progress(stopping ? 'Stopping — waiting for current iteration.' : 'Iteration ' + id + ' running…');
    emit();
  }

  function progress(text) {
    if (target === Infinity) return text + ' (' + done + ' done · until Stop)';
    if (target > 1) return text + ' (' + done + ' of ' + target + ')';
    return text;
  }

  return {
    MAX_N,
    // Select a task. Halts any loop and resets the per-task counter. An iteration
    // already sent keeps running on the server; this page stops waiting for it.
    setTask(id) {
      gen++;
      task = +id || 0;
      mode = 'unknown';
      serverRunning = null;
      target = 0; done = 0; inFlight = 0; posting = false; stopping = false;
      message = ''; error = false; total = 0; runMode = 'step';
      emit();
    },
    epoch() { return ackEpoch; },
    // Feed every /api/state snapshot here. fetchEpoch is epoch() read before that
    // fetch started, so a response requested before the POST resolved cannot be
    // mistaken for proof that the iteration was lost.
    observe(s, fetchEpoch) {
      mode = modeOf(s);
      serverRunning = s && Number(s.running_iteration_id) || null;
      if (inFlight) {
        const last = s && Number(s.last_completed_iteration_id) || 0;
        if (last === inFlight) {
          const failure = s.last_completed_iteration_error || '';
          inFlight = 0;
          done++; total++;
          if (failure) {
            halt('Iteration ' + last + ' stopped with an error · ' + failure + ' — loop halted, not retried.', true);
          } else if (stopping) {
            halt('Stopped after iteration ' + last + ' (' + done + ' completed).', false);
          } else if (target > 1 && mode !== 'reasoning') {
            halt('Mode is no longer reasoning-only (' + mode + ') — auto-iterate halted after iteration ' + last + '.', true);
          } else if (done < target) {
            emit();
            fire();
            return;
          } else if (runMode === 'recon') {
            halt('Recon sweep finished · see Activity for what it mapped.', false);
          } else {
            halt(target > 1 ? 'Run complete · ' + done + ' iteration(s).' : 'Iteration ' + last + ' complete.', false);
          }
        } else if (fetchEpoch === ackEpoch && s && 'running_iteration_id' in s && serverRunning !== inFlight) {
          // Fetched after our POST resolved, yet our ID is neither running nor the last
          // completed one: the server restarted or another client's run overtook it.
          const lost = inFlight;
          inFlight = 0;
          halt(last > lost
            ? 'Another run on this task finished after iteration ' + lost + '; its result is not tracked here — loop stopped.'
            : 'Iteration ' + lost + ' is no longer tracked by the server (restarted?) — loop stopped.', true);
        }
      }
      emit();
    },
    // n = 1, a number up to MAX_N, or Infinity for Run until Stop. Single-step mode only.
    run(n) {
      if (!task) { message = 'Select or create a task first.'; error = true; emit(); return false; }
      if (busy()) { message = 'An iteration is already in flight — wait for it to finish.'; error = true; emit(); return false; }
      if (serverRunning) { message = 'Iteration ' + serverRunning + ' is already running on the server.'; error = true; emit(); return false; }
      if (n !== Infinity) {
        n = Math.floor(Number(n));
        if (!(n >= 1 && n <= MAX_N)) { message = 'Choose between 1 and ' + MAX_N + ' iterations.'; error = true; emit(); return false; }
      }
      if (n > 1 && mode !== 'reasoning') {
        message = mode === 'live' ? 'Auto-iterate is disabled in live mode — one step at a time.' : 'Mode unknown — auto-iterate unavailable.';
        error = true; emit(); return false;
      }
      runMode = 'step'; target = n; done = 0; stopping = false; error = false;
      fire();
      return true;
    },
    // Start one recon sweep: a single long POST that loops server-side until the frontier
    // is empty or a safety ceiling trips. Allowed in live mode (GET-only, never exploits).
    runSweep() {
      if (!task) { message = 'Select or create a task first.'; error = true; emit(); return false; }
      if (busy()) { message = 'A run is already in flight — wait for it to finish.'; error = true; emit(); return false; }
      if (serverRunning) { message = 'Iteration ' + serverRunning + ' is already running on the server.'; error = true; emit(); return false; }
      runMode = 'recon'; target = 1; done = 0; stopping = false; error = false;
      fire();
      return true;
    },
    stop() {
      if (!busy() || target <= 1) return;
      stopping = true;
      message = progress('Stopping — waiting for current iteration.');
      emit();
    },
    view,
  };
}
if (typeof module !== 'undefined') module.exports = { createRunControl };
