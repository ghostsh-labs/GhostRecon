"""Controller-level fixture for server/ui/run-control.js (no database, no server).

Loads run-control.js into a blank Edge page and drives it against an in-page fake
server, so every acknowledgement and refusal is explicit and deterministic.
Usage: python testdata/run_control_fixture.py   (exit 0 = all cases passed)
"""
import json
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

SCRIPT = (Path(__file__).resolve().parent.parent / "ui" / "run-control.js").read_text(encoding="utf-8")

CASES = r"""
const results = [];
function check(name, cond, detail) { results.push({name, ok: !!cond, detail: cond ? '' : JSON.stringify(detail)}); }
const tick = () => new Promise(r => setTimeout(r, 0));

function harness(live) {
  const srv = {next: 100, running: 0, last: 0, err: '', posts: 0, postLog: [], refuse: null};
  const rc = createRunControl({
    post: async id => {
      srv.posts++;
      srv.postLog.push({task: id, runningAtPost: srv.running, lastAtPost: srv.last});
      if (srv.refuse) throw new Error(srv.refuse);
      if (srv.running) throw new Error('Step refused: an iteration is already running for this task.');
      srv.running = ++srv.next;
      return {status: 'running', iteration_id: srv.running};
    },
    onChange: () => {},
  });
  const state = () => {
    const s = {task_status: 'paused', running_iteration_id: srv.running || null,
      last_completed_iteration_id: srv.last || null, last_completed_iteration_error: srv.err};
    if (live !== '__missing') s.live = live;
    return s;
  };
  async function observe(s) { const e = rc.epoch(); await tick(); rc.observe(s || state(), e); await tick(); }
  async function complete(err) { srv.last = srv.running; srv.running = 0; srv.err = err || ''; await observe(); }
  return {srv, rc, state, observe, complete};
}

(async () => {
  // --- Run N fires exactly N POSTs, each only after its own ack ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    check('runN: starts', h.rc.run(5) === true);
    await tick();
    let sequential = true;
    for (let i = 1; i <= 5; i++) {
      if (h.srv.posts !== i) sequential = false;
      await h.observe();              // no completion yet: must not fire again
      if (h.srv.posts !== i) sequential = false;
      await h.complete();
    }
    check('runN: exactly 5 POSTs', h.srv.posts === 5, h.srv.posts);
    check('runN: each POST waited for previous ack', sequential && h.srv.postLog.every(p => p.runningAtPost === 0), h.srv.postLog);
    const v = h.rc.view();
    check('runN: idle after N', !v.busy && v.done === 5 && /Run complete/.test(v.message), v);
  }

  // --- Stale paused state without the iteration ID does not satisfy the ack ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(3); await tick();
    await h.observe({live: false, task_status: 'paused'});                       // stale shape: no iteration fields at all
    await h.observe({live: false, task_status: 'paused', running_iteration_id: h.srv.running, last_completed_iteration_id: 42}); // older completion
    check('stale: paused without matching id is not an ack', h.srv.posts === 1 && h.rc.view().busy && h.rc.view().done === 0, h.rc.view());
    await h.complete();
    check('stale: matching id is the ack', h.srv.posts === 2 && h.rc.view().done === 1, h.rc.view());
  }

  // --- Run 1 re-entry ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    check('run1: first click starts', h.rc.run(1) === true);
    await tick();
    check('run1: second click while in flight refused', h.rc.run(1) === false && h.srv.posts === 1, h.rc.view());
    check('run1: button disabled while in flight', h.rc.view().canRun1 === false);
    await h.complete();
    check('run1: allowed after ack', h.rc.view().canRun1 === true && h.rc.run(1) === true, h.rc.view());
    await tick();
    check('run1: second POST after ack', h.srv.posts === 2, h.srv.posts);
    // a running iteration started elsewhere (other tab / before reload) also blocks Run 1
    const h2 = harness(false); h2.rc.setTask(1); h2.srv.running = 999; await h2.observe();
    check('run1: server-side running iteration blocks', h2.rc.view().canRun1 === false && h2.rc.run(1) === false && h2.srv.posts === 0, h2.rc.view());
  }

  // --- Stop halts after the in-flight iteration ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(Infinity); await tick();
    await h.complete(); await h.complete(); await h.complete();
    check('stop: until-stop kept going', h.srv.posts === 4, h.srv.posts);
    h.rc.stop();
    const mid = h.rc.view();
    check('stop: shows stopping while in flight', mid.stopping && mid.busy && /Stopping — waiting for current iteration/.test(mid.message), mid);
    await h.complete();
    const v = h.rc.view();
    check('stop: no POST after in-flight completes', h.srv.posts === 4 && !v.busy && v.done === 4 && /Stopped after/.test(v.message), v);
  }

  // --- Errors halt the loop, no retry ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(10); await tick();
    await h.complete(); await h.complete('planner engine error');
    const v = h.rc.view();
    check('error: iteration error halts', h.srv.posts === 2 && !v.busy && v.error && /planner engine error/.test(v.message), v);
    await h.observe(); await h.observe();
    check('error: no auto-retry', h.srv.posts === 2, h.srv.posts);
    const h2 = harness(false); h2.rc.setTask(1); await h2.observe();
    h2.srv.refuse = 'Live step refused: no target'; h2.rc.run(3); await tick(); await tick();
    check('error: POST refusal halts', h2.srv.posts === 1 && !h2.rc.view().busy && h2.rc.view().error, h2.rc.view());
  }

  // --- Task switch halts and resets the counter ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(Infinity); await tick(); await h.complete(); await h.complete();
    check('switch: counted before', h.rc.view().total === 2, h.rc.view());
    h.rc.setTask(2);
    const v = h.rc.view();
    check('switch: halted and reset', !v.busy && v.total === 0 && v.done === 0 && v.task === 2, v);
    await h.complete();   // old task's in-flight iteration completes on the server
    check('switch: no POST for old loop', h.srv.posts === 3, h.srv.posts);
  }

  // --- Mode gate: false, true, missing, malformed ---
  for (const [label, live, auto] of [['false', false, true], ['true', true, false], ['missing', '__missing', false],
                                     ['malformed "yes"', 'yes', false], ['malformed null', null, false], ['malformed 1', 1, false]]) {
    const h = harness(live); h.rc.setTask(1); await h.observe();
    const v = h.rc.view();
    check('mode ' + label + ': canAuto=' + auto, v.canAuto === auto && v.canRun1 === true, v);
    check('mode ' + label + ': Run N ' + (auto ? 'allowed' : 'refused'), h.rc.run(3) === auto, h.rc.view());
    if (!auto) {
      check('mode ' + label + ': Run until Stop refused', h.rc.run(Infinity) === false && h.srv.posts === 0, h.rc.view());
      const msg = h.rc.view().message;
      check('mode ' + label + ': note', live === true ? /disabled in live mode/.test(msg) : /Mode unknown/.test(msg), msg);
      check('mode ' + label + ': Run 1 still allowed', h.rc.run(1) === true);
    }
  }

  // --- Mode turns live mid-loop: halt after the in-flight iteration ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(10); await tick();
    h.srv.last = h.srv.running; h.srv.running = 0;
    await h.observe(Object.assign(h.state(), {live: true}));
    check('mode flip: halts', h.srv.posts === 1 && !h.rc.view().busy && h.rc.view().error, h.rc.view());
  }

  // --- N bounds ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    check('bounds: 0 refused', h.rc.run(0) === false);
    check('bounds: 101 refused', h.rc.run(101) === false);
    check('bounds: NaN refused', h.rc.run(NaN) === false && h.srv.posts === 0);
    check('bounds: 100 allowed', h.rc.run(100) === true);
  }

  // --- Lost iteration (server restarted) halts instead of stalling ---
  {
    const h = harness(false); h.rc.setTask(1); await h.observe();
    h.rc.run(5); await tick();
    h.srv.running = 0; h.srv.last = 0;     // new process: no record of the ID
    await h.observe();
    check('lost: halts with message', !h.rc.view().busy && /no longer tracked/.test(h.rc.view().message) && h.srv.posts === 1, h.rc.view());
  }

  window.__results = results;
})();
"""


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.set_content("<!doctype html><title>run-control fixture</title>")
        page.add_script_tag(content=SCRIPT)
        page.add_script_tag(content=CASES)
        page.wait_for_function("window.__results !== undefined", timeout=10000)
        results = page.evaluate("window.__results")
        browser.close()
    failed = [r for r in results if not r["ok"]]
    for r in results:
        print(("PASS " if r["ok"] else "FAIL ") + r["name"] + ("" if r["ok"] else "  " + r["detail"]))
    if errors:
        print("page errors:", json.dumps(errors))
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed or errors else 0)


if __name__ == "__main__":
    main()
