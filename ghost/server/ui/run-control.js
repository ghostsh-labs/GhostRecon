
const sources = {
  passive: {ct: ["Certificate transparency", "domain"], archive: ["Archive index", "domain"],
    urlscan: ["URLScan.io search", "domain"], "dns-records": ["DNS posture (MX/SPF/DMARC)", "domain"],
    takeover: ["Subdomain takeover (DNS)", "domain"], "cloud-recon": ["Cloud storage & Firebase", "domain"],
    "github-events": ["GitHub events & force-pushes", "organization"],
    "github-actions": ["GitHub Actions CI/CD audit", "organization"],
    "github-search": ["GitHub off-org leak search", "domain"],
    huggingface: ["HuggingFace Hub leaks", "organization"],
    packages: ["npm packages & dep confusion", "domain"],
    vulns: ["CVE / CISA KEV lookup", "domain"],
    bgp: ["Announced prefixes", "asn"], routing: ["IP routing registry", "ip"],
    "github-org": ["GitHub organization", "organization"], dns: ["DNS records", "domain"]},
  active: {probe: ["Full HTTPS & JS bundle probe", "domain", "ip"],
    exposures: ["Exposed files & Shadow AI", "domain", "ip"],
    tls: ["TLS certificate", "domain", "ip"],
    headers: ["HTTPS headers", "domain", "ip"], robots: ["robots.txt", "domain", "ip"],
    sitemap: ["sitemap.xml", "domain", "ip"], security: ["security.txt", "domain", "ip"],
    "well-known": [".well-known/security.txt", "domain", "ip"]}
};

export function bindRun(form, scoped, reload, report) {
  const {mode, source, kind, seed, record, consent} = form.elements;
  function updateKind() {
    kind.replaceChildren(...sources[mode.value][source.value].slice(1).map(value => new Option(value, value)));
    document.querySelector("#record").hidden = source.value !== "dns";
    seed.placeholder = {domain: "example.org", asn: "AS12345", ip: "192.0.2.10", organization: "org-handle"}[kind.value];
  }
  function updateMode() {
    source.replaceChildren(...Object.entries(sources[mode.value]).map(([key, [label]]) => new Option(label, key)));
    document.querySelector("#consent").hidden = mode.value !== "active";
    consent.required = mode.value === "active";
    consent.checked = false;
    updateKind();
  }
  mode.addEventListener("change", updateMode);
  source.addEventListener("change", updateKind);
  updateMode();
  const output = document.querySelector("#run-status");
  const submit = form.querySelector("button");
  let selected = "";
  let generation = 0;
  let timer;
  let previous;
  submit.disabled = true;

  function display(job) {
    const label = sources.passive[job.source]?.[0] || sources.active[job.source]?.[0];
    const running = job.state === "running";
    const elapsed = Math.max(0, Math.floor(((running ? Date.now() : Date.parse(job.finished)) - Date.parse(job.started)) / 1000));
    const title = {running: "Running", completed: "Completed", failed: "Failed"}[job.state];
    output.dataset.state = job.state;
    output.textContent = title ? `${title} | ${label} | ${elapsed}s${job.message ? " | " + job.message : ""}` : "Idle | Ready to run";
    submit.disabled = running;
    submit.textContent = running ? "Running..." : "Run pivot";
    if (job.state === "completed" && previous?.state === "running") reload();
    previous = job;
  }

  async function poll(turn) {
    try {
      const job = await scoped(selected, "runs");
      if (turn === generation) display(job);
    } catch (error) {
      if (turn === generation) {
        submit.disabled = true;
        output.textContent = "Run status unavailable. Reconnecting...";
      }
    } finally {
      if (turn === generation) timer = setTimeout(() => poll(turn), 1500);
    }
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!selected || submit.disabled) return;
    const turn = ++generation;
    clearTimeout(timer);
    submit.disabled = true;
    output.textContent = "Starting...";
    try {
      const job = await scoped(selected, "runs", {mode: mode.value, source: source.value, kind: kind.value,
        seed: seed.value.trim(), record: source.value === "dns" ? record.value : ""});
      if (turn === generation) { report(""); display(job); }
    } catch (error) {
      if (turn === generation) report(error.message, true);
    } finally {
      if (turn === generation) poll(turn);
    }
  });

  return slug => {
    if (slug === selected) return;
    clearTimeout(timer);
    selected = slug;
    previous = undefined;
    const turn = ++generation;
    submit.disabled = true;
    submit.textContent = "Run pivot";
    output.textContent = "Checking run status...";
    if (slug) poll(turn);
  };
}
