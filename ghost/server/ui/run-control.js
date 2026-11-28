
const sources = {
  passive: {ct: ["Certificate transparency", "domain"], archive: ["Archive index", "domain"],
    bgp: ["Announced prefixes", "asn"], routing: ["IP routing registry", "ip"],
    "github-org": ["GitHub organization", "organization"]},
  active: {dns: ["DNS", "domain"], tls: ["TLS certificate", "domain", "ip"],
    headers: ["HTTPS headers", "domain", "ip"], robots: ["robots.txt", "domain", "ip"],
    sitemap: ["sitemap.xml", "domain", "ip"], security: ["security.txt", "domain", "ip"],
    "well-known": [".well-known/security.txt", "domain", "ip"]}
};

export function bindRun(form, post, refresh, report) {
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
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const submit = form.querySelector("button");
    submit.disabled = true;
    report("Collecting evidence…");
    try {
      await post("run", {mode: mode.value, source: source.value, kind: kind.value,
        seed: seed.value.trim(), record: source.value === "dns" ? record.value : ""});
      await refresh();
      report("Observation recorded.");
    } catch (error) {
      report(error.message, true);
    } finally {
      submit.disabled = false;
    }
  });
}
