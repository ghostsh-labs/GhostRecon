
import {node} from "./lineage-graph.js";

const statuses = ["unverified", "confirmed_exposure", "remediated", "false_positive"];

export function renderFindings(container, state, post, refresh, report) {
  container.replaceChildren();
  const entries = Object.entries(state.findings);
  if (!entries.length) container.append(node("p", "No exposure findings."));
  for (const [id, finding] of entries) {
    const artifact = state.planner.artifacts[finding.artifact];
    const article = node("article");
    article.className = "finding";
    article.append(node("strong", finding.category.replaceAll("_", " ")));
    const provenance = node("p", [artifact?.confidence, artifact?.source_platform, artifact?.masked_preview].filter(Boolean).join(" · "));
    article.append(provenance);
    if (artifact) {
      const link = node("a", "View linked artifact");
      link.href = "#" + finding.artifact;
      link.addEventListener("click", () => {
        const target = document.getElementById(finding.artifact);
        for (let parent = target; parent; parent = parent.parentElement) {
          if (parent.tagName === "DETAILS") parent.open = true;
        }
      });
      article.append(link);
    }
    const form = node("form");
    const select = node("select");
    select.setAttribute("aria-label", "Exposure status");
    for (const status of statuses) {
      const option = new Option(status.replaceAll("_", " "), status);
      option.disabled = status === "confirmed_exposure" && artifact?.confidence !== "confirmed";
      select.add(option);
    }
    select.value = finding.status;
    const escalation = node("input");
    escalation.type = "checkbox";
    escalation.checked = finding.ir_escalated;
    const label = node("label");
    label.append(escalation, "Escalate to IR");
    const save = node("button", "Save triage");
    function allowEscalation() {
      escalation.disabled = select.value !== "confirmed_exposure";
      if (escalation.disabled) escalation.checked = false;
    }
    select.addEventListener("change", allowEscalation);
    allowEscalation();
    form.append(select, label, save);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      save.disabled = true;
      try {
        await post("triage", {finding: id, status: select.value, escalate: escalation.checked});
        await refresh();
        report("Triage saved.");
      } catch (error) {
        report(error.message, true);
      } finally {
        save.disabled = false;
      }
    });
    article.append(form);
    container.append(article);
  }
}
