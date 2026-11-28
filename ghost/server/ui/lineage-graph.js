
export function node(tag, text) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  return element;
}

function branch(title, open) {
  const details = node("details");
  details.open = open;
  details.append(node("summary", title));
  return details;
}

export function renderGraph(container, planner) {
  container.replaceChildren();
  const seeds = Object.entries(planner.seeds);
  if (!seeds.length) container.append(node("p", "Run a pivot or import evidence from the CLI."));
  const pivotsBySeed = Object.groupBy(Object.entries(planner.pivots), ([, pivot]) => pivot.seed);
  const artifacts = Object.groupBy(Object.entries(planner.artifacts), ([, artifact]) => artifact.pivot);
  for (const [seedID, seed] of seeds) {
    const entry = branch(seed.kind + " · " + seed.value, true);
    for (const [pivotID, pivot] of pivotsBySeed[seedID] || []) {
      const edge = branch(pivot.source + " · " + pivot.intent, true);
      for (const [artifactID, artifact] of artifacts[pivotID] || []) {
        const leaf = branch(artifact.confidence + " · " + (artifact.secret_type || artifact.source_platform || "correlation"), false);
        leaf.id = artifactID;
        leaf.append(node("pre", JSON.stringify({id: artifactID, ...artifact}, null, 2)));
        edge.append(leaf);
      }
      entry.append(edge);
    }
    container.append(entry);
  }
}
