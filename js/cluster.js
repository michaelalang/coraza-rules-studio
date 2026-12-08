// Cluster objects shared by the standalone client. Engines stay beside the
// workspace: a RuleSet is what an engine runs, and the engine itself is not a rule file.

const KIND_ORDER = { RuleSource: 0, RuleData: 1, RuleSet: 2 };

function yamlScalar(value) {
  const text = String(value ?? "");
  if (text === "" || /[:#{}[\],&*!|>'"%@`]|^\s|\s$/.test(text) || /^(true|false|null|yes|no|on|off)$/i.test(text)) {
    return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  }
  return text;
}

function block(text, indent) {
  const pad = " ".repeat(indent);
  const body = String(text ?? "").replace(/\n$/, "");
  if (!body) return '""\n';
  return `|\n${body.split("\n").map((line) => (line.length ? pad + line : "")).join("\n")}\n`;
}

function header(item) {
  return `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: ${item.kind}
metadata:
  name: ${yamlScalar(item.metadata?.name || "unnamed")}
  namespace: ${yamlScalar(item.metadata?.namespace || "")}
`;
}

function emitItem(item) {
  if (item.kind === "RuleSource") return `${header(item)}spec:\n  rules: ${block(item.spec?.rules || "", 4)}`;
  if (item.kind === "RuleData") {
    const files = item.spec?.files || {};
    const names = Object.keys(files).sort();
    let spec = "spec:\n  files:\n";
    if (!names.length) spec += "    {}\n";
    for (const name of names) spec += `    ${yamlScalar(name)}: ${block(files[name], 6)}`;
    return header(item) + spec;
  }
  if (item.kind === "RuleSet") {
    let spec = "spec:\n  sources:\n";
    for (const source of item.spec?.sources || []) spec += `    - name: ${yamlScalar(source?.name || "")}\n`;
    const data = item.spec?.data || [];
    if (data.length) {
      spec += "  data:\n";
      for (const entry of data) spec += `    - name: ${yamlScalar(entry?.name || "")}\n`;
    }
    return header(item) + spec;
  }
  return "";
}

export function yamlFromClusterItems(items, namespace) {
  const wanted = String(namespace || "");
  const docs = (items || [])
    .filter((item) => item && Object.prototype.hasOwnProperty.call(KIND_ORDER, item.kind))
    .filter((item) => wanted && (item.metadata?.namespace || "") === wanted)
    .sort((left, right) => KIND_ORDER[left.kind] - KIND_ORDER[right.kind] || String(left.metadata?.name).localeCompare(String(right.metadata?.name)));
  return docs.map(emitItem).join("---\n");
}

function readyValue(value) {
  return value === true || value === "True" || value === "true";
}

function uniqueMessages(values) {
  const messages = [];
  for (const value of values) {
    const text = String(value ?? "").trim();
    if (text && !messages.includes(text)) messages.push(text);
  }
  return messages;
}

export function resourceReadiness(status) {
  if (!status || typeof status !== "object") return null;
  const conditions = Array.isArray(status.conditions) ? status.conditions : [];
  const readyCondition = conditions.find((item) => item?.type === "Ready");
  const degraded = conditions.find((item) => item?.type === "Degraded" && readyValue(item.status));
  const progressing = conditions.find((item) => item?.type === "Progressing" && readyValue(item.status));
  if (Object.prototype.hasOwnProperty.call(status, "ready")) {
    if (readyValue(status.ready)) return { ready: true, message: "" };
    return {
      ready: false,
      message: uniqueMessages([status.message, status.failure, readyCondition?.message, degraded?.message]).join("\n") || "This resource is not ready.",
    };
  }
  if (readyValue(readyCondition?.status) && !degraded) return { ready: true, message: "" };
  const failed = Boolean(degraded) || (readyCondition && !readyValue(readyCondition.status) && !progressing);
  if (!failed) return null;
  const extras = conditions
    .filter((item) => item && item.type !== "Ready" && item.type !== "Degraded" && item.type !== "Progressing" && !readyValue(item.status))
    .map((item) => item.message);
  return {
    ready: false,
    message: uniqueMessages([
      readyCondition && !readyValue(readyCondition.status) ? readyCondition.message : "",
      degraded?.message,
      ...extras,
      status.message,
      status.failure,
    ]).join("\n") || "This resource is not ready.",
  };
}

export function engineBindings(items) {
  return (items || [])
    .filter((item) => item?.kind === "Engine" && item.metadata?.name)
    .map((item) => {
      const target = item.spec?.target || {};
      const ruleset = item.spec?.ruleSet?.name || item.spec?.ruleset?.name || "";
      return {
        name: item.metadata.name,
        namespace: item.metadata.namespace || "",
        ruleset,
        targetType: target.type || "Gateway",
        targetName: target.name || "",
        provider: target.provider || "",
        readiness: resourceReadiness(item.status),
      };
    })
    .sort((left, right) => left.name.localeCompare(right.name));
}

export function engineActionText(engine, namespace) {
  if (!engine) return namespace ? `Apply to ${namespace}` : "Apply";
  const gateway = engine.targetName ? `${engine.targetType || "Gateway"} ${engine.targetName}` : engine.name;
  const ruleset = engine.ruleset || "rule set";
  return `Apply ${ruleset} to ${gateway}`;
}

export function readinessMap(items) {
  const map = {};
  for (const item of items || []) {
    if (!item?.kind || !item.metadata?.name) continue;
    if (item.kind !== "RuleSource" && item.kind !== "RuleData" && item.kind !== "RuleSet") continue;
    const readiness = resourceReadiness(item.status);
    if (readiness) map[`${item.kind}/${item.metadata.name}`] = readiness;
  }
  return map;
}

export function clusterNames(items, namespace) {
  const wanted = String(namespace || "");
  return (items || [])
    .filter((item) => item && (item.kind === "RuleSource" || item.kind === "RuleData" || item.kind === "RuleSet"))
    .filter((item) => !wanted || (item.metadata?.namespace || "") === wanted)
    .map((item) => ({ kind: item.kind, name: item.metadata?.name || "" }))
    .filter((item) => item.name);
}
