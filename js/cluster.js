// OpenShift console bridge. The plugin reads one namespace and posts the rules here.

export const HOST_SOURCE = "openshift-rules-studio";

const RESOURCES = ["rulesources", "rulesets", "ruledata"];
const WRITE_VERBS = ["create", "update", "patch", "delete"];
const KIND_ORDER = { RuleSource: 0, RuleData: 1, RuleSet: 2 };

export function hostMessageOk(data) {
  return Boolean(data && typeof data === "object" && data.source === HOST_SOURCE);
}

export function accessSummary(reviews) {
  const loading = RESOURCES.some((name) => {
    const review = reviews?.[name];
    if (!review) return true;
    return ["list", ...WRITE_VERBS].some((verb) => review[verb] == null);
  });
  if (loading) return { loading: true, readOnly: false, listDenied: false };
  const listDenied = RESOURCES.every((name) => reviews[name].list === false);
  const canWrite = RESOURCES.some((name) => WRITE_VERBS.some((verb) => reviews[name][verb] === true));
  return { loading: false, listDenied, readOnly: !listDenied && !canWrite };
}

export function describeHostContext(message) {
  if (!message || message.allNamespaces || !message.namespace) {
    return {
      tone: "warning",
      title: "Select a namespace",
      text: "Rule Studio reads Coraza rules only from the namespace selected in the OpenShift console. Choose one namespace. All namespaces is not used.",
    };
  }
  if (message.error) {
    return { tone: "danger", title: "Cannot read rules", text: String(message.error) };
  }
  if (message.readOnly) {
    return {
      tone: "warning",
      title: "Read-only access",
      text: `You have read-only access in namespace ${message.namespace}. Rules are loaded from this namespace only. You can review them here. Changes cannot be saved to the cluster.`,
    };
  }
  return { tone: "", title: "", text: "" };
}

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
  if (item.kind === "RuleSource") {
    return `${header(item)}spec:\n  rules: ${block(item.spec?.rules || "", 4)}`;
  }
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

export function clusterContextAction({ pending = false, error = "", sameBaseline = false, dirty = false, awaitingSave = false, saveMatches = false } = {}) {
  if (pending) return "ignore";
  if (error) return "banner";
  if (awaitingSave) return saveMatches ? "adopt" : "keep";
  if (sameBaseline) return "banner";
  if (dirty) return "keep";
  return "replace";
}

export function savedClusterMatches(items, expected) {
  if (!Array.isArray(expected) || !expected.length) return false;
  return expected.every((want) => {
    const found = (items || []).find((item) => item?.kind === want.kind && (item.metadata?.name || item.name || "") === want.name);
    if (want.deleted) return !found;
    if (!found) return false;
    const spec = want.spec || {};
    if (Object.prototype.hasOwnProperty.call(spec, "rules")) {
      return String(found.spec?.rules ?? "").replace(/\s*$/, "") === String(spec.rules ?? "").replace(/\s*$/, "");
    }
    if (spec.sources) {
      const names = (found.spec?.sources || []).map((item) => item?.name || "");
      const wanted = spec.sources.map((item) => item?.name || "");
      return names.join("\0") === wanted.join("\0");
    }
    if (spec.files) {
      const foundFiles = found.spec?.files || {};
      return Object.entries(spec.files).every(([name, text]) => String(foundFiles[name] ?? "").replace(/\s*$/, "") === String(text ?? "").replace(/\s*$/, ""));
    }
    return false;
  });
}

export function yamlFromClusterItems(items, namespace) {
  const wanted = String(namespace || "");
  const docs = (items || [])
    .filter((item) => item && Object.prototype.hasOwnProperty.call(KIND_ORDER, item.kind))
    .filter((item) => wanted && (item.metadata?.namespace || "") === wanted)
    .sort((left, right) => KIND_ORDER[left.kind] - KIND_ORDER[right.kind] || String(left.metadata?.name).localeCompare(String(right.metadata?.name)));
  return docs.map(emitItem).join("---\n");
}
