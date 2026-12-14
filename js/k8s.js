// Browser client for the same-origin /api/k8s proxy. The proxy holds no
// credentials; each call sends the connection the user entered.

import { mergeResourceSpec } from "./cr.js";

const PLURAL = { RuleSource: "rulesources", RuleData: "ruledata", RuleSet: "rulesets", Engine: "engines" };
const GROUP = "waf.k8s.coraza.io";
const VERSION = "v1alpha1";

export function resourcePath(namespace, kind, name = "") {
  const plural = PLURAL[kind];
  if (!plural) throw new Error(`Unknown resource ${kind}.`);
  const base = `/apis/${GROUP}/${VERSION}/namespaces/${encodeURIComponent(namespace)}/${plural}`;
  return name ? `${base}/${encodeURIComponent(name)}` : base;
}

function messageOf(result, fallback) {
  const body = result?.body;
  if (body && typeof body === "object" && body.message) return String(body.message);
  if (typeof body === "string" && body.trim()) return body.trim();
  if (result?.message) return String(result.message);
  return fallback;
}

export async function kubeRequest(connection, { method = "GET", path, body = undefined } = {}) {
  let response;
  try {
    response = await fetch("/api/k8s", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        server: connection.server,
        token: connection.token || "",
        username: connection.username || "",
        password: connection.password || "",
        cert: connection.cert || "",
        key: connection.key || "",
        ca: connection.ca || "",
        insecure: Boolean(connection.insecure),
        method,
        path,
        body,
      }),
    });
  } catch {
    throw new Error("The browser could not reach the Rule Studio server.");
  }
  if (response.status === 404 || response.status === 405) {
    throw new Error("This page is being served as static files. Start Rule Studio with node server/studio.mjs so it can reach the API server.");
  }
  const payload = await response.json().catch(() => null);
  if (!payload || typeof payload !== "object") throw new Error(`The cluster proxy returned ${response.status}.`);
  if (payload.status === 0) throw new Error(payload.message || "Could not reach the API server.");
  return payload;
}

export async function proxyAvailable() {
  try {
    const response = await fetch("/api/k8s");
    if (!response.ok) return false;
    const body = await response.json().catch(() => null);
    return Boolean(body?.proxy);
  } catch {
    return false;
  }
}

export async function checkApi(connection) {
  const result = await kubeRequest(connection, { path: "/version" });
  if (result.status === 401 || result.status === 403) {
    throw new Error(messageOf(result, "The API server rejected these credentials."));
  }
  if (result.status >= 400) throw new Error(messageOf(result, `The API server returned ${result.status}.`));
  return result.body;
}

async function namesAt(connection, path) {
  const result = await kubeRequest(connection, { path });
  if (result.status >= 400) return [];
  return (result.body?.items || []).map((item) => item.metadata?.name).filter(Boolean).sort((left, right) => left.localeCompare(right));
}

export async function listNamespaces(connection) {
  const namespaces = await namesAt(connection, "/api/v1/namespaces?limit=500");
  if (namespaces.length) return namespaces;
  return namesAt(connection, "/apis/project.openshift.io/v1/projects?limit=500");
}

export async function canWrite(connection, namespace) {
  const result = await kubeRequest(connection, {
    method: "POST",
    path: "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
    body: {
      apiVersion: "authorization.k8s.io/v1",
      kind: "SelfSubjectAccessReview",
      spec: {
        resourceAttributes: {
          namespace,
          verb: "update",
          group: GROUP,
          resource: "rulesources",
        },
      },
    },
  });
  if (result.status >= 400) return true;
  return result.body?.status?.allowed !== false;
}

export async function loadNamespaceItems(connection, namespace) {
  const kinds = ["RuleSource", "RuleData", "RuleSet", "Engine"];
  const items = [];
  for (const kind of kinds) {
    const result = await kubeRequest(connection, { path: resourcePath(namespace, kind) });
    if (result.status === 403) {
      if (kind === "Engine") continue;
      throw new Error(messageOf(result, `You cannot list ${kind} in ${namespace}.`));
    }
    if (result.status === 404 && kind === "Engine") continue;
    if (result.status >= 400) throw new Error(messageOf(result, `Could not list ${kind} in ${namespace}.`));
    for (const item of result.body?.items || []) {
      items.push({ ...item, kind: item.kind || kind });
    }
  }
  return items;
}

async function writeOnce(connection, namespace, item) {
  const path = resourcePath(namespace, item.kind, item.name);
  if (item.deleted) {
    const result = await kubeRequest(connection, { method: "DELETE", path });
    if (result.status === 404) return;
    if (result.status >= 400) throw new Error(messageOf(result, `Could not delete ${item.kind} ${item.name}.`));
    return;
  }
  let missing = false;
  let live = null;
  const current = await kubeRequest(connection, { path });
  if (current.status === 404) missing = true;
  else if (current.status >= 400) throw new Error(messageOf(current, `Could not read ${item.kind} ${item.name}.`));
  else live = current.body;
  const metadata = { name: item.name, namespace };
  if (!missing && live?.metadata?.resourceVersion) metadata.resourceVersion = live.metadata.resourceVersion;
  if (!missing && live?.metadata?.labels) metadata.labels = live.metadata.labels;
  if (!missing && live?.metadata?.annotations) metadata.annotations = live.metadata.annotations;
  const body = {
    apiVersion: `${GROUP}/${VERSION}`,
    kind: item.kind,
    metadata,
    spec: mergeResourceSpec(item.kind, live?.spec, item.spec),
  };
  const saved = await kubeRequest(connection, {
    method: missing ? "POST" : "PUT",
    path: missing ? resourcePath(namespace, item.kind) : path,
    body,
  });
  if (saved.status === 409) {
    const error = new Error("conflict");
    error.conflict = true;
    throw error;
  }
  if (saved.status >= 400) throw new Error(messageOf(saved, `Could not save ${item.kind} ${item.name}.`));
}

export async function saveChanges(connection, namespace, changes) {
  const errors = [];
  for (const item of changes || []) {
    if (!item?.kind || !item?.name) continue;
    let done = false;
    let last = "";
    for (let attempt = 0; attempt < 4 && !done; attempt += 1) {
      try {
        await writeOnce(connection, namespace, item);
        done = true;
      } catch (error) {
        last = error?.message || String(error);
        if (!error?.conflict) break;
      }
    }
    if (!done) errors.push(last || `Could not save ${item.kind} ${item.name}.`);
  }
  if (errors.length) throw new Error(errors.join("\n"));
}
