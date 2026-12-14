import * as React from "react";
import { NamespaceBar, consoleFetchJSON, isAllNamespacesKey, useActiveNamespace } from "@openshift-console/dynamic-plugin-sdk";
import type { K8sVerb } from "@openshift-console/dynamic-plugin-sdk";

const GROUP = "waf.k8s.coraza.io";
const VERSION = "v1alpha1";
const HOST_SOURCE = "openshift-rules-studio";
const STUDIO_BASE = "/api/plugins/rules-studio";

type StudioWindow = Window & {
  __rulesStudioPending?: ShadowRoot;
  __rulesStudioAttach?: (root: ShadowRoot) => void;
};

function studioWindow() {
  return window as StudioWindow;
}

function useStudio(host: HTMLDivElement | null, enabled: boolean) {
  const loadedHost = React.useRef<HTMLDivElement | null>(null);
  React.useEffect(() => {
    if (!enabled || !host) {
      if (!host) loadedHost.current = null;
      return undefined;
    }
    if (loadedHost.current === host && host.shadowRoot && host.shadowRoot.childNodes.length > 0) return undefined;
    loadedHost.current = host;
    let cancelled = false;
    const shadow = host.shadowRoot || host.attachShadow({ mode: "open" });
    shadow.replaceChildren();
    const load = async () => {
      const response = await fetch(`${STUDIO_BASE}/index.html`, { credentials: "same-origin" });
      if (!response.ok) throw new Error(`Rule Studio assets returned HTTP ${response.status}.`);
      const html = await response.text();
      if (cancelled) return;
      const parsed = new DOMParser().parseFromString(html, "text/html");
      for (const href of [`${STUDIO_BASE}/vendor/patternfly/patternfly.min.css`, `${STUDIO_BASE}/css/studio.css`]) {
        const link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = href;
        shadow.appendChild(link);
      }
      for (const node of Array.from(parsed.body.childNodes)) {
        if (node.nodeName === "SCRIPT") continue;
        shadow.appendChild(document.importNode(node, true));
      }
      const studio = studioWindow();
      studio.__rulesStudioPending = shadow;
      if (studio.__rulesStudioAttach) studio.__rulesStudioAttach(shadow);
      else if (!document.querySelector("script[data-rules-studio]")) {
        const script = document.createElement("script");
        script.type = "module";
        script.dataset.rulesStudio = "true";
        script.src = `${STUDIO_BASE}/js/app.js`;
        document.head.appendChild(script);
      }
    };
    load().catch((error: unknown) => {
      if (cancelled) return;
      shadow.replaceChildren();
      const message = document.createElement("p");
      message.textContent = error instanceof Error ? error.message : "Rule Studio could not be loaded.";
      shadow.appendChild(message);
    });
    return () => {
      cancelled = true;
    };
  }, [enabled, host]);
}
const WRITE_VERBS = ["create", "update", "patch", "delete"] as const;
const VERBS = ["list", ...WRITE_VERBS] as const;
const RESOURCES = [
  { resource: "rulesources", kind: "RuleSource" },
  { resource: "ruledata", kind: "RuleData" },
  { resource: "rulesets", kind: "RuleSet" },
] as const;

const PLURAL: Record<string, string> = { RuleSource: "rulesources", RuleData: "ruledata", RuleSet: "rulesets", Engine: "engines" };

type SaveChange = { kind: string; name: string; spec?: Record<string, unknown> };
type SaveMessage = { namespace?: string; updated?: SaveChange[]; deleted?: SaveChange[] };

function resourceUrl(namespace: string, kind: string, name = "") {
  const plural = PLURAL[kind];
  if (!plural) throw new Error(`Unknown Coraza resource ${kind}.`);
  const base = `/api/kubernetes/apis/${GROUP}/${VERSION}/namespaces/${encodeURIComponent(namespace)}/${plural}`;
  return name ? `${base}/${encodeURIComponent(name)}` : base;
}

type K8sItem = {
  kind?: string;
  metadata?: { name?: string; namespace?: string; resourceVersion?: string; labels?: Record<string, string>; annotations?: Record<string, string> };
  spec?: Record<string, unknown>;
  status?: {
    ready?: boolean | string;
    message?: string;
    failure?: string;
    conditions?: { type?: string; status?: string; message?: string }[];
  };
};

type LoadState = {
  loaded: boolean;
  listDenied: boolean;
  readOnly: boolean;
  error: string;
  items: K8sItem[];
};

const emptyState: LoadState = { loaded: false, listDenied: false, readOnly: false, error: "", items: [] };

function plainItem(value: unknown): K8sItem {
  if (value && typeof value === "object" && "toJSON" in value && typeof (value as { toJSON?: unknown }).toJSON === "function") {
    return (value as { toJSON: () => K8sItem }).toJSON();
  }
  return (value || {}) as K8sItem;
}

function itemsOf(data: unknown, kind: string): K8sItem[] {
  const list = Array.isArray(data)
    ? data
    : data && typeof data === "object" && Array.isArray((data as { items?: unknown[] }).items)
      ? (data as { items: unknown[] }).items
      : [];
  return list.map((item) => {
    const plain = plainItem(item);
    return { ...plain, kind: plain.kind || kind };
  });
}

function sameResources(left: K8sItem[], right: K8sItem[]) {
  const version = (item: K8sItem) => `${item.kind || ""}/${item.metadata?.name || ""}/${item.metadata?.resourceVersion || ""}`;
  if (left.length !== right.length) return false;
  const a = left.map(version).sort();
  const b = right.map(version).sort();
  return a.every((item, index) => item === b[index]);
}

function statusCode(error: unknown) {
  if (!error || typeof error !== "object") return 0;
  const record = error as { code?: unknown; status?: unknown; response?: { status?: unknown }; json?: { code?: unknown } };
  for (const value of [record.code, record.status, record.response?.status, record.json?.code]) {
    if (typeof value === "number") return value;
    if (typeof value === "string" && /^\d+$/.test(value)) return Number(value);
  }
  return 0;
}

function isConflict(error: unknown) {
  if (statusCode(error) === 409) return true;
  return errorText(error).toLowerCase().includes("latest version");
}

async function readLive(namespace: string, kind: string, name: string) {
  try {
    const item = plainItem(await consoleFetchJSON(resourceUrl(namespace, kind, name)));
    item.kind = item.kind || kind;
    item.metadata = item.metadata || { name, namespace };
    return item;
  } catch (error) {
    if (statusCode(error) === 404) return null;
    throw error;
  }
}

// Keep in step with mergeResourceSpec in js/cr.js. A RuleSet save that omits
// data clears it. A RuleData save replaces the file map.
function mergeResourceSpec(kind: string, liveSpec: Record<string, unknown> | undefined, nextSpec: Record<string, unknown> | undefined) {
  const spec: Record<string, unknown> = { ...(liveSpec || {}), ...(nextSpec || {}) };
  if (kind === "RuleSet") {
    if (Array.isArray(nextSpec?.sources)) spec.sources = nextSpec.sources;
    if (nextSpec && Object.prototype.hasOwnProperty.call(nextSpec, "data")) spec.data = nextSpec.data;
    else delete spec.data;
  }
  if (kind === "RuleData" && nextSpec?.files && typeof nextSpec.files === "object") {
    spec.files = { ...(nextSpec.files as Record<string, unknown>) };
  }
  return spec;
}

async function saveResource(namespace: string, item: SaveChange, cached?: K8sItem) {
  let missing = false;
  let fallback = cached;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    let live = fallback;
    if (!missing) {
      try {
        const fetched = await readLive(namespace, item.kind, item.name);
        if (fetched) live = fetched;
        else missing = true;
      } catch (error) {
        if (attempt === 3) throw error;
      }
    }
    const metadata: NonNullable<K8sItem["metadata"]> = { name: item.name, namespace };
    if (!missing && live?.metadata?.resourceVersion) metadata.resourceVersion = live.metadata.resourceVersion;
    if (!missing && live?.metadata?.labels) metadata.labels = live.metadata.labels;
    if (!missing && live?.metadata?.annotations) metadata.annotations = live.metadata.annotations;
    const body = {
      apiVersion: `${GROUP}/${VERSION}`,
      kind: item.kind,
      metadata,
      spec: mergeResourceSpec(item.kind, live?.spec as Record<string, unknown> | undefined, item.spec as Record<string, unknown> | undefined),
    };
    try {
      const saved = plainItem(missing || !live
        ? await consoleFetchJSON.post(resourceUrl(namespace, item.kind), body)
        : await consoleFetchJSON.put(resourceUrl(namespace, item.kind, item.name), body));
      saved.kind = saved.kind || item.kind;
      saved.metadata = saved.metadata || { name: item.name, namespace };
      if (!saved.spec) saved.spec = item.spec;
      return saved;
    } catch (error) {
      if (statusCode(error) === 404 && !missing && attempt < 3) {
        missing = true;
        fallback = undefined;
        continue;
      }
      if (isConflict(error) && attempt < 3) {
        missing = false;
        continue;
      }
      throw error;
    }
  }
  throw new Error(`Could not save ${item.kind} ${item.name} because the cluster kept changing it.`);
}

function errorText(error: unknown) {
  const code = statusCode(error);
  if (code === 401) return "The console session is not signed in. Sign in again and reopen Rule Studio.";
  if (error && typeof error === "object" && "message" in error && (error as { message?: unknown }).message) {
    return String((error as { message: unknown }).message);
  }
  if (typeof error === "string" && error) return error;
  return "The console could not read Coraza rules with the signed-in user's permissions.";
}

async function userCan(namespace: string, resource: string, verb: K8sVerb) {
  const review = await consoleFetchJSON.post("/api/kubernetes/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
    apiVersion: "authorization.k8s.io/v1",
    kind: "SelfSubjectAccessReview",
    spec: { resourceAttributes: { group: GROUP, resource, verb, namespace } },
  }) as { status?: { allowed?: boolean } };
  return review?.status?.allowed === true;
}

async function listAsUser(namespace: string, resource: string, kind: string) {
  const url = `/api/kubernetes/apis/${GROUP}/${VERSION}/namespaces/${encodeURIComponent(namespace)}/${resource}`;
  const body = await consoleFetchJSON(url) as { items?: unknown[] };
  return itemsOf(body, kind);
}

function useSignedInRules(namespace: string, selected: boolean) {
  const [state, setState] = React.useState<LoadState>(emptyState);
  const saveLock = React.useRef(0);
  const stateRef = React.useRef(state);
  stateRef.current = state;
  const applySave = React.useCallback(async (message: SaveMessage) => {
    if (!message || message.namespace !== namespace) return { ok: false, error: "The namespace changed before the rule could be saved." };
    if (stateRef.current.readOnly) return { ok: false, error: `The signed-in user cannot change rules in namespace ${namespace}.` };
    const gate = ++saveLock.current;
    const errors: string[] = [];
    let items = stateRef.current.items.slice();
    const updates = [...(message.updated || [])].sort((left, right) => (left.kind === "RuleSet" ? 1 : 0) - (right.kind === "RuleSet" ? 1 : 0));
    for (const item of updates) {
      const current = items.find((entry) => entry.kind === item.kind && entry.metadata?.name === item.name);
      try {
        const saved = await saveResource(namespace, item, current);
        const index = items.findIndex((entry) => entry.kind === saved.kind && entry.metadata?.name === saved.metadata?.name);
        if (index >= 0) items = items.map((entry, itemIndex) => itemIndex === index ? saved : entry);
        else items = [...items, saved];
      } catch (error) {
        errors.push(errorText(error));
      }
    }
    for (const item of message.deleted || []) {
      try {
        await consoleFetchJSON.delete(resourceUrl(namespace, item.kind, item.name));
        items = items.filter((entry) => !(entry.kind === item.kind && entry.metadata?.name === item.name));
      } catch (error) {
        if (statusCode(error) !== 404) errors.push(errorText(error));
      }
    }
    if (gate !== saveLock.current) return { ok: false, error: "A newer rule change replaced this one." };
    setState((prev) => ({ ...prev, loaded: true, listDenied: false, error: "", items }));
    stateRef.current = { ...stateRef.current, items };
    return { ok: errors.length === 0, error: errors.join(" ") };
  }, [namespace]);
  React.useEffect(() => {
    if (!selected) {
      setState({ ...emptyState, loaded: true });
      return undefined;
    }
    let cancelled = false;
    let generation = 0;
    const load = async () => {
      const request = ++generation;
      const gate = saveLock.current;
      const current = () => !cancelled && request === generation && gate === saveLock.current;
      try {
        const reviews = await Promise.all(RESOURCES.flatMap(({ resource }) => VERBS.map(async (verb) => ({
          resource,
          verb,
          allowed: await userCan(namespace, resource, verb),
        }))));
        if (!current()) return;
        const access = new Map<string, Record<string, boolean>>();
        for (const { resource } of RESOURCES) access.set(resource, {});
        for (const review of reviews) access.get(review.resource)![review.verb] = review.allowed;
        const listDenied = RESOURCES.every(({ resource }) => access.get(resource)?.list === false);
        const canWrite = RESOURCES.some(({ resource }) => WRITE_VERBS.some((verb) => access.get(resource)?.[verb] === true));
        if (listDenied) {
          setState({ loaded: true, listDenied: true, readOnly: false, error: "", items: [] });
          return;
        }
        const lists = await Promise.all(RESOURCES.map(async ({ resource, kind }) => {
          const previous = stateRef.current.items.filter((item) => item.kind === kind);
          if (access.get(resource)?.list !== true) return previous;
          try {
            return await listAsUser(namespace, resource, kind);
          } catch (error) {
            if (statusCode(error) === 403) return previous;
            throw error;
          }
        }));
        if (!current()) return;
        let engines: K8sItem[] = [];
        try {
          if (await userCan(namespace, "engines", "list")) engines = await listAsUser(namespace, "engines", "Engine");
        } catch {
          engines = [];
        }
        if (!current()) return;
        const nextItems = [...lists.flat(), ...engines].filter((item) => (item.metadata?.namespace || "") === namespace);
        setState((prev) => {
          const readOnly = !canWrite;
          if (prev.loaded && !prev.error && prev.readOnly === readOnly && sameResources(prev.items, nextItems)) return prev;
          return { loaded: true, listDenied: false, readOnly, error: "", items: nextItems };
        });
      } catch (error) {
        if (!current()) return;
        setState((prev) => prev.items.length
          ? { ...prev, loaded: true }
          : { loaded: true, listDenied: statusCode(error) === 403, readOnly: false, error: errorText(error), items: [] });
      }
    };
    setState(emptyState);
    load();
    const timer = window.setInterval(load, 15000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [namespace, selected]);
  return { ...state, applySave };
}

function Banner({ tone, title, text }: { tone: "warning" | "danger" | "info"; title: string; text: string }) {
  const background = tone === "danger" ? "#faeae8" : tone === "info" ? "#e7f1fa" : "#fdf7e7";
  const border = tone === "danger" ? "#c9190b" : tone === "info" ? "#06c" : "#f0ab00";
  return (
    <div role="status" style={{ background, borderLeft: `4px solid ${border}`, color: "#151515", margin: "16px 16px 0", padding: "12px 16px" }}>
      <strong style={{ display: "block", marginBottom: 4 }}>{title}</strong>
      <span>{text}</span>
    </div>
  );
}

export default function RulesPage() {
  const [namespace, setActiveNamespace] = useActiveNamespace();
  const selected = Boolean(namespace) && !isAllNamespacesKey(namespace);
  const { loaded, listDenied, readOnly, error, items, applySave } = useSignedInRules(namespace, selected);
  const [studioHost, setStudioHost] = React.useState<HTMLDivElement | null>(null);
  const payload = React.useRef<Record<string, unknown>>({});
  useStudio(studioHost, selected && !listDenied);
  const itemsKey = JSON.stringify(items.map((item) => ({ kind: item.kind, name: item.metadata?.name, resourceVersion: item.metadata?.resourceVersion, spec: item.spec, status: item.status })).sort((left, right) => (left.kind || "").localeCompare(right.kind || "") || (left.name || "").localeCompare(right.name || "")));

  let banner: { tone: "warning" | "danger" | "info"; title: string; text: string } | null = null;
  if (!selected) {
    banner = {
      tone: "warning",
      title: "Select a namespace",
      text: "Rule Studio reads Coraza rules only from one namespace, using the signed-in user's permissions. Choose a project above. All projects is not used.",
    };
  } else if (!loaded) {
    banner = { tone: "info", title: "Loading rules", text: `Reading Coraza rules from namespace ${namespace} as the signed-in user.` };
  } else if (listDenied || error) {
    banner = {
      tone: "danger",
      title: "Cannot read rules",
      text: error || `The signed-in user cannot read Coraza rules in namespace ${namespace}.`,
    };
  } else if (readOnly) {
    banner = {
      tone: "warning",
      title: "Read-only access",
      text: `The signed-in user has read-only access in namespace ${namespace}. Rules are loaded from this namespace only. You can review them here. Changes cannot be saved to the cluster.`,
    };
  }

  payload.current = {
    source: HOST_SOURCE,
    type: "context",
    namespace: selected ? namespace : "",
    allNamespaces: !selected,
    readOnly,
    error: listDenied || error ? (banner?.text || error) : "",
    items,
    pending: selected && !loaded,
  };

  const send = React.useCallback(() => {
    if (payload.current.pending) return;
    window.postMessage(payload.current, window.location.origin);
  }, []);

  React.useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data;
      if (!data || data.source !== HOST_SOURCE) return;
      if (data.type === "ready") send();
      if (data.type === "restore-namespace" && typeof data.namespace === "string" && data.namespace) {
        setActiveNamespace(data.namespace);
      }
      if (data.type === "save") {
        applySave(data).then((result) => {
          window.postMessage({ source: HOST_SOURCE, type: "save-result", namespace: data.namespace, ok: result.ok, error: result.error || "" }, window.location.origin);
        });
      }
    };
    window.addEventListener("message", onMessage);
    send();
    return () => window.removeEventListener("message", onMessage);
  }, [send, setActiveNamespace, applySave, namespace, itemsKey, readOnly, loaded, error, listDenied]);

  const studioVisible = selected && !listDenied;
  return (
    <div style={{ display: "flex", flexDirection: "column", height: "calc(100vh - 76px)", minHeight: "36rem" }}>
      <NamespaceBar onNamespaceChange={setActiveNamespace} />
      {banner && !studioVisible ? <Banner tone={banner.tone} title={banner.title} text={banner.text} /> : null}
      {studioVisible ? (
        <div
          ref={setStudioHost}
          style={{ flex: "1 1 auto", minHeight: "32rem", height: "100%" }}
        />
      ) : null}
    </div>
  );
}
