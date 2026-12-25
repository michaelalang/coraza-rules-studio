import { clusterNames, engineActionText, engineBindings, yamlFromClusterItems } from "./cluster.js";
import { setBundleMode } from "./bundle.js";
import { addDataFile, attachData, blankRuleData, blankSource, classifyClusterEdits, detachData, emitDoc, ensureRuleSet, extractPiece, findDoc, findPiece, injectYaml, insertPiece, mergeFileYaml, movePiece, nextUid, parseWorkspace, phraseBody, phraseFileName, placeInRuleSet, removeSource, serializeWorkspace, slugify, sourceRulesBlank, uniqueSourceName, workspaceDirty } from "./cr.js";
import { canWrite, checkApi, listNamespaces, loadNamespaceItems, proxyAvailable, saveChanges } from "./k8s.js";
import { connectionFromKubeconfig, connectionFromToken, kubeconfigContexts, namespaceFromToken } from "./kube.js";
import { cloneAppliedRules, setEngineLearning, setEngineMode } from "./learning.js";
import { paranoiaCopy, setParanoiaLevel } from "./paranoia.js";
import { wasmPluginYaml } from "./wasm.js";
import { blankRow, builderFromLinks, builderPhasePlan, builderPreview, builderSentence, fieldNames, linksFromBuilder, nameSlots, phasePlan, resolvePhase, rowComplete, BUILDER_EXAMPLES } from "./builder.js";
import { requestFromCurl } from "./curl.js";
import { buildVirtualPatch, fieldJoiner, fieldsOf, fieldsProblem, incidentPreview, incidentSentence, patchStyle, recipeLinks } from "./incident.js";
import { compileSecLang, replayRequest, replaySummary } from "./replay.js";
import { cloneLinks, emptyActions, serializeLinks, splitRules, splitVarTokens, suggestId } from "./seclang.js";
import { describeScores, sentenceFor, titleFor } from "./summary.js";
import { isBaseConfiguration, isStudioRule, sourceMeta } from "./catalog.js";
import { addEngineSetting } from "./settings.js";
import { installSidebarResize } from "./sidebar.js";
import { navHtml, viewHtml } from "./views.js";

const state = {
  ws: null,
  fileName: "",
  fileId: "",
  files: [],
  view: { name: "welcome" },
  filters: {},
  editor: null,
  incident: null,
  builder: null,
  replay: {
    method: "GET",
    path: "/",
    query: "",
    client: "",
    body: "",
    headers: [{ name: "User-Agent", value: "" }],
    result: null,
  },
  query: "",
  rulesetName: "",
  folded: {},
  curlText: "",
  curlError: "",
};

const CLUSTER_KEY = "rule-studio-cluster-v1";
let clusterConnection = null;
let clusterNamespace = "";
let clusterConnected = false;
let clusterReadOnly = false;
let clusterEngines = [];
let clusterEngineName = "";
let clusterFileId = "";
let clusterBaseline = [];
let clusterMode = "token";
let clusterBusy = false;

function clusterFileActive() {
  return Boolean(clusterConnection && clusterFileId && state.fileId === clusterFileId);
}

function currentEngine() {
  if (!clusterFileActive() || !clusterEngines.length) return null;
  return clusterEngines.find((item) => item.name === clusterEngineName) || clusterEngines[0] || null;
}

function adoptEngine(name) {
  if (!name || !clusterFileActive()) return;
  const engine = clusterEngines.find((item) => item.name === name);
  if (!engine) return;
  clusterEngineName = engine.name;
  if (engine.ruleset) state.rulesetName = engine.ruleset;
}

function selectedRuleSet() {
  const docs = state.ws?.docs || [];
  const engine = currentEngine();
  if (engine) {
    if (!engine.ruleset) return null;
    return docs.find((doc) => doc.kind === "RuleSet" && doc.name === engine.ruleset) || null;
  }
  const wanted = state.rulesetName || "";
  if (wanted) {
    const match = docs.find((doc) => doc.kind === "RuleSet" && doc.name === wanted);
    if (match) return match;
  }
  return docs.find((doc) => doc.kind === "RuleSet") || null;
}

function activeRuleSetLists(name) {
  const ruleset = selectedRuleSet();
  if (!ruleset) return false;
  return (ruleset.sources || []).some((source) => source.name === name);
}

function placeInActiveRuleSet(name) {
  const engine = currentEngine();
  const ruleset = selectedRuleSet();
  if (engine && !ruleset) {
    toast(`${engine.name} has no rule set in this namespace.`);
    return null;
  }
  return placeInRuleSet(state.ws, name, { ruleset: ruleset?.name || "" });
}

function rulesetForData() {
  const ruleset = selectedRuleSet();
  if (ruleset) return ruleset;
  if (currentEngine()) return null;
  return ensureRuleSet(state.ws);
}

function savedLocally(message) {
  toast(clusterFileActive() ? `${message} Apply to save it on the cluster.` : `${message} Export to keep it.`);
}

function applyWafMode(mode) {
  const ruleset = selectedRuleSet();
  if (!ruleset) {
    const engine = currentEngine();
    toast(engine ? `${engine.name} has no rule set in this namespace.` : "Open a rule set before changing the WAF mode.");
    return;
  }
  const result = setEngineMode(state.ws, ruleset, mode);
  if (!result.updated.length && !result.deleted.length) {
    if (!(ruleset.sources || []).length) toast("This rule set has no rule source to store the WAF mode.");
    return;
  }
  if (state.editor && result.updated.some((doc) => doc.id === state.editor.docId)) state.editor = null;
  persist();
  const label = mode === "On" ? "Enforce" : mode === "DetectionOnly" ? "Watch" : "Off";
  savedLocally(`WAF mode is ${label}.`);
  render();
}

function applyParanoia(level) {
  const ruleset = selectedRuleSet();
  if (!ruleset) {
    const engine = currentEngine();
    toast(engine ? `${engine.name} has no rule set in this namespace.` : "Open a rule set before changing the paranoia level.");
    return;
  }
  if (!(ruleset.sources || []).length) {
    toast("This rule set has no rule source to store the paranoia level.");
    return;
  }
  const docs = setParanoiaLevel(state.ws, ruleset, level);
  if (!docs.length) return;
  if (state.editor && docs.some((doc) => doc.id === state.editor.docId)) state.editor = null;
  persist();
  savedLocally(`Paranoia level is ${level}. Rules through that level can block.`);
  render();
}

function leaveTo(view) {
  if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return false;
  if (!leaveIncident()) return false;
  if (!leaveBuilder()) return false;
  state.editor = null;
  state.query = "";
  const search = document.getElementById("search");
  if (search) search.value = "";
  state.view = view;
  return true;
}

function savePhraseList() {
  const title = document.getElementById("data-name")?.value.trim() || "";
  const fileName = phraseFileName(document.getElementById("data-file")?.value);
  const body = phraseBody(document.getElementById("data-phrases")?.value);
  if (!title) {
    toast("Name the phrase list.");
    return;
  }
  if (!fileName) {
    toast("Name the file, for example blocked-words.data.");
    return;
  }
  if (!body) {
    toast("Add at least one phrase. One phrase per line.");
    return;
  }
  const name = uniqueSourceName(state.ws, title);
  const doc = blankRuleData(state.ws, name);
  const ruleset = rulesetForData();
  if (ruleset?.namespace) doc.namespace = ruleset.namespace;
  const file = addDataFile(state.ws, doc, fileName, body);
  const attached = ruleset ? attachData(ruleset, name) : false;
  state.view = { name: "data", docId: doc.id, fileUid: file.uid };
  persist();
  const where = attached ? ` and added it to ${ruleset.name}` : "";
  const held = !ruleset && currentEngine() ? ` ${currentEngine().name} has no rule set in this namespace, so it is not loaded yet.` : "";
  savedLocally(`Saved phrase list ${name}${where}.${held}`);
  render();
}

function addPhraseFile(docId) {
  const doc = findDoc(state.ws, docId);
  if (!doc || doc.kind !== "RuleData") return;
  const fileName = phraseFileName(document.getElementById("data-new-file")?.value);
  const body = phraseBody(document.getElementById("data-new-phrases")?.value);
  if (!fileName) {
    toast("Name the file, for example blocked-words.data.");
    return;
  }
  if (doc.files.some((file) => file.name === fileName)) {
    toast(`${fileName} is already in this phrase list.`);
    return;
  }
  if (!body) {
    toast("Add at least one phrase. One phrase per line.");
    return;
  }
  const file = addDataFile(state.ws, doc, fileName, body);
  state.view = { name: "data", docId: doc.id, fileUid: file.uid };
  persist();
  savedLocally(`Added ${fileName} to ${doc.name}.`);
  render();
}

function togglePhraseList(name) {
  const ruleset = rulesetForData();
  if (!ruleset) {
    const engine = currentEngine();
    toast(engine ? `${engine.name} has no rule set in this namespace.` : "Open a rule set before adding phrase lists.");
    return;
  }
  const listed = (ruleset.data || []).some((item) => item.name === name);
  if (listed) detachData(ruleset, name);
  else attachData(ruleset, name);
  persist();
  savedLocally(listed ? `Removed ${name} from ${ruleset.name}.` : `Added ${name} to ${ruleset.name}.`);
  render();
}

function switchBundle(docId, mode) {
  const doc = findDoc(state.ws, docId);
  if (!doc || doc.kind !== "RuleSource") return;
  const title = sourceMeta(doc.name).title;
  if (state.editor?.docId === doc.id && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return;
  const ask = mode === "block"
    ? `Block every scoring rule in ${title}?\n\nA match denies the request with status 403. Setup and scaffolding rules stay as they are. You can switch these rules back to scoring.`
    : `Score every blocking rule in ${title}?\n\nA match adds to the anomaly score again. The request is blocked when that score is high enough.`;
  if (!confirm(ask)) return;
  const changed = setBundleMode(doc, mode);
  if (!changed) {
    toast(mode === "block" ? "These rules are already blocking." : "These rules are already scoring.");
    return;
  }
  if (state.editor?.docId === doc.id) state.editor = null;
  persist();
  savedLocally(mode === "block" ? `Blocked ${changed} scoring rules in ${title}.` : `Switched ${changed} rules in ${title} back to scoring.`);
  render();
}

const STORE = "rule-studio-v1";
const THEME_KEY = "rule-studio-theme";
let toastTimer = 0;
let persistTimer = 0;

function systemTheme() {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyTheme(theme) {
  const dark = theme === "dark";
  document.documentElement.classList.toggle("pf-v6-theme-dark", dark);
  const button = document.getElementById("theme-toggle");
  if (!button) return;
  const label = dark ? "Switch to light mode" : "Switch to dark mode";
  button.setAttribute("aria-pressed", dark ? "true" : "false");
  button.setAttribute("aria-label", label);
  button.title = label;
}

function toast(message) {
  const node = document.getElementById("toast");
  document.getElementById("toast-text").textContent = message;
  node.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove("show"), 3200);
}

function clearToast() {
  clearTimeout(toastTimer);
  document.getElementById("toast")?.classList.remove("show");
}

function persist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    rememberCurrent();
    if (!state.files.length) {
      localStorage.removeItem(STORE);
      return;
    }
    try {
      localStorage.setItem(STORE, JSON.stringify({
        fileId: state.fileId,
        files: state.files.map((file) => ({ id: file.id, name: file.name, yaml: file.yaml, view: file.view })),
      }));
    } catch {
      toast("These files are too large to keep in the browser. Export each one before closing the tab.");
    }
  }, 350);
}

function captureDrafts() {
  if (state.editor) {
    state.editor.folded = state.folded;
    const tag = document.getElementById("tag-input");
    if (tag) state.editor.pendingTag = tag.value;
    if (document.querySelector("[data-custom-score]")) {
      const scores = {};
      document.querySelectorAll("[data-custom-score]").forEach((el) => {
        scores[el.dataset.link || "0"] = el.value;
      });
      state.editor.pendingScores = scores;
    }
  }
  if (state.builder) {
    const tag = document.getElementById("builder-tag-input");
    if (tag) state.builder.pendingTag = tag.value;
  }
}

function render() {
  captureDrafts();
  captureSeclang();
  captureException();
  captureData();
  state.clusterEngines = clusterFileActive() ? clusterEngines : [];
  state.clusterEngine = currentEngine();
  state.clusterConnected = clusterConnected;
  state.clusterNamespace = clusterNamespace;
  state.clusterServer = clusterConnection?.server || "";
  state.clusterReadOnly = clusterReadOnly;
  if (state.editor) state.editor.folded = state.folded;
  alignEditorPhase();
  state.mergeEntries = mergeEntries();
  state.rulesetName = selectedRuleSet()?.name || "";
  document.getElementById("nav").innerHTML = navHtml(state);
  document.getElementById("main").innerHTML = viewHtml(state);
  const exp = document.getElementById("export-btn");
  exp.classList.toggle("is-dirty", workspaceDirty(state.ws));
  exp.textContent = workspaceDirty(state.ws) ? "Export changes" : "Export";
  renderFileSwitcher();
  renderClusterChrome();
  if (state.view.name === "incident" && !state.query) refreshIncident();
  if (state.view.name === "builder" && !state.query) refreshBuilder();
  if (state.view.name === "editor" && !state.query) refreshEditor();
}

function nextFileId() {
  return `file-${Date.now().toString(36)}-${state.files.length + 1}`;
}

function fileLabel(file) {
  const same = state.files.filter((item) => item.name === file.name);
  if (same.length < 2) return file.name;
  return `${file.name} (${same.indexOf(file) + 1})`;
}

function workspaceFromYaml(yaml) {
  if (!yaml || !yaml.trim()) return { original: "", docs: [], nextId: 1 };
  return parseWorkspace(yaml);
}

function rememberedView() {
  const view = state.view || { name: "overview" };
  if (["overview", "source", "data", "order"].includes(view.name)) return { ...view };
  if (state.editor?.docId) return { name: "source", docId: state.editor.docId };
  if (state.builder?.docId) return { name: "source", docId: state.builder.docId };
  return { name: "overview" };
}

function rememberCurrent() {
  if (!state.ws || !state.fileId) return;
  const slot = state.files.find((file) => file.id === state.fileId);
  if (!slot) return;
  slot.name = state.fileName || slot.name;
  slot.yaml = serializeWorkspace(state.ws);
  slot.view = rememberedView();
}

function applyFile(slot) {
  state.ws = workspaceFromYaml(slot.yaml);
  state.fileName = slot.name;
  state.fileId = slot.id;
  const view = slot.view || { name: "overview" };
  const docOk = !view.docId || state.ws.docs.some((doc) => doc.id === view.docId);
  state.view = docOk && ["overview", "source", "data", "order"].includes(view.name) ? view : { name: "overview" };
  state.editor = null;
  state.builder = null;
  state.incident = null;
  state.filters = {};
  state.query = "";
  state.rulesetName = "";
  const search = document.getElementById("search");
  if (search) search.value = "";
}

function activateFile(slot) {
  applyFile(slot);
  render();
  persist();
}

function renderFileSwitcher() {
  const switcher = document.getElementById("file-switcher");
  const menu = document.getElementById("file-menu");
  const fileName = document.getElementById("file-name");
  const fileCount = document.getElementById("file-count");
  if (!switcher || !menu) return;
  if (!state.files.length) {
    switcher.hidden = true;
    menu.hidden = true;
    return;
  }
  const current = state.files.find((file) => file.id === state.fileId) || state.files[0];
  switcher.hidden = false;
  fileName.textContent = fileLabel(current);
  fileCount.hidden = state.files.length < 2;
  fileCount.textContent = String(state.files.length);
  document.getElementById("file-switcher-toggle")?.setAttribute("aria-label", `Open files, ${fileLabel(current)} selected`);
  menu.hidden = true;
  const escHtml = (value) => String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  menu.innerHTML = state.files.map((file) => {
    const label = escHtml(fileLabel(file));
    const currentClass = file.id === state.fileId ? " is-current" : "";
    return `<div class="studio-file-row${currentClass}" role="none">
      <button class="pf-v6-c-button pf-m-plain" type="button" role="menuitem" data-action="switch-file" data-file="${file.id}">${label}</button>
      <button class="pf-v6-c-button pf-m-plain" type="button" data-action="close-file" data-file="${file.id}" aria-label="Close ${label}">×</button>
    </div>`;
  }).join("") + (state.files.length > 1 ? `<button class="pf-v6-c-button pf-m-link" type="button" data-action="merge-files">Merge into one rule set</button>` : "");
}

function mergeEntries() {
  return state.files.map((file) => ({
    name: fileLabel(file),
    yaml: file.id === state.fileId && state.ws ? serializeWorkspace(state.ws) : file.yaml || "",
    prefer: file.id === state.fileId,
  }));
}

function closeFileMenu() {
  const menu = document.getElementById("file-menu");
  const toggle = document.getElementById("file-switcher-toggle");
  if (menu) menu.hidden = true;
  toggle?.setAttribute("aria-expanded", "false");
}

function toggleFileMenu() {
  const menu = document.getElementById("file-menu");
  const toggle = document.getElementById("file-switcher-toggle");
  if (!menu || !toggle) return;
  const open = menu.hidden;
  if (!open) {
    closeFileMenu();
    return;
  }
  const rect = toggle.getBoundingClientRect();
  menu.style.top = `${Math.round(rect.bottom + 4)}px`;
  menu.style.left = `${Math.round(rect.left)}px`;
  menu.hidden = false;
  toggle.setAttribute("aria-expanded", "true");
}

function canLeaveFile() {
  if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return false;
  if (!leaveIncident()) return false;
  if (!leaveBuilder()) return false;
  state.editor = null;
  return true;
}

function ensureWorkspace() {
  if (state.ws) return;
  state.ws = { original: "", docs: [], nextId: 1 };
  state.fileName = "custom-rules.yaml";
  const slot = { id: nextFileId(), name: state.fileName, yaml: "", view: { name: "overview" } };
  state.files.push(slot);
  state.fileId = slot.id;
}

function loadText(text, name) {
  clearToast();
  rememberCurrent();
  const slot = { id: nextFileId(), name: name || "workspace.yaml", yaml: text, view: { name: "overview" } };
  state.files.push(slot);
  activateFile(slot);
  toast(`Opened ${slot.name}.`);
}

function loadTexts(items) {
  const files = (items || []).filter((item) => item && item.text != null);
  if (!files.length) return;
  clearToast();
  rememberCurrent();
  let last = null;
  for (const item of files) {
    last = { id: nextFileId(), name: item.name || "workspace.yaml", yaml: item.text, view: { name: "overview" } };
    state.files.push(last);
  }
  activateFile(last);
  toast(files.length > 1 ? `Opened ${files.length} files. Rule set order can merge them into one rule set.` : `Opened ${last.name}.`);
}

function switchToFile(id) {
  closeFileMenu();
  if (id === state.fileId) return;
  const slot = state.files.find((file) => file.id === id);
  if (!slot) return;
  const view = rememberedView();
  if (!canLeaveFile()) return;
  state.editor = null;
  const current = state.files.find((file) => file.id === state.fileId);
  if (current && state.ws) {
    current.name = state.fileName || current.name;
    current.yaml = serializeWorkspace(state.ws);
    current.view = view;
  }
  activateFile(slot);
  toast(`Switched to ${fileLabel(slot)}.`);
}

function closeOpenFile(id) {
  closeFileMenu();
  const index = state.files.findIndex((file) => file.id === id);
  if (index < 0) return;
  const file = state.files[index];
  if (id === state.fileId && !canLeaveFile()) return;
  if (!confirm(`Close ${fileLabel(file)}? This removes it from the list in this browser.`)) return;
  if (id === state.fileId) state.editor = null;
  state.files.splice(index, 1);
  if (id === clusterFileId) clusterFileId = "";
  if (state.fileId !== id) {
    render();
    persist();
    return;
  }
  const next = state.files[index] || state.files[index - 1];
  if (!next) {
    state.ws = null;
    state.fileId = "";
    state.fileName = "";
    state.view = { name: "welcome" };
    state.builder = null;
    state.incident = null;
    render();
    persist();
    return;
  }
  activateFile(next);
}

async function loadExample(file) {
  toast("Reading rules…");
  const response = await fetch(`/examples/${file}`);
  if (!response.ok) {
    toast("Could not read the example. Start Rule Studio with make rules-studio.");
    return;
  }
  loadText(await response.text(), file);
  toast(file === "rules.yaml" ? "Opened the OWASP CRS example." : "Opened the header limits example.");
}

function deleteOwned(doc, piece) {
  const tags = piece.links?.[0]?.actions?.tags || [];
  const virtual = tags.includes("virtual-patch") || doc.name.startsWith("virtual-patch-");
  const label = virtual ? "virtual patch" : isStudioRule(doc.name, tags) ? "custom rule" : "rule";
  const title = titleFor(piece);
  if (!confirm(`Delete this ${label}?\n\n${title}\n\nIt will be removed from the export.`)) return;
  doc.pieces = doc.pieces.filter((item) => item.uid !== piece.uid);
  doc.dirty = true;
  if (sourceRulesBlank(doc)) removeSource(state.ws, doc);
  if (state.builder?.uid === piece.uid) state.builder = null;
  if (state.editor?.uid === piece.uid) state.editor = null;
  persist();
  const stillThere = state.ws.docs.some((item) => item.id === doc.id);
  if (!stillThere) state.view = { name: "overview" };
  else if (state.view.name === "builder" || state.view.name === "editor") state.view = { name: "source", docId: doc.id };
  toast(`Deleted the ${label}. Export to apply the change.`);
  render();
}

function showSource(docId) {
  state.editor = null;
  state.query = "";
  document.getElementById("search").value = "";
  state.view = { name: "source", docId };
  render();
}

function docForUid(uid) {
  for (const doc of state.ws?.docs || []) {
    if (doc.pieces?.some((piece) => piece.uid === uid)) return doc;
  }
  return null;
}

function builderSnapshot(form) {
  return JSON.stringify({
    message: form.message,
    outcome: form.outcome,
    status: form.status,
    ruleId: form.ruleId,
    version: form.version || "custom/1",
    tags: Array.isArray(form.tags) ? form.tags : null,
    rows: form.rows,
  });
}

function openBuilder({ docId = "", uid = null, isNew = true, existing = null } = {}) {
  ensureWorkspace();
  const base = existing || {
    message: "",
    outcome: "deny",
    status: "403",
    ruleId: "",
    version: "custom/1",
    rows: [blankRow()],
  };
  if (!base.version) base.version = "custom/1";
  state.builder = {
    ...base,
    rows: base.rows.map((row) => ({ ...row })),
    tags: Array.isArray(base.tags) ? [...base.tags] : undefined,
    pendingTag: "",
    docId,
    uid,
    isNew,
    error: "",
    baseline: "",
  };
  state.builder.baseline = builderSnapshot(state.builder);
  state.editor = null;
  state.incident = null;
  state.query = "";
  document.getElementById("search").value = "";
  state.view = { name: "builder" };
  render();
}

function refreshBuilder() {
  const form = state.builder;
  if (!form) return;
  const sentence = document.getElementById("builder-sentence");
  if (sentence) sentence.textContent = builderSentence(form);
  const preview = builderPreview(form);
  const pre = document.getElementById("builder-preview");
  if (pre) {
    pre.textContent = preview.text || "The rule appears here when each condition has a value.";
    pre.classList.toggle("is-placeholder", !preview.ready);
  }
  const phase = document.getElementById("builder-phase");
  if (phase) phase.textContent = preview.phase || "";
  const err = document.getElementById("builder-error");
  if (err) {
    err.hidden = !form.error;
    err.textContent = form.error || "";
  }
}

function openPiece(doc, piece) {
  if (piece.links[0].kind === "exception") {
    openExceptions(doc, [piece]);
    return;
  }
  const simple = builderFromLinks(piece.links);
  if (simple) {
    openBuilder({ docId: doc.id, uid: piece.uid, isNew: false, existing: simple });
    return;
  }
  state.query = "";
  document.getElementById("search").value = "";
  state.editor = {
    mode: "rule",
    docId: doc.id,
    uid: piece.uid,
    isNew: false,
    links: cloneLinks(piece.links),
    baseline: JSON.stringify(piece.links),
    settleBaseline: true,
    originalText: piece.dirty ? piece.generated : piece.text,
    structuredDirty: false,
    seclang: false,
    seclangText: "",
    seclangDirty: false,
    error: "",
  };
  state.view = { name: "editor" };
  render();
}

function openExceptions(doc, pieces) {
  const link = pieces[0].links[0];
  const ids = pieces.map((piece) => piece.links[0].exception.id);
  state.editor = {
    mode: "exceptions",
    docId: doc.id,
    uids: pieces.map((piece) => piece.uid),
    directive: link.directive,
    target: link.exception.target,
    ids: [...ids],
    baselineTarget: link.exception.target,
    baselineIds: [...ids],
    error: "",
  };
  state.view = { name: "editor" };
  state.query = "";
  document.getElementById("search").value = "";
  render();
}

function freshIncident() {
  return {
    identifier: "",
    summary: "",
    places: { url: true, path: false, args: true, headers: false, cookies: false, body: false, files: false },
    headerName: "",
    approach: "value",
    fields: [{ kind: "header", name: "", compare: "equals", value: "" }],
    mode: "phrases",
    phrases: [""],
    regex: "",
    ignoreCase: true,
    pathPrefix: "",
    method: "",
    outcome: "deny",
    error: "",
  };
}

function splitTagValues(raw) {
  return String(raw ?? "").split(",").map((item) => item.trim()).filter(Boolean);
}

function pushTags(tags, raw) {
  let added = false;
  for (const value of splitTagValues(raw)) {
    if (tags.includes(value)) continue;
    tags.push(value);
    added = true;
  }
  return added;
}

function materializeBuilderTags(form) {
  if (Array.isArray(form.tags)) return form.tags;
  const pending = form.pendingTag;
  form.pendingTag = "";
  const built = linksFromBuilder(form, form.ruleId || "1000001");
  form.pendingTag = pending;
  form.tags = built.ok ? [...(built.links[0].actions.tags || [])] : ["custom"];
  return form.tags;
}

function commitEditorTag() {
  const input = document.getElementById("tag-input");
  const tags = state.editor?.links?.[0]?.actions?.tags;
  if (!input || !Array.isArray(tags)) return false;
  const added = pushTags(tags, input.value);
  if (String(input.value || "").trim()) input.value = "";
  state.editor.pendingTag = "";
  if (added) state.editor.structuredDirty = true;
  return added;
}

function commitPendingScores() {
  const ed = state.editor;
  if (!ed?.links) return;
  const before = JSON.stringify(ed.links);
  document.querySelectorAll("#main [data-setvar]").forEach((el) => {
    const link = ed.links[Number(el.dataset.link || 0)];
    const index = Number(el.dataset.setvar);
    if (!link?.actions?.setvars || index < 0 || index >= link.actions.setvars.length) return;
    link.actions.setvars[index] = el.value.trim();
  });
  for (const link of ed.links) {
    if (link.actions?.setvars) link.actions.setvars = link.actions.setvars.filter((item) => item !== "");
  }
  document.querySelectorAll("#main [data-custom-score]").forEach((el) => {
    const value = el.value.trim();
    if (!value.includes("=")) return;
    const link = ed.links[Number(el.dataset.link || 0)];
    if (!link?.actions) return;
    link.actions.setvars.push(value);
    el.value = "";
  });
  ed.pendingScores = {};
  if (JSON.stringify(ed.links) !== before) {
    ed.structuredDirty = true;
    ed.error = "";
  }
}

function commitBuilderTag() {
  const input = document.getElementById("builder-tag-input");
  const form = state.builder;
  if (!input || !form) return false;
  const raw = input.value;
  if (!splitTagValues(raw).length) {
    form.pendingTag = "";
    return false;
  }
  const tags = materializeBuilderTags(form);
  const added = pushTags(tags, raw);
  input.value = "";
  form.pendingTag = "";
  return added;
}

function linksForPreview(ed) {
  const pending = splitTagValues(document.getElementById("tag-input")?.value);
  const tags = ed.links?.[0]?.actions?.tags;
  if (!pending.length || !Array.isArray(tags) || pending.every((tag) => tags.includes(tag))) return ed.links;
  const links = cloneLinks(ed.links);
  for (const tag of pending) {
    if (!links[0].actions.tags.includes(tag)) links[0].actions.tags.push(tag);
  }
  return links;
}

function previewText(ed) {
  if (ed.seclangDirty) return ed.seclangText;
  const links = linksForPreview(ed);
  if (links === ed.links && !ed.structuredDirty && ed.originalText) return ed.originalText;
  try {
    return serializeLinks(links);
  } catch {
    return ed.originalText || "";
  }
}

function refreshEditor() {
  const ed = state.editor;
  if (!ed || ed.mode === "exceptions") return;
  const sentence = document.getElementById("live-sentence");
  if (sentence) sentence.textContent = sentenceFor(ed.links[0], ed.links);
  const notes = document.getElementById("score-notes");
  if (notes) notes.textContent = describeScores(ed.links[0].actions?.setvars || []).join(" ");
  const pre = document.getElementById("seclang-preview");
  if (pre) pre.textContent = previewText(ed);
  const err = document.getElementById("editor-error");
  if (err) {
    err.hidden = !ed.error;
    err.textContent = ed.error || "";
  }
  const warn = document.getElementById("id-warning");
  const id = ed.links[0].actions?.id;
  if (warn) {
    if (!id) warn.textContent = "";
    else {
      const owners = [];
      for (const doc of state.ws.docs) {
        for (const piece of doc.pieces || []) {
          if (piece.uid === ed.uid) continue;
          if (piece.links?.some((link) => link.actions?.id === id)) owners.push(sourceName(doc));
        }
      }
      warn.textContent = owners.length ? `Rule ${id} is already used in ${[...new Set(owners)].slice(0, 3).join(", ")}.` : "";
    }
  }
  const phaseSelect = document.querySelector('select[data-bind="phase"][data-link="0"]');
  const phase = ed.links[0]?.actions?.phase || "";
  if (phaseSelect && phase && [...phaseSelect.options].some((option) => option.value === phase)) phaseSelect.value = phase;
  const tokens = splitVarTokens(ed.links[0].variablesRaw || "");
  const exact = new Set(tokens);
  document.querySelectorAll("[data-token]").forEach((button) => {
    const token = button.dataset.token;
    const related = tokens.some((item) => item !== token && item.replace(/^[&!]+/, "") === token);
    const on = exact.has(token);
    button.classList.toggle("pf-m-blue", on);
    button.classList.toggle("pf-m-outline", !on);
    button.classList.toggle("studio-related", related && !on);
  });
}

function sourceName(doc) {
  return doc.name;
}

function refreshIncident() {
  const form = state.incident;
  if (!form) return;
  const preview = incidentPreview(form);
  const pre = document.getElementById("incident-preview");
  if (pre) {
    pre.textContent = preview.text || "The rule appears here after you name the header and enter the value.";
    pre.classList.toggle("is-placeholder", !preview.ready);
  }
  const phase = document.getElementById("incident-phase");
  if (phase) phase.textContent = preview.phase;
  const sentence = document.getElementById("incident-sentence");
  if (sentence) sentence.textContent = incidentSentence(form);
  const joiners = document.querySelectorAll("#main .studio-and");
  joiners.forEach((node, index) => {
    node.textContent = fieldJoiner(form.fields[index], form.fields[index + 1]);
  });
}

function normalizedIncident(form) {
  const places = Object.entries(form.places).filter(([, on]) => on).map(([name]) => name);
  return { ...form, places };
}

function captureSeclang() {
  const box = document.getElementById("seclang-input");
  if (!box || !state.editor) return;
  if (box.value !== state.editor.seclangText) {
    state.editor.seclangText = box.value;
    state.editor.seclangDirty = true;
  }
}

function captureException() {
  if (state.editor?.mode !== "exceptions") return;
  const target = document.getElementById("ex-target");
  const ids = document.getElementById("ex-ids");
  if (target) state.editor.target = target.value.trim();
  if (ids) state.editor.ids = ids.value.split("\n").map((line) => line.trim()).filter(Boolean);
}

function captureData() {
  const box = document.getElementById("data-text");
  if (!box || !state.ws) return;
  const doc = findDoc(state.ws, box.dataset.doc);
  const file = doc?.files.find((item) => item.uid === box.dataset.file);
  if (!file) return;
  const current = file.dirty ? file.generated : file.text;
  const next = box.value.endsWith("\n") || box.value === "" ? box.value : `${box.value}\n`;
  if (next !== current) {
    file.generated = next;
    file.dirty = true;
    doc.dirty = true;
  }
}

function linkAt(el) {
  return state.editor.links[Number(el.dataset.link || 0)];
}

function assignBind(link, key, el) {
  if (!link || !state.editor?.links) return;
  const before = JSON.stringify(state.editor.links);
  const value = el.type === "checkbox" ? el.checked : el.value;
  if (!link.actions) link.actions = emptyActions();
  const actions = link.actions;
  switch (key) {
    case "msg": actions.msg = value; break;
    case "variables":
      link.variablesRaw = value;
      break;
    case "arg":
      if (!link.operator) link.operator = { negated: false, name: "rx", arg: "" };
      link.operator.arg = value;
      break;
    case "negated":
      if (!link.operator) link.operator = { negated: false, name: "rx", arg: "" };
      link.operator.negated = value;
      break;
    case "operator":
      if (!link.operator) link.operator = { negated: false, name: value, arg: "" };
      link.operator.name = value;
      break;
    case "phase": actions.phase = value; break;
    case "status": actions.status = value; break;
    case "id": actions.id = value.trim(); break;
    case "severity": actions.severity = value; break;
    case "ver": actions.ver = value; break;
    case "logdata": actions.logdata = value; break;
    case "log": actions.log = value; break;
    case "audit": actions.audit = value; break;
    case "capture": actions.capture = value; break;
    case "multiMatch": actions.multiMatch = value; break;
    case "skip": actions.skip = value.trim(); break;
    case "skipAfter": actions.skipAfter = value.trim(); break;
    case "disruptiveValue": actions.disruptiveValue = value; break;
    case "disruptive":
      actions.disruptive = value;
      if (value !== "redirect" && value !== "proxy") actions.disruptiveValue = "";
      break;
    case "tags":
      actions.tags = value.split(/\n|,/).map((item) => item.trim()).filter(Boolean);
      break;
    case "marker": link.marker = value; break;
    case "argsRaw": link.argsRaw = value; break;
    case "ctls":
      actions.ctls = value.split("\n").map((line) => line.trim()).filter(Boolean);
      break;
    case "other":
      actions.other = value.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
        const index = line.indexOf(":");
        if (index === -1) return { key: line.toLowerCase(), value: "" };
        return { key: line.slice(0, index).trim().toLowerCase(), value: line.slice(index + 1).trim() };
      });
      break;
    default: break;
  }
  if (JSON.stringify(state.editor.links) !== before) {
    state.editor.structuredDirty = true;
    state.editor.error = "";
  }
}

function setOutcome(actions, id) {
  actions.disruptiveValue = "";
  if (id === "log") {
    actions.disruptive = "pass";
    actions.log = "log";
    actions.status = "";
  } else if (id === "deny") {
    actions.disruptive = "deny";
    actions.status = actions.status || "403";
    if (!actions.log) actions.log = "log";
  } else if (id === "block") {
    actions.disruptive = "block";
    actions.status = "";
  } else if (id === "allow") {
    actions.disruptive = "allow";
    actions.status = "";
  } else if (id === "drop") {
    actions.disruptive = "drop";
    actions.status = "";
  } else {
    actions.disruptive = "pass";
    if (actions.log === "log") actions.log = "";
  }
}

async function download(name, text) {
  const suggested = /\.ya?ml$/i.test(name) ? name : `${name}.yaml`;
  const body = text.endsWith("\n") ? text : `${text}\n`;
  if (typeof window.showSaveFilePicker === "function") {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName: suggested,
        excludeAcceptAllOption: false,
        types: [{ description: "YAML", accept: { "text/yaml": [".yaml", ".yml"] } }],
      });
      const writable = await handle.createWritable();
      await writable.write(body);
      await writable.close();
      toast(`Saved ${handle.name}.`);
      return;
    } catch (error) {
      if (error?.name === "AbortError") return;
    }
  }
  const blob = new Blob([body], { type: "application/yaml" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = suggested;
  anchor.click();
  URL.revokeObjectURL(url);
  toast(`Downloaded ${suggested}.`);
}

function ruleText(piece) {
  if (piece.dirty && piece.generated) return piece.generated.trim();
  if (piece.text && piece.text.trim()) return piece.text.trim();
  return serializeLinks(piece.links).trim();
}

function exportWasm() {
  if (!state.ws) return;
  captureData();
  if (!commitEditing()) return;
  const yaml = wasmPluginYaml(state.ws, { ruleset: selectedRuleSet(), engine: currentEngine() });
  if (!yaml) {
    toast("This rule set has no rules to put in a WasmPlugin.");
    return;
  }
  const name = yaml.match(/^  name: (\S+)/m)?.[1] || "wasmplugin";
  download(`${name}.yaml`, yaml);
}

function downloadNamedRule(name, rules, apiVersion) {
  const safe = slugify(name);
  const ruleset = state.ws?.docs.find((doc) => doc.kind === "RuleSet") || null;
  const yaml = injectYaml({ name: safe, rules, apiVersion, ruleset });
  download(`${safe}.yaml`, yaml);
}

function exceptionDirty(ed) {
  const targetEl = document.getElementById("ex-target");
  const idsEl = document.getElementById("ex-ids");
  const target = targetEl ? targetEl.value.trim() : ed.target;
  const ids = idsEl ? idsEl.value.split("\n").map((line) => line.trim()).filter(Boolean) : ed.ids;
  return target !== ed.baselineTarget || JSON.stringify(ids) !== JSON.stringify(ed.baselineIds);
}

function editorDirty() {
  const ed = state.editor;
  if (!ed) return false;
  if (ed.mode === "exceptions") return exceptionDirty(ed);
  if (ed.isNew) return true;
  const pending = splitTagValues(document.getElementById("tag-input")?.value);
  const tags = ed.links?.[0]?.actions?.tags || [];
  if (pending.some((tag) => !tags.includes(tag))) return true;
  if (ed.seclang || ed.seclangDirty) {
    const text = (document.getElementById("seclang-input")?.value ?? ed.seclangText).trim();
    if (text !== (ed.originalText || "").trim()) return true;
  }
  return JSON.stringify(ed.links) !== ed.baseline;
}

function incidentStarted() {
  const form = state.incident;
  if (state.view.name !== "incident" || !form) return false;
  return Boolean(
    form.identifier.trim() ||
    form.summary.trim() ||
    form.headerName.trim() ||
    (form.fields || []).some((field) => field.name.trim() || String(field.value || "").trim()) ||
    form.pathPrefix.trim() ||
    form.method.trim() ||
    form.regex.trim() ||
    form.phrases.some((item) => item.trim())
  );
}

function syncEditorFields() {
  const ed = state.editor;
  if (!ed || ed.mode === "exceptions" || !ed.links) return;
  document.querySelectorAll("#main [data-bind]").forEach((el) => {
    if (!el.dataset.bind) return;
    assignBind(linkAt(el), el.dataset.bind, el);
  });
}

function syncBuilderFields() {
  const form = state.builder;
  if (!form) return;
  document.querySelectorAll("#main [data-build]").forEach((el) => {
    const key = el.dataset.build;
    if (!key) return;
    if (key === "message" || key === "status" || key === "version") form[key] = el.value;
    else if (key === "name") {
      const row = form.rows[Number(el.dataset.index)];
      if (!row) return;
      const slots = nameSlots(row);
      slots[Number(el.dataset.slot || 0)] = el.value;
      row.name = fieldNames(row)[0] || "";
    } else if (el.dataset.index != null) {
      const row = form.rows[Number(el.dataset.index)];
      if (row) row[key] = el.value;
    }
  });
}

function applyRule(doc, piece, text, links) {
  piece.text = text;
  piece.generated = text;
  piece.links = links;
  piece.dirty = true;
  doc.dirty = true;
}

function saveBuilder({ stay = false } = {}) {
  const form = state.builder;
  if (!form) return true;
  syncBuilderFields();
  commitBuilderTag();
  form.error = "";
  const creating = Boolean(form.isNew || !form.uid);
  if (!creating && builderSnapshot(form) === form.baseline) {
    if (!stay) showSource(form.docId);
    return true;
  }
  if (creating && !(form.message || "").trim()) {
    form.error = "Name this rule.";
    refreshBuilder();
    return false;
  }
  const built = linksFromBuilder(form, form.ruleId || suggestId(state.ws.docs));
  if (!built.ok) {
    form.error = built.error;
    refreshBuilder();
    return false;
  }
  let doc = form.docId ? findDoc(state.ws, form.docId) : null;
  if (doc && creating && isBaseConfiguration(doc.name, doc)) doc = null;
  let created = false;
  if (!doc) {
    doc = blankSource(state.ws, uniqueSourceName(state.ws, form.message));
    created = true;
  }
  if (creating) {
    const uid = nextUid(state.ws);
    insertPiece(doc, {
      type: "rule",
      text: built.text,
      generated: built.text,
      dirty: true,
      links: built.links,
      uid,
    });
    form.uid = uid;
    form.isNew = false;
    form.docId = doc.id;
  } else {
    applyRule(doc, findPiece(doc, form.uid), built.text, built.links);
  }
  form.ruleId = built.links[0]?.actions?.id || form.ruleId;
  form.version = built.links[0]?.actions?.ver || form.version || "custom/1";
  form.tags = [...(built.links[0]?.actions?.tags || form.tags || [])];
  form.baseline = builderSnapshot(form);
  if (created || !activeRuleSetLists(doc.name)) placeInActiveRuleSet(doc.name);
  persist();
  if (stay) return true;
  state.builder = null;
  toast(creating ? "Created the rule. Export the YAML to apply it." : "Saved the rule. Export the YAML to apply it.");
  showSource(doc.id);
  return true;
}

function openAdvancedFromBuilder() {
  syncBuilderFields();
  commitBuilderTag();
  const form = state.builder;
  const rows = form.rows.filter(rowComplete);
  const built = rows.length ? linksFromBuilder({ ...form, rows }, form.ruleId || suggestId(state.ws.docs)) : { ok: false };
  const links = built.ok ? built.links : recipeLinks("blank", suggestId(state.ws.docs));
  state.editor = {
    mode: "rule",
    docId: form.docId,
    uid: form.uid,
    isNew: form.isNew || !form.uid,
    links,
    baseline: "",
    originalText: "",
    structuredDirty: true,
    seclang: false,
    seclangText: "",
    seclangDirty: false,
    error: "",
  };
  state.builder = null;
  state.view = { name: "editor" };
  render();
}

function builderStarted() {
  const form = state.builder;
  if (state.view.name !== "builder" || !form) return false;
  if (splitTagValues(document.getElementById("builder-tag-input")?.value).length) return true;
  return builderSnapshot(form) !== form.baseline;
}

function leaveBuilder() {
  if (!builderStarted()) return true;
  if (!confirm("Discard this rule?")) return false;
  state.builder = null;
  return true;
}

function leaveIncident() {
  if (!incidentStarted()) return true;
  if (!confirm("Discard this virtual patch?")) return false;
  state.incident = null;
  return true;
}

function leaveEditor() {
  if (editorDirty() && !confirm("Discard unsaved edits to this rule?")) return false;
  const docId = state.editor?.docId;
  const from = state.editor?.from;
  state.editor = null;
  state.view = from === "settings" ? { name: "settings" } : docId ? { name: "source", docId } : { name: "overview" };
  return true;
}

function showEditorHome(doc) {
  const from = state.editor?.from;
  state.editor = null;
  if (from === "settings") {
    state.view = { name: "settings" };
    render();
    return;
  }
  showSource(doc.id);
}

function saveEditor({ stay = false } = {}) {
  const ed = state.editor;
  if (!ed) return true;
  syncEditorFields();
  commitPendingScores();
  captureSeclang();
  captureException();
  commitEditorTag();
  if (ed.mode === "exceptions") {
    saveExceptions();
    return true;
  }
  let doc = ed.docId ? findDoc(state.ws, ed.docId) : null;
  let text = "";
  let links = ed.links;
  if (ed.seclang && ed.seclangDirty) {
    text = ed.seclangText.trim();
    const parsed = splitRules(`${text}\n`).filter((piece) => piece.type === "rule");
    if (!parsed.length || parsed.some((piece) => piece.links.some((link) => link.kind === "unknown"))) {
      ed.error = parsed.flatMap((piece) => piece.links).find((link) => link.error)?.error || "Could not parse that SecLang.";
      refreshEditor();
      const err = document.getElementById("editor-error");
      if (err) {
        err.hidden = false;
        err.textContent = ed.error;
      }
      return false;
    }
    if (!ed.isNew && parsed.length > 1) {
      const piece = findPiece(doc, ed.uid);
      const index = doc.pieces.indexOf(piece);
      const created = parsed.map((item) => ({
        type: "rule",
        text: item.text,
        generated: item.text,
        dirty: true,
        links: item.links,
        uid: nextUid(state.ws),
      }));
      doc.pieces.splice(index, 1, ...created);
      doc.dirty = true;
      persist();
      if (!stay) {
        toast("Saved the SecLang into this source.");
        showSource(doc.id);
      }
      return true;
    }
    links = parsed[0].links;
    text = parsed.length === 1 ? text : parsed[0].text;
  } else {
    if (!ed.isNew && JSON.stringify(ed.links) === ed.baseline) {
      if (!stay && doc) showEditorHome(doc);
      return true;
    }
    const first = ed.links[0];
    if ((first.kind === "rule" || first.kind === "action") && !first.actions?.id) {
      ed.error = "Give this rule a numeric id. The engine requires one.";
      refreshEditor();
      return false;
    }
    if (ed.isNew && (first.kind === "rule" || first.kind === "action") && !(first.actions?.msg || "").trim()) {
      ed.error = "Name this rule.";
      refreshEditor();
      return false;
    }
    text = serializeLinks(ed.links);
    const parsed = splitRules(`${text}\n`).filter((piece) => piece.type === "rule");
    if (parsed.length !== 1 || parsed[0].links.some((link) => link.kind === "unknown")) {
      ed.error = parsed[0]?.links.find((link) => link.error)?.error || "The generated rule did not parse.";
      refreshEditor();
      return false;
    }
    links = parsed[0].links;
    text = parsed[0].text || text;
  }
  const creating = Boolean(ed.isNew);
  if (doc && creating && isBaseConfiguration(doc.name, doc)) doc = null;
  if (!doc) {
    ensureWorkspace();
    const label = (links?.[0]?.actions?.msg || "").trim() || "rule";
    doc = blankSource(state.ws, uniqueSourceName(state.ws, label));
    ed.docId = doc.id;
  }
  if (creating && !activeRuleSetLists(doc.name)) placeInActiveRuleSet(doc.name);
  if (ed.isNew) {
    const uid = nextUid(state.ws);
    insertPiece(doc, { type: "rule", text, generated: text, dirty: true, links, uid });
    ed.uid = uid;
    ed.isNew = false;
    ed.docId = doc.id;
  } else {
    applyRule(doc, findPiece(doc, ed.uid), text, links);
  }
  ed.links = links;
  ed.originalText = text;
  ed.baseline = JSON.stringify(links);
  ed.structuredDirty = false;
  ed.seclangDirty = false;
  ed.seclangText = text;
  ed.error = "";
  persist();
  if (!stay) {
    toast(clusterFileActive() && !clusterReadOnly ? "Saved in this workspace. Apply to update the cluster." : "Saved in this workspace. Export the YAML to apply it.");
    showEditorHome(doc);
  }
  return true;
}

function commitEditing() {
  if (state.view.name === "editor" && state.editor) return saveEditor({ stay: true });
  if (state.view.name === "builder" && state.builder) return saveBuilder({ stay: true });
  return true;
}

function syncReplayFields() {
  document.querySelectorAll("#main [data-replay]").forEach((el) => {
    const key = el.dataset.replay;
    if (!key) return;
    if (key === "header-name" || key === "header-value") {
      const row = state.replay.headers[Number(el.dataset.index)];
      if (row) row[key === "header-name" ? "name" : "value"] = el.value;
    } else state.replay[key] = el.value;
  });
}

function runReplay() {
  syncReplayFields();
  let text = "";
  if (state.view.name === "editor" && state.editor && state.editor.mode !== "exceptions") {
    syncEditorFields();
    captureSeclang();
    text = previewText(state.editor);
  } else if (state.view.name === "builder" && state.builder) {
    syncBuilderFields();
    const built = linksFromBuilder(state.builder, state.builder.ruleId || suggestId(state.ws?.docs || []));
    if (!built.ok) {
      state.replay.result = { tone: "error", title: "Did not compile", detail: built.error };
      render();
      return;
    }
    text = built.text;
  } else return;
  const compiled = compileSecLang(text);
  state.replay.result = compiled.ok
    ? replaySummary(compiled, replayRequest(compiled.links, state.replay))
    : { tone: "error", title: "Did not compile", detail: compiled.error };
  render();
}

function saveExceptions() {
  const ed = state.editor;
  const doc = findDoc(state.ws, ed.docId);
  if (!ed.ids.length || !ed.target) {
    ed.error = "Add a target and at least one rule id.";
    render();
    return;
  }
  const lines = ed.ids.map((id) => `${ed.directive} ${id} "${ed.target.replace(/"/g, '\\"')}"`);
  const indexes = ed.uids.map((uid) => doc.pieces.findIndex((piece) => piece.uid === uid)).filter((index) => index >= 0).sort((a, b) => a - b);
  const created = lines.map((line) => {
    const parsed = splitRules(`${line}\n`).find((piece) => piece.type === "rule");
    return { type: "rule", text: line, generated: line, dirty: true, links: parsed.links, uid: nextUid(state.ws) };
  });
  doc.pieces.splice(indexes[0], indexes.at(-1) - indexes[0] + 1, ...created);
  doc.dirty = true;
  toast("Updated the exception.");
  persist();
  showSource(doc.id);
}

function incidentError(form) {
  if (!form.identifier.trim() || !form.summary.trim()) return "Name the threat and describe it in one line.";
  if (fieldsProblem(form)) return fieldsProblem(form);
  if (patchStyle(form) === "value") {
    const ready = (form.fields || []).filter((field) => field.name.trim() && String(field.value || "").trim());
    if (!ready.length) return "Name the header and enter the value, such as Accept-Encoding equals br.";
  } else {
    if (!Object.values(form.places).some(Boolean) && !fieldsOf(form).length) return "Choose where the payload appears.";
    if (form.mode === "phrases" && !form.phrases.some((item) => item.trim())) return "Add at least one snippet from the payload.";
    if (form.mode === "regex" && !form.regex.trim()) return "Add the regular expression.";
  }
  return "";
}

function saveIncident() {
  const form = state.incident;
  form.error = incidentError(form);
  if (form.error) {
    render();
    return;
  }
  const id = suggestId(state.ws.docs);
  const built = buildVirtualPatch(normalizedIncident(form), id);
  let doc = state.ws.docs.find((item) => item.kind === "RuleSource" && item.name === built.sourceName);
  if (!doc) doc = blankSource(state.ws, built.sourceName);
  const text = serializeLinks(built.links);
  const parsed = splitRules(`${text}\n`).find((piece) => piece.type === "rule");
  if (!parsed || parsed.links.some((link) => link.kind === "unknown")) {
    form.error = "Could not build a valid rule from these fields.";
    render();
    return;
  }
  insertPiece(doc, { type: "rule", text, generated: text, dirty: true, links: parsed.links, uid: nextUid(state.ws) });
  placeInActiveRuleSet(built.sourceName);
  toast(`Added ${form.identifier.trim()} below the engine configuration. Export to apply it.`);
  persist();
  showSource(doc.id);
}

function setNavOpen(open) {
  document.getElementById("sidebar")?.classList.toggle("pf-m-expanded", open);
  document.getElementById("nav-toggle")?.setAttribute("aria-expanded", open ? "true" : "false");
}

function onClick(event) {
  if (!event.target.closest("#file-switcher")) closeFileMenu();
  if (event.target.closest("#nav-toggle")) {
    const sidebar = document.getElementById("sidebar");
    setNavOpen(!sidebar.classList.contains("pf-m-expanded"));
    return;
  }
  const el = event.target.closest("[data-action], [data-nav]");
  if (!el) return;
  if (el.closest("#sidebar")) setNavOpen(false);
  if (el.dataset.nav) {
    if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return;
    if (!leaveIncident()) return;
    if (!leaveBuilder()) return;
    state.editor = null;
    state.query = "";
    document.getElementById("search").value = "";
    if (el.dataset.engine) adoptEngine(el.dataset.engine);
    state.view = el.dataset.nav === "source" ? { name: "source", docId: el.dataset.id } : el.dataset.nav === "data" ? { name: "data", docId: el.dataset.id } : { name: el.dataset.nav };
    render();
    return;
  }
  const action = el.dataset.action;
  if (action === "cluster" || action === "cluster-close" || action === "cluster-mode" || action === "cluster-connect" || action === "cluster-load" || action === "cluster-disconnect") {
    handleClusterAction(action, el);
    return;
  }
  if (action === "apply-cluster") {
    applyCluster();
    return;
  }
  if (action === "home") {
    if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return;
    if (!leaveIncident()) return;
    if (!leaveBuilder()) return;
    state.editor = null;
    state.query = "";
    document.getElementById("search").value = "";
    state.view = state.ws ? { name: "overview" } : { name: "welcome" };
    render();
    return;
  }
  if (action === "import") {
    document.getElementById("file-input").click();
    return;
  }
  if (action === "toggle-files") {
    toggleFileMenu();
    return;
  }
  if (action === "switch-file") {
    switchToFile(el.dataset.file);
    return;
  }
  if (action === "close-file") {
    closeOpenFile(el.dataset.file);
    return;
  }
  if (action === "export") {
    if (!state.ws) return;
    captureData();
    if (!commitEditing()) return;
    download(state.fileName || "rules.yaml", serializeWorkspace(state.ws));
    return;
  }
  if (action === "export-wasm") {
    exportWasm();
    return;
  }
  if (action === "export-doc") {
    if (!commitEditing()) return;
    const doc = findDoc(state.ws, el.dataset.id);
    download(`${doc.name}.yaml`, emitDoc(doc).endsWith("\n") ? emitDoc(doc) : `${emitDoc(doc)}\n`);
    return;
  }
  if (action === "download-rule") {
    if ((state.editor?.uid === el.dataset.id || state.builder?.uid === el.dataset.id) && !commitEditing()) return;
    const doc = findDoc(state.ws, el.dataset.doc) || docForUid(el.dataset.id);
    const piece = findPiece(doc, el.dataset.id);
    if (!doc || !piece) return;
    const id = piece.links?.[0]?.actions?.id;
    const alone = doc.pieces.filter((item) => item.type === "rule").length === 1;
    downloadNamedRule(alone ? doc.name : id ? `rule-${id}` : `rule-${piece.uid}`, ruleText(piece), doc.apiVersion);
    return;
  }
  if (action === "download-editor") {
    const ed = state.editor;
    const link = ed?.links?.[0];
    if (!ed || (link?.kind !== "rule" && link?.kind !== "action")) {
      toast("Only a rule or an action can be downloaded on its own.");
      return;
    }
    if (!commitEditing()) return;
    const doc = findDoc(state.ws, ed.docId);
    const piece = findPiece(doc, ed.uid);
    const text = piece ? ruleText(piece) : previewText(ed).trim();
    const alone = doc && doc.pieces.filter((item) => item.type === "rule").length === 1;
    downloadNamedRule(alone ? doc.name : `rule-${link.actions?.id || ed.links[0]?.actions?.id || "custom"}`, text, doc?.apiVersion);
    return;
  }
  if (action === "download-builder") {
    const form = state.builder;
    if (!form || !commitEditing()) return;
    const doc = form.docId ? findDoc(state.ws, form.docId) : null;
    const piece = doc ? findPiece(doc, form.uid) : null;
    const id = form.ruleId || piece?.links?.[0]?.actions?.id || "custom";
    const alone = doc && doc.pieces.filter((item) => item.type === "rule").length === 1;
    downloadNamedRule(alone ? doc.name : `rule-${id}`, piece ? ruleText(piece) : "", doc?.apiVersion);
    return;
  }
  if (action === "download-incident") {
    const form = state.incident;
    form.error = incidentError(form);
    if (form.error) {
      render();
      return;
    }
    const built = buildVirtualPatch(normalizedIncident(form), suggestId(state.ws.docs));
    downloadNamedRule(built.sourceName, serializeLinks(built.links).trim());
    return;
  }
  if (action === "load-example") {
    if (!canLeaveFile()) return;
    loadExample(el.dataset.file);
    return;
  }
  if (action === "incident") {
    if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return;
    if (!leaveIncident()) return;
    if (!leaveBuilder()) return;
    ensureWorkspace();
    state.editor = null;
    state.incident = freshIncident();
    state.query = "";
    document.getElementById("search").value = "";
    state.view = { name: "incident" };
    render();
    return;
  }
  if (action === "create") {
    if (state.editor && editorDirty() && !confirm("Discard unsaved edits to this rule?")) return;
    if (!leaveIncident()) return;
    if (!leaveBuilder()) return;
    const requested = el.dataset.id ? findDoc(state.ws, el.dataset.id) : null;
    openBuilder({ docId: requested && !isBaseConfiguration(requested.name, requested) ? requested.id : "" });
    return;
  }
  if (action === "compose") {
    ensureWorkspace();
    state.view = { name: "compose", docId: el.dataset.id || state.view.docId || "" };
    render();
    return;
  }
  if (action === "recipe") {
    ensureWorkspace();
    const requested = state.view.docId ? findDoc(state.ws, state.view.docId) : null;
    const doc = requested && !isBaseConfiguration(requested.name, requested) ? requested : null;
    const links = recipeLinks(el.dataset.recipe, suggestId(state.ws.docs));
    state.editor = {
      mode: "rule",
      docId: doc?.id || "",
      uid: null,
      isNew: true,
      links,
      baseline: "",
      originalText: "",
      structuredDirty: true,
      seclang: false,
      seclangText: "",
      seclangDirty: false,
      error: "",
    };
    state.view = { name: "editor" };
    render();
    return;
  }
  if (action === "filter") {
    state.filters[el.dataset.id] = el.dataset.filter;
    state.view = { name: "source", docId: el.dataset.id };
    render();
    return;
  }
  if (action === "open") {
    const fromSettings = state.view.name === "settings";
    const doc = docForUid(el.dataset.id) || findDoc(state.ws, el.dataset.doc || state.view.docId);
    const piece = findPiece(doc, el.dataset.id);
    if (doc && piece) openPiece(doc, piece);
    if (fromSettings && state.editor) state.editor.from = "settings";
    return;
  }
  if (action === "add-setting") {
    ensureWorkspace();
    const ruleset = selectedRuleSet();
    if (!ruleset && currentEngine()) {
      toast(`${currentEngine().name} has no rule set in this namespace.`);
      return;
    }
    const added = addEngineSetting(state.ws, ruleset, { directive: el.dataset.directive, value: el.dataset.value || "" });
    if (!added) {
      toast("That setting is already configured.");
      return;
    }
    persist();
    openPiece(added.doc, added.piece);
    if (state.editor) state.editor.from = "settings";
    toast("Added the setting. Save it, then apply the workspace.");
    return;
  }
  if (action === "open-exceptions") {
    const doc = findDoc(state.ws, state.view.docId);
    const pieces = el.dataset.uids.split(",").map((uid) => findPiece(doc, uid)).filter(Boolean);
    if (pieces.length) openExceptions(doc, pieces);
    return;
  }
  if (action === "back") {
    if (state.editor) {
      if (!leaveEditor()) return;
      render();
      return;
    }
    if (state.view.name === "builder") {
      const docId = state.builder?.docId || "";
      if (!leaveBuilder()) return;
      if (docId && findDoc(state.ws, docId)) {
        showSource(docId);
        return;
      }
    }
    if (!leaveIncident()) return;
    if (!state.ws?.docs.length) {
      state.ws = null;
      state.view = { name: "welcome" };
    } else {
      state.view = { name: "overview" };
    }
    render();
    return;
  }
  if (action === "save") {
    saveEditor();
    return;
  }
  if (action === "save-incident") {
    saveIncident();
    return;
  }
  if (action === "save-builder") {
    saveBuilder();
    return;
  }
  if (action === "add-match") {
    state.builder.rows.push(blankRow());
    state.builder.error = "";
    render();
    return;
  }
  if (action === "remove-match") {
    const index = Number(el.dataset.index);
    if (state.builder.rows.length === 1) state.builder.rows[0] = blankRow();
    else state.builder.rows.splice(index, 1);
    state.builder.error = "";
    render();
    return;
  }
  if (action === "builder-scope") {
    state.builder.rows[Number(el.dataset.index)].scope = el.dataset.scope;
    state.builder.error = "";
    render();
    return;
  }
  if (action === "add-name") {
    const row = state.builder.rows[Number(el.dataset.index)];
    nameSlots(row).push("");
    state.builder.error = "";
    render();
    const slots = document.querySelectorAll(`[data-build="name"][data-index="${el.dataset.index}"]`);
    slots[slots.length - 1]?.focus();
    return;
  }
  if (action === "remove-name") {
    const row = state.builder.rows[Number(el.dataset.index)];
    const slots = nameSlots(row);
    slots.splice(Number(el.dataset.slot), 1);
    if (!slots.length) slots.push("");
    row.name = fieldNames(row)[0] || "";
    state.builder.error = "";
    render();
    return;
  }
  if (action === "add-field") {
    const previous = state.incident.fields.at(-1);
    state.incident.fields.push({ kind: previous?.kind || "header", name: "", compare: "equals", value: "" });
    render();
    const inputs = document.querySelectorAll("[data-field='name']");
    inputs[inputs.length - 1]?.focus();
    return;
  }
  if (action === "remove-field") {
    state.incident.fields.splice(Number(el.dataset.index), 1);
    if (!state.incident.fields.length) {
      state.incident.fields.push({ kind: "header", name: "", compare: "equals", value: "" });
    }
    render();
    return;
  }
  if (action === "curl-rule") {
    const box = document.getElementById("curl-input");
    if (box) state.curlText = box.value;
    applyCurlRule();
    return;
  }
  if (action === "builder-phase") {
    const plan = builderPhasePlan({ ...state.builder, phase: "", phaseFor: "" });
    if (!plan.applicable.includes(el.dataset.phase)) return;
    state.builder.phase = el.dataset.phase;
    state.builder.phaseFor = plan.required;
    state.builder.error = "";
    render();
    return;
  }
  if (action === "choose-phase") {
    const actions = state.editor?.links?.[0]?.actions;
    if (!actions) return;
    const blocking = actions.disruptive !== "pass" && actions.disruptive !== "allow";
    const plan = phasePlan(state.editor.links.map((link) => link.variablesRaw || ""), { blocking });
    if (!plan.applicable.includes(el.dataset.phase)) return;
    actions.phase = el.dataset.phase;
    state.editor.phasePicked = true;
    state.editor.phaseFor = plan.required;
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "builder-example") {
    const example = BUILDER_EXAMPLES.find((item) => item.id === el.dataset.example);
    if (!example) return;
    state.builder.rows = example.rows.map((row) => ({ ...blankRow(), ...row }));
    state.builder.error = "";
    render();
    return;
  }
  if (action === "builder-outcome") {
    state.builder.outcome = el.dataset.outcome;
    state.builder.error = "";
    render();
    return;
  }
  if (action === "builder-advanced") {
    openAdvancedFromBuilder();
    return;
  }
  if (action === "replay-add-header") {
    state.replay.headers.push({ name: "", value: "" });
    state.replay.result = null;
    render();
    return;
  }
  if (action === "replay-remove-header") {
    state.replay.headers.splice(Number(el.dataset.index), 1);
    if (!state.replay.headers.length) state.replay.headers.push({ name: "", value: "" });
    state.replay.result = null;
    render();
    return;
  }
  if (action === "replay-run") {
    runReplay();
    return;
  }
  if (action === "theme") {
    const next = document.documentElement.classList.contains("pf-v6-theme-dark") ? "light" : "dark";
    localStorage.setItem(THEME_KEY, next);
    applyTheme(next);
    return;
  }
  if (action === "delete-rule" || action === "delete-owned") {
    const doc = findDoc(state.ws, action === "delete-owned" ? el.dataset.doc : state.editor?.docId);
    const piece = findPiece(doc, action === "delete-owned" ? el.dataset.id : state.editor?.uid);
    if (doc && piece) deleteOwned(doc, piece);
    return;
  }
  if (action === "extract-rule") {
    const doc = findDoc(state.ws, el.dataset.doc || state.editor?.docId);
    const piece = movablePiece(doc, el.dataset.id || state.editor?.uid);
    if (!doc || !piece) return;
    const created = extractPiece(state.ws, doc, piece);
    if (!created) return;
    followPiece(piece, created);
    persist();
    toast(`Moved this rule into ${created.name}.`);
    render();
    return;
  }
  if (action === "duplicate") {
    const links = cloneLinks(state.editor.links);
    if (links[0].actions) links[0].actions.id = suggestId(state.ws.docs);
    const label = (links[0].actions?.msg || "").trim() || "Copied rule";
    const doc = blankSource(state.ws, uniqueSourceName(state.ws, label));
    placeInActiveRuleSet(doc.name);
    const text = serializeLinks(links);
    const parsed = splitRules(`${text}\n`).find((piece) => piece.type === "rule");
    const piece = { type: "rule", text, generated: text, dirty: true, links: parsed.links, uid: nextUid(state.ws) };
    insertPiece(doc, piece);
    persist();
    openPiece(doc, piece);
    toast(`Copied into ${doc.name} with a new id.`);
    return;
  }
  if (action === "suggest-id") {
    state.editor.links[0].actions.id = suggestId(state.ws.docs);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "outcome") {
    const link = state.editor.links[Number(el.dataset.link || 0)];
    if (!link?.actions) return;
    setOutcome(link.actions, el.dataset.outcome);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "engine") {
    state.editor.links[0].argsRaw = el.dataset.value;
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "toggle-target") {
    const link = state.editor.links[0];
    const token = el.dataset.token;
    const tokens = splitVarTokens(link.variablesRaw || "");
    const index = tokens.indexOf(token);
    const field = document.querySelector('[data-bind="variables"]');
    const related = tokens.some((item) => item !== token && item.replace(/^[&!]+/, "") === token);
    if (index < 0 && related) {
      field?.focus();
      return;
    }
    if (index >= 0) tokens.splice(index, 1);
    else tokens.push(token);
    link.variablesRaw = tokens.join("|");
    state.editor.structuredDirty = true;
    if (field && (field.dataset.link || "0") === "0") field.value = link.variablesRaw;
    alignEditorPhase();
    render();
    return;
  }
  if (action === "toggle-seclang") {
    const ed = state.editor;
    if (!ed.seclang) {
      ed.seclangText = previewText(ed);
      ed.seclang = true;
    } else {
      captureSeclang();
      const parsed = splitRules(`${ed.seclangText.trim()}\n`).filter((piece) => piece.type === "rule");
      if (parsed.length === 1 && parsed[0].links.every((link) => link.kind !== "unknown")) {
        ed.links = parsed[0].links;
        ed.structuredDirty = true;
        ed.seclang = false;
        ed.error = "";
      } else {
        ed.error = "Could not read that SecLang back into the form.";
      }
    }
    render();
    return;
  }
  if (action === "transform-add") return;
  if (action === "transform-remove" || action === "transform-up" || action === "transform-down") {
    const link = state.editor.links[Number(el.dataset.link || 0)];
    const index = Number(el.dataset.index);
    const list = link.actions.transforms;
    if (action === "transform-remove") list.splice(index, 1);
    if (action === "transform-up" && index > 0) list.splice(index - 1, 0, list.splice(index, 1)[0]);
    if (action === "transform-down" && index < list.length - 1) list.splice(index + 1, 0, list.splice(index, 1)[0]);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "remove-tag") {
    state.editor.links[0].actions.tags.splice(Number(el.dataset.index), 1);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "add-tag") {
    commitEditorTag();
    render();
    document.getElementById("tag-input")?.focus();
    return;
  }
  if (action === "remove-builder-tag") {
    const form = state.builder;
    if (!form) return;
    form.pendingTag = "";
    const tags = materializeBuilderTags(form);
    tags.splice(Number(el.dataset.index), 1);
    render();
    return;
  }
  if (action === "add-builder-tag") {
    commitBuilderTag();
    render();
    document.getElementById("builder-tag-input")?.focus();
    return;
  }
  if (action === "remove-score") {
    const link = state.editor.links[Number(el.dataset.link || 0)];
    link?.actions?.setvars?.splice(Number(el.dataset.index), 1);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "add-condition") {
    state.editor.links.push({
      kind: "rule",
      directive: "SecRule",
      variablesRaw: "ARGS",
      operator: { negated: false, name: "rx", arg: "" },
      marker: "",
      argsRaw: "",
      exception: null,
      actionList: [],
      error: "",
      actions: emptyActions(),
    });
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "remove-condition") {
    state.editor.links.splice(Number(el.dataset.link), 1);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (action === "incident-approach") {
    state.incident.approach = el.dataset.approach;
    if (state.incident.approach === "value" && !state.incident.fields.length) {
      state.incident.fields.push({ kind: "header", name: "", compare: "equals", value: "" });
    }
    render();
    return;
  }
  if (action === "incident-mode") {
    state.incident.mode = el.dataset.mode;
    render();
    return;
  }
  if (action === "incident-outcome") {
    state.incident.outcome = el.dataset.outcome;
    render();
    return;
  }
  if (action === "add-phrase") {
    state.incident.phrases.push("");
    render();
    document.querySelector("[data-phrase]:last-of-type")?.focus();
    return;
  }
  if (action === "create-ruleset") {
    ensureRuleSet(state.ws);
    persist();
    render();
    return;
  }
  if (action === "move-file") {
    rememberCurrent();
    const index = Number(el.dataset.index);
    const next = index + Number(el.dataset.dir);
    if (next < 0 || next >= state.files.length) return;
    const [file] = state.files.splice(index, 1);
    state.files.splice(next, 0, file);
    persist();
    render();
    return;
  }
  if (action === "merge-files") {
    mergeOpenFiles();
    return;
  }
  if (action === "select-engine") {
    if (el.tagName === "SELECT") return;
    adoptEngine(el.dataset.engine || "");
    const engine = currentEngine();
    if (engine && !engine.ruleset) toast(`${engine.name} has no rule set in this namespace.`);
    storeClusterSession();
    render();
    return;
  }
  if (action === "select-ruleset") {
    if (el.tagName === "SELECT") return;
    const name = el.dataset.name || "";
    const engine = clusterEngines.find((item) => item.ruleset === name);
    if (engine && clusterFileActive()) clusterEngineName = engine.name;
    state.rulesetName = name;
    render();
    return;
  }
  if (action === "waf-mode") {
    applyWafMode(el.dataset.value);
    return;
  }
  if (action === "paranoia-set") {
    applyParanoia(el.dataset.level);
    return;
  }
  if (action === "learn" || action === "set-sharp") {
    const ruleset = selectedRuleSet();
    if (!ruleset) return;
    setEngineLearning(state.ws, ruleset, action === "learn");
    persist();
    render();
    toast(action === "learn"
      ? "Learning. Matches are logged. Block and drop stay stored in the rules."
      : "Sharp. Block and drop are enforced again.");
    return;
  }
  if (action === "clone-ruleset") {
    const ruleset = selectedRuleSet();
    if (!ruleset) return;
    const requested = window.prompt("Name for the copied rule set. The copy includes its own rules, so learning mode on one does not change the other.", `${ruleset.name}-copy`);
    if (!requested || !requested.trim()) return;
    const copy = cloneAppliedRules(state.ws, ruleset, requested.trim());
    state.rulesetName = copy.ruleset.name;
    persist();
    render();
    toast(`Cloned ${ruleset.name} as ${copy.ruleset.name}.`);
    return;
  }
  if (action === "move") {
    const ruleset = selectedRuleSet();
    if (!ruleset) return;
    const index = Number(el.dataset.index);
    const dir = Number(el.dataset.dir);
    const next = index + dir;
    if (next < 0 || next >= ruleset.sources.length) return;
    const [item] = ruleset.sources.splice(index, 1);
    ruleset.sources.splice(next, 0, item);
    ruleset.dirty = true;
    persist();
    render();
    return;
  }
  if (action === "drop-source") {
    const ruleset = selectedRuleSet();
    if (!ruleset) return;
    ruleset.sources.splice(Number(el.dataset.index), 1);
    ruleset.dirty = true;
    persist();
    render();
    return;
  }
  if (action === "add-source") {
    placeInActiveRuleSet(el.dataset.name);
    persist();
    render();
    return;
  }
  if (action === "toggle-source") {
    if (el.dataset.engine) adoptEngine(el.dataset.engine);
    let ruleset = selectedRuleSet();
    if (!ruleset && currentEngine()) {
      toast(`${currentEngine().name} has no rule set in this namespace.`);
      return;
    }
    if (!ruleset) ruleset = ensureRuleSet(state.ws);
    const index = ruleset.sources.findIndex((item) => item.name === el.dataset.name);
    if (index >= 0) {
      ruleset.sources.splice(index, 1);
      ruleset.dirty = true;
    } else {
      placeInActiveRuleSet(el.dataset.name);
    }
    persist();
    render();
    return;
  }
  if (action === "open-file") {
    state.view = { name: "data", docId: el.dataset.id, fileUid: el.dataset.file };
    render();
    return;
  }
  if (action === "create-data") {
    if (!leaveTo({ name: "data-create" })) return;
    render();
    return;
  }
  if (action === "save-data") {
    savePhraseList();
    return;
  }
  if (action === "add-data-file") {
    addPhraseFile(el.dataset.id);
    return;
  }
  if (action === "toggle-data") {
    togglePhraseList(el.dataset.name);
    return;
  }
  if (action === "bundle-mode") {
    switchBundle(el.dataset.id, el.dataset.mode);
  }
}

function alignEditorPhase() {
  const ed = state.editor;
  const link = ed?.links?.[0];
  const actions = link?.actions;
  if (!actions || ed.seclang || ed.mode === "exceptions") return false;
  if (link.kind !== "rule" && link.kind !== "action") {
    if (ed.settleBaseline) ed.settleBaseline = false;
    return false;
  }
  const raws = ed.links.map((item) => item?.variablesRaw || "");
  const blocking = actions.disruptive !== "pass" && actions.disruptive !== "allow";
  const plan = phasePlan(raws, { blocking });
  if (ed.phaseFor == null) {
    ed.phaseFor = plan.required;
    ed.phasePicked = plan.applicable.includes(String(actions.phase || ""));
  } else if (ed.phaseFor !== plan.required) {
    ed.phaseFor = plan.required;
    ed.phasePicked = false;
  }
  const next = resolvePhase(raws, ed.phasePicked ? actions.phase : "", ed.phasePicked ? ed.phaseFor : "", { blocking }).phase;
  const changed = String(actions.phase || "") !== next;
  if (changed) actions.phase = next;
  if (ed.settleBaseline) {
    ed.baseline = JSON.stringify(ed.links);
    ed.settleBaseline = false;
  } else if (changed) {
    ed.structuredDirty = true;
  }
  const key = `${plan.required}:${plan.applicable.join(",")}:${next}`;
  const visible = key !== ed.phaseKey;
  ed.phaseKey = key;
  return visible;
}

function applyCurlRule() {
  const parsed = requestFromCurl(state.curlText || "");
  if (!parsed.ok) {
    state.curlError = parsed.error;
    render();
    return;
  }
  state.curlError = "";
  if (state.builder && state.view.name === "builder") {
    state.builder.rows = parsed.rows.map((row) => ({ ...row }));
    if (!String(state.builder.message || "").trim()) state.builder.message = parsed.message;
    state.builder.error = "";
    render();
    return;
  }
  openBuilder({
    existing: {
      message: parsed.message,
      outcome: "deny",
      status: "403",
      ruleId: "",
      version: "custom/1",
      rows: parsed.rows,
    },
  });
}

function onInput(event) {
  const el = event.target;
  if (el.dataset.paranoia === "level") {
    const node = el.closest(".pf-v6-c-card")?.querySelector("[data-paranoia-value]");
    if (node) node.textContent = el.value;
    el.setAttribute("aria-valuenow", el.value);
    const note = el.closest(".pf-v6-c-card__body")?.querySelector(".pf-v6-c-helper-text");
    if (note) note.textContent = paranoiaCopy(el.value);
    return;
  }
  if (el.id === "curl-input") {
    state.curlText = el.value;
    state.curlError = "";
    return;
  }
  if (el.id === "search") {
    state.query = el.value;
    render();
    return;
  }
  if (el.id === "data-text") {
    captureData();
    document.getElementById("export-btn").classList.toggle("is-dirty", true);
    document.getElementById("export-btn").textContent = "Export changes";
    return;
  }
  if (el.dataset.setvar != null && state.editor?.links) {
    const link = linkAt(el);
    const index = Number(el.dataset.setvar);
    if (link?.actions?.setvars && index >= 0 && index < link.actions.setvars.length) {
      link.actions.setvars[index] = el.value;
      state.editor.structuredDirty = true;
      state.editor.error = "";
      refreshEditor();
    }
    return;
  }
  if (el.dataset.customScore != null && state.editor) {
    if (!state.editor.pendingScores) state.editor.pendingScores = {};
    state.editor.pendingScores[el.dataset.link || "0"] = el.value;
    return;
  }
  if (el.dataset.bind && state.editor?.links) {
    assignBind(linkAt(el), el.dataset.bind, el);
    if (el.dataset.bind === "variables") {
      if (alignEditorPhase()) render();
      else refreshEditor();
      return;
    }
    if (el.dataset.rerender) render();
    else refreshEditor();
    return;
  }
  if (el.dataset.incident && state.incident) {
    const key = el.dataset.incident;
    if (key.startsWith("place:")) state.incident.places[key.slice(6)] = el.checked;
    else if (el.type === "checkbox") state.incident[key] = el.checked;
    else state.incident[key] = el.value;
    if (key.startsWith("place:") || el.type === "checkbox") render();
    else refreshIncident();
    return;
  }
  if (el.dataset.phrase != null && state.incident) {
    state.incident.phrases[Number(el.dataset.phrase)] = el.value;
    refreshIncident();
    return;
  }
  if (el.dataset.field && state.incident) {
    const field = state.incident.fields[Number(el.dataset.index)];
    if (field) field[el.dataset.field] = el.value;
    refreshIncident();
    return;
  }
  if (el.dataset.replay && state.replay) {
    const key = el.dataset.replay;
    if (key === "header-name" || key === "header-value") {
      const row = state.replay.headers[Number(el.dataset.index)];
      if (row) row[key === "header-name" ? "name" : "value"] = el.value;
    } else state.replay[key] = el.value;
    state.replay.result = null;
    const box = document.getElementById("replay-result");
    if (box) box.hidden = true;
    return;
  }
  if (el.id === "tag-input" && state.editor) {
    refreshEditor();
    return;
  }
  if (el.id === "builder-tag-input" && state.builder) {
    state.builder.pendingTag = el.value;
    refreshBuilder();
    return;
  }
  if (el.dataset.build && state.builder) {
    const key = el.dataset.build;
    if (key === "message" || key === "status" || key === "version") state.builder[key] = el.value;
    else if (key === "name") {
      const row = state.builder.rows[Number(el.dataset.index)];
      const slots = nameSlots(row);
      slots[Number(el.dataset.slot || 0)] = el.value;
      row.name = fieldNames(row)[0] || "";
    } else state.builder.rows[Number(el.dataset.index)][key] = el.value;
    state.builder.error = "";
    if (key === "place" || key === "compare") render();
    else refreshBuilder();
  }
}

function movablePiece(doc, uid) {
  const piece = findPiece(doc, uid);
  if (!piece) return null;
  if (state.editor?.uid === piece.uid && editorDirty()) {
    toast("Save this rule before moving it.");
    return null;
  }
  return piece;
}

function followPiece(piece, doc) {
  if (state.editor?.uid === piece.uid) state.editor.docId = doc.id;
  if (state.builder?.uid === piece.uid) state.builder.docId = doc.id;
  if (state.view.name === "source" && !state.ws.docs.some((item) => item.id === state.view.docId)) {
    state.view = { name: "source", docId: doc.id };
  }
}

function onChange(event) {
  const el = event.target;
  if (el.dataset.paranoia === "level") {
    applyParanoia(el.value);
    return;
  }
  if (el.dataset.action === "select-engine") {
    adoptEngine(el.value || "");
    const engine = currentEngine();
    if (engine && !engine.ruleset) toast(`${engine.name} has no rule set in this namespace.`);
    storeClusterSession();
    render();
    return;
  }
  if (el.dataset.action === "select-ruleset") {
    const name = el.value || "";
    const engine = clusterEngines.find((item) => item.ruleset === name);
    if (engine && clusterFileActive()) clusterEngineName = engine.name;
    state.rulesetName = name;
    render();
    return;
  }
  if (el.dataset.action === "move-rule") {
    const name = el.value;
    el.value = "";
    if (!name) return;
    const doc = findDoc(state.ws, el.dataset.doc || state.editor?.docId);
    const piece = movablePiece(doc, el.dataset.id || state.editor?.uid);
    const target = state.ws.docs.find((item) => item.kind === "RuleSource" && item.name === name);
    if (!doc || !piece || !target) return;
    if (!movePiece(state.ws, doc, piece, target)) return;
    followPiece(piece, target);
    persist();
    toast(`Added this rule to ${sourceMeta(target.name).title}.`);
    render();
    return;
  }
  if (el.dataset.replay && state.replay) {
    const key = el.dataset.replay;
    if (key === "header-name" || key === "header-value") {
      const row = state.replay.headers[Number(el.dataset.index)];
      if (row) row[key === "header-name" ? "name" : "value"] = el.value;
    } else state.replay[key] = el.value;
    state.replay.result = null;
    return;
  }
  if ((el.dataset.field === "kind" || el.dataset.field === "compare") && state.incident) {
    const field = state.incident.fields[Number(el.dataset.index)];
    if (field) field[el.dataset.field] = el.value;
    render();
    return;
  }
  if ((el.dataset.build === "place" || el.dataset.build === "compare") && state.builder) {
    state.builder.rows[Number(el.dataset.index)][el.dataset.build] = el.value;
    state.builder.error = "";
    render();
    return;
  }
  if (el.dataset.action === "transform-add" && el.value) {
    const link = state.editor.links[Number(el.dataset.link || 0)];
    link.actions.transforms.push(el.value);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (el.dataset.action === "add-score" && el.value) {
    const link = state.editor.links[Number(el.dataset.link || 0)];
    if (!link?.actions) return;
    link.actions.setvars.push(el.value);
    state.editor.structuredDirty = true;
    render();
    return;
  }
  if (el.dataset.bind && state.editor?.links) {
    assignBind(linkAt(el), el.dataset.bind, el);
    if (el.dataset.rerender || el.tagName === "SELECT") render();
    else refreshEditor();
  }
}

function onKeydown(event) {
  if (event.key === "/" && !event.target.closest?.("input, textarea, select, [contenteditable='true']")) {
    event.preventDefault();
    document.getElementById("search").focus();
  }
  if (event.key === "Enter" && event.target.dataset.build === "name" && state.builder) {
    event.preventDefault();
    const row = state.builder.rows[Number(event.target.dataset.index)];
    if (!event.target.value.trim()) return;
    nameSlots(row).push("");
    render();
    const slots = document.querySelectorAll(`[data-build="name"][data-index="${event.target.dataset.index}"]`);
    slots[slots.length - 1]?.focus();
    return;
  }
  if (event.key === "Enter" && (event.target.dataset.field === "name" || event.target.dataset.field === "value") && state.incident) {
    event.preventDefault();
    if (!event.target.value.trim()) return;
    const index = Number(event.target.dataset.index);
    const current = state.incident.fields[index];
    state.incident.fields.splice(index + 1, 0, { kind: current?.kind || "header", name: "", compare: "equals", value: "" });
    render();
    document.querySelector(`[data-field="name"][data-index="${index + 1}"]`)?.focus();
    return;
  }
  if (event.key === "Enter" && event.target.id === "tag-input") {
    event.preventDefault();
    commitEditorTag();
    render();
    document.getElementById("tag-input")?.focus();
    return;
  }
  if (event.key === "Enter" && event.target.id === "builder-tag-input") {
    event.preventDefault();
    commitBuilderTag();
    render();
    document.getElementById("builder-tag-input")?.focus();
    return;
  }
  if (event.key === "Enter" && event.target.dataset?.customScore != null) {
    event.preventDefault();
    commitPendingScores();
    render();
    return;
  }
  if (event.key === "Escape" && document.getElementById("cluster-dialog")?.open) return;
  if (event.key === "Escape" && document.getElementById("file-menu") && !document.getElementById("file-menu").hidden) {
    closeFileMenu();
    return;
  }
  if (event.key === "Escape" && state.editor) {
    if (leaveEditor()) render();
  }
  if (event.key === "Escape" && state.view.name === "builder") {
    document.querySelector('[data-action="back"]')?.click();
  }
}

document.addEventListener("click", onClick);
document.addEventListener("input", onInput);
document.addEventListener("change", onChange);
installSidebarResize(document);
document.addEventListener("keydown", onKeydown);
document.getElementById("file-input").addEventListener("change", async (event) => {
  const files = [...(event.target.files || [])];
  event.target.value = "";
  if (!files.length || !canLeaveFile()) return;
  const items = [];
  for (const file of files) items.push({ name: file.name, text: await file.text() });
  loadTexts(items);
});
document.addEventListener("focusout", (event) => {
  const id = event.target?.id;
  if (id === "tag-input" && commitEditorTag()) refreshEditor();
  if (id === "builder-tag-input" && commitBuilderTag()) refreshBuilder();
  const score = event.target;
  if (score?.dataset?.customScore != null && score.isConnected && state.editor) {
    const value = score.value.trim();
    if (!value.includes("=")) return;
    const link = state.editor.links[Number(score.dataset.link || 0)];
    if (!link?.actions) return;
    link.actions.setvars.push(value);
    state.editor.structuredDirty = true;
    score.value = "";
    if (state.editor.pendingScores) state.editor.pendingScores[score.dataset.link || "0"] = "";
    refreshEditor();
  }
});
document.addEventListener("toggle", (event) => {
  const el = event.target;
  if (!(el instanceof HTMLDetailsElement) || !el.dataset.fold) return;
  state.folded[el.dataset.fold] = !el.open;
}, true);
window.addEventListener("dragover", (event) => event.preventDefault());
window.addEventListener("drop", async (event) => {
  event.preventDefault();
  const files = [...(event.dataTransfer?.files || [])];
  if (!files.length || !canLeaveFile()) return;
  const items = [];
  for (const file of files) items.push({ name: file.name, text: await file.text() });
  loadTexts(items);
});

function escCluster(value) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function setClusterStatus(text, tone = "") {
  const node = document.getElementById("cluster-status");
  if (!node) return;
  node.textContent = text;
  node.classList.toggle("studio-cluster-error", tone === "error");
}

function renderClusterChrome() {
  const open = document.getElementById("cluster-open");
  if (open) open.textContent = clusterConnected && clusterNamespace ? clusterNamespace : "Cluster";
  const apply = document.getElementById("apply-cluster");
  if (apply) {
    const show = clusterFileActive() && clusterConnected && !clusterReadOnly;
    apply.hidden = !show;
    if (show) apply.textContent = engineActionText(currentEngine(), clusterNamespace);
  }
  const load = document.getElementById("cluster-load");
  const disconnect = document.getElementById("cluster-disconnect");
  if (load) load.hidden = !clusterConnection;
  if (disconnect) disconnect.hidden = !clusterConnection;
}

function storeClusterSession() {
  if (!clusterConnection) return;
  const slot = state.files.find((file) => file.id === clusterFileId);
  try {
    sessionStorage.setItem(CLUSTER_KEY, JSON.stringify({
      server: clusterConnection.server,
      token: clusterConnection.token || "",
      username: clusterConnection.username || "",
      password: clusterConnection.password || "",
      cert: clusterConnection.cert || "",
      key: clusterConnection.key || "",
      ca: clusterConnection.ca || "",
      insecure: Boolean(clusterConnection.insecure),
      namespace: clusterNamespace,
      label: clusterConnection.label || "",
      engine: clusterEngineName,
      engines: clusterEngines,
      names: clusterBaseline,
      readOnly: clusterReadOnly,
      fileName: slot?.name || "",
    }));
  } catch {
    // The tab refused to keep the sign-in. It still works until the tab closes.
  }
}

function docIsDirty(doc) {
  return Boolean(doc?.dirty || (doc.pieces || []).some((piece) => piece.dirty) || (doc.files || []).some((file) => file.dirty));
}

function changesFromWorkspace() {
  const docs = (state.ws?.docs || []).filter((doc) => ["RuleSource", "RuleData", "RuleSet"].includes(doc.kind));
  const dirty = docs.filter((doc) => docIsDirty(doc) && doc.name);
  const present = new Set(docs.filter((doc) => doc.name).map((doc) => `${doc.kind}/${doc.name}`));
  const missing = clusterBaseline
    .filter((item) => item?.name && !present.has(`${item.kind}/${item.name}`))
    .map((item) => ({ kind: item.kind, name: item.name, deleted: true }));
  return classifyClusterEdits(dirty, missing);
}

function setClusterMode(mode) {
  clusterMode = mode === "kubeconfig" ? "kubeconfig" : "token";
  const tokenPanel = document.getElementById("cluster-token-panel");
  const kubePanel = document.getElementById("cluster-kube-panel");
  if (tokenPanel) tokenPanel.hidden = clusterMode !== "token";
  if (kubePanel) kubePanel.hidden = clusterMode !== "kubeconfig";
  for (const [id, on] of [["cluster-mode-token", clusterMode === "token"], ["cluster-mode-kube", clusterMode === "kubeconfig"]]) {
    const button = document.getElementById(id);
    button?.classList.toggle("pf-m-selected", on);
    button?.setAttribute("aria-pressed", on ? "true" : "false");
  }
}

function openClusterDialog() {
  const dialog = document.getElementById("cluster-dialog");
  if (!dialog) return;
  setClusterMode(clusterMode);
  if (clusterConnected && clusterNamespace) {
    setClusterStatus(clusterReadOnly ? `Signed in to ${clusterNamespace}. This token cannot update rule sources.` : `Signed in to ${clusterNamespace}.`);
  } else if (clusterConnection) {
    setClusterStatus("The saved sign-in could not be checked. Connect again to load rules.");
  } else {
    setClusterStatus("Use an API address and a bearer token, or a Kubernetes config.");
  }
  if (!dialog.open) dialog.showModal();
}

function fillNamespaceList(names) {
  const list = document.getElementById("cluster-namespace-list");
  if (!list) return;
  list.innerHTML = (names || []).map((name) => `<option value="${escCluster(name)}"></option>`).join("");
}

function fillKubeContexts() {
  const text = document.getElementById("cluster-kubeconfig")?.value || "";
  const row = document.getElementById("cluster-context-label");
  const select = document.getElementById("cluster-context");
  if (!row || !select) return;
  if (!text.trim()) {
    row.hidden = true;
    return;
  }
  const parsed = kubeconfigContexts(text);
  if (parsed.error) {
    row.hidden = true;
    setClusterStatus(parsed.error);
    return;
  }
  if (parsed.contexts.length < 2) {
    row.hidden = true;
    return;
  }
  row.hidden = false;
  select.innerHTML = parsed.contexts.map((item) => `<option value="${escCluster(item.name)}">${escCluster(item.name)}${item.error ? ` — ${escCluster(item.error)}` : ""}</option>`).join("");
  select.value = parsed.contexts.some((item) => item.name === parsed.current) ? parsed.current : parsed.contexts[0].name;
}

function clusterEditBlocked() {
  if (state.editor && editorDirty()) return "Save or discard the open rule, then connect again.";
  if (incidentStarted()) return "Save or discard the virtual patch, then connect again.";
  if (builderStarted()) return "Save or discard the new rule, then connect again.";
  return "";
}

function confirmOutsideDialog(message) {
  const dialog = document.getElementById("cluster-dialog");
  const reopen = Boolean(dialog?.open);
  if (reopen) dialog.close();
  const ok = confirm(message);
  if (!ok && reopen) {
    dialog.showModal();
    setClusterStatus("Left the open file unchanged.", "error");
  }
  return ok;
}

function showNamespaceChoices(names) {
  const row = document.getElementById("cluster-namespace-choice");
  const select = document.getElementById("cluster-namespace-select");
  if (!row || !select || names.length < 2) return;
  const current = select.value;
  select.innerHTML = `<option value="">Choose a namespace</option>${names.map((name) => `<option value="${escCluster(name)}">${escCluster(name)}</option>`).join("")}`;
  if (names.includes(current)) select.value = current;
  row.hidden = false;
  select.focus();
}

function chosenNamespace() {
  const typed = (clusterMode === "kubeconfig"
    ? document.getElementById("cluster-kube-namespace")?.value
    : document.getElementById("cluster-namespace")?.value) || "";
  if (typed.trim()) return typed.trim();
  const row = document.getElementById("cluster-namespace-choice");
  const select = document.getElementById("cluster-namespace-select");
  if (row && select && !row.hidden) return select.value.trim();
  return "";
}

async function ensureNamespace(connection) {
  if (connection.namespace) return connection.namespace;
  const fromToken = namespaceFromToken(connection.token);
  if (fromToken) return fromToken;
  const names = await listNamespaces(connection);
  fillNamespaceList(names);
  if (names.length === 1) return names[0];
  if (names.length > 1) {
    showNamespaceChoices(names);
    throw new Error("Choose a namespace, then connect again.");
  }
  throw new Error("Type the namespace. This account cannot list namespaces.");
}

function connectionFromDialog() {
  if (clusterMode === "kubeconfig") {
    const row = document.getElementById("cluster-context-label");
    const context = row && !row.hidden ? (document.getElementById("cluster-context")?.value || "") : "";
    const connection = connectionFromKubeconfig(document.getElementById("cluster-kubeconfig")?.value || "", context);
    if (connection.error) return connection;
    const override = chosenNamespace();
    if (override) connection.namespace = override;
    if (document.getElementById("cluster-insecure")?.checked) connection.insecure = true;
    return connection;
  }
  return connectionFromToken({
    server: document.getElementById("cluster-server")?.value || "",
    token: document.getElementById("cluster-token")?.value || "",
    namespace: chosenNamespace(),
    insecure: Boolean(document.getElementById("cluster-insecure")?.checked),
  });
}

async function loadClusterRules({ force = false } = {}) {
  if (!clusterConnection || !clusterNamespace) throw new Error("Connect before loading rules.");
  const items = await loadNamespaceItems(clusterConnection, clusterNamespace);
  const engines = engineBindings(items).filter((item) => !clusterNamespace || item.namespace === clusterNamespace);
  const names = clusterNames(items, clusterNamespace);
  const yaml = yamlFromClusterItems(items, clusterNamespace);
  const fileName = `${clusterNamespace}.yaml`;
  let slot = state.files.find((file) => file.id === clusterFileId) || state.files.find((file) => file.name === fileName);
  const blocked = !force && clusterEditBlocked();
  if (blocked) {
    setClusterStatus(blocked, "error");
    return false;
  }
  if (slot && slot.id === state.fileId && state.ws && workspaceDirty(state.ws) && !force) {
    if (!confirmOutsideDialog(`Replace ${fileName} with the rules from the cluster? Unsaved edits in this file will be lost.`)) return false;
  }
  if (slot && slot.id !== state.fileId && slot.yaml !== yaml && !force) {
    if (!confirmOutsideDialog(`Replace the saved copy of ${fileName} with the rules from the cluster?`)) return false;
  }
  if (state.fileId && state.fileId !== slot?.id) {
    rememberCurrent();
  }
  if (!slot) {
    slot = { id: nextFileId(), name: fileName, yaml, view: { name: "overview" } };
    state.files.push(slot);
  }
  slot.name = fileName;
  slot.yaml = yaml;
  clusterFileId = slot.id;
  clusterEngines = engines;
  clusterBaseline = names;
  if (!clusterEngines.some((item) => item.name === clusterEngineName)) clusterEngineName = clusterEngines[0]?.name || "";
  clusterConnected = true;
  storeClusterSession();
  activateFile(slot);
  return true;
}

async function connectCluster() {
  if (clusterBusy) return;
  clusterBusy = true;
  try {
    setClusterStatus("Checking the Rule Studio server…");
    if (!(await proxyAvailable())) {
      setClusterStatus("This page is being served as static files. Start Rule Studio with node server/studio.mjs so it can reach the API server.", "error");
      return;
    }
    const connection = connectionFromDialog();
    if (connection.error) {
      setClusterStatus(connection.error, "error");
      return;
    }
    setClusterStatus("Contacting the API server…");
    await checkApi(connection);
    const namespace = await ensureNamespace(connection);
    connection.namespace = namespace;
    clusterConnection = connection;
    clusterNamespace = namespace;
    clusterReadOnly = !(await canWrite(connection, namespace));
    storeClusterSession();
    setClusterStatus(clusterReadOnly ? `Signed in to ${namespace}. This token cannot update rule sources. Loading rules…` : `Signed in to ${namespace}. Loading rules…`);
    const loaded = await loadClusterRules();
    if (loaded) {
      document.getElementById("cluster-dialog")?.close();
      toast(`Loaded ${namespace}.`);
    }
  } catch (error) {
    const message = error?.message || "Could not connect.";
    setClusterStatus(message, "error");
    if (/Skip TLS|certificate/i.test(message)) document.getElementById("cluster-insecure")?.focus();
  } finally {
    clusterBusy = false;
  }
}

async function reloadCluster() {
  if (clusterBusy || !clusterConnection) return;
  clusterBusy = true;
  try {
    setClusterStatus("Loading rules…");
    await checkApi(clusterConnection);
    clusterConnected = true;
    if (!clusterNamespace) clusterNamespace = await ensureNamespace(clusterConnection);
    clusterReadOnly = !(await canWrite(clusterConnection, clusterNamespace));
    const loaded = await loadClusterRules();
    if (loaded) {
      document.getElementById("cluster-dialog")?.close();
      toast(`Loaded ${clusterNamespace}.`);
    }
  } catch (error) {
    clusterConnected = false;
    setClusterStatus(error?.message || "Could not load the namespace.", "error");
    render();
  } finally {
    clusterBusy = false;
  }
}

function disconnectCluster() {
  clusterConnection = null;
  clusterConnected = false;
  clusterReadOnly = false;
  clusterEngines = [];
  clusterEngineName = "";
  clusterBaseline = [];
  clusterNamespace = "";
  clusterFileId = "";
  try {
    sessionStorage.removeItem(CLUSTER_KEY);
  } catch {
    // The tab already dropped the sign-in.
  }
  setClusterStatus("Disconnected. The open file stays in this browser.");
  render();
}

async function applyCluster() {
  if (clusterBusy || !clusterConnection || !clusterNamespace) return;
  if (!clusterFileActive()) {
    toast("Open the namespace file before applying.");
    return;
  }
  if (clusterReadOnly) {
    toast("This token cannot update rule sources.");
    return;
  }
  captureData();
  if (!commitEditing()) return;
  rememberCurrent();
  const changes = changesFromWorkspace();
  if (!changes.updated.length && !changes.deleted.length) {
    toast("Nothing to apply.");
    return;
  }
  if (changes.deleted.length) {
    const lines = changes.deleted.map((item) => `${item.kind} ${item.name}`).join("\n");
    if (!confirm(`Remove these objects from ${clusterNamespace}?\n\n${lines}`)) return;
  }
  clusterBusy = true;
  try {
    await saveChanges(clusterConnection, clusterNamespace, [...changes.updated, ...changes.deleted]);
    const label = engineActionText(currentEngine(), clusterNamespace);
    await loadClusterRules({ force: true });
    toast(label);
  } catch (error) {
    toast(error?.message || "Could not apply.");
  } finally {
    clusterBusy = false;
  }
}

function handleClusterAction(action, el) {
  if (action === "cluster") {
    openClusterDialog();
    return;
  }
  if (action === "cluster-close") {
    document.getElementById("cluster-dialog")?.close();
    return;
  }
  if (action === "cluster-mode") {
    setClusterMode(el?.dataset.mode || "token");
    return;
  }
  if (action === "cluster-connect") connectCluster();
  if (action === "cluster-load") reloadCluster();
  if (action === "cluster-disconnect") disconnectCluster();
}

async function restoreClusterSession() {
  let saved = null;
  try {
    saved = JSON.parse(sessionStorage.getItem(CLUSTER_KEY) || "null");
  } catch {
    saved = null;
  }
  if (!saved?.server) return;
  const connection = connectionFromToken(saved);
  if (connection.error) return;
  clusterConnection = connection;
  clusterNamespace = saved.namespace || connection.namespace || "";
  clusterEngineName = saved.engine || "";
  clusterReadOnly = Boolean(saved.readOnly);
  clusterEngines = Array.isArray(saved.engines) ? saved.engines : [];
  clusterBaseline = Array.isArray(saved.names) ? saved.names : [];
  const slot = saved.fileName ? state.files.find((file) => file.name === saved.fileName) : null;
  if (slot) clusterFileId = slot.id;
  if (!(await proxyAvailable())) {
    clusterConnected = false;
    render();
    return;
  }
  try {
    await checkApi(connection);
    clusterConnected = true;
  } catch {
    clusterConnected = false;
  }
  render();
}

function mergeOpenFiles() {
  closeFileMenu();
  if (state.files.length < 2) return;
  if (!canLeaveFile()) return;
  rememberCurrent();
  const entries = mergeEntries();
  const merged = mergeFileYaml(entries);
  if (!merged.yaml) {
    toast("These files have no rules to merge.");
    return;
  }
  const count = state.files.length;
  if (!confirm(`Merge ${count} open files into rule set ${merged.rulesetName}?\n\nSources stay in each file's rule set order, from the first open file to the last. The separate files are closed.`)) return;
  const keep = state.files.find((file) => file.id === state.fileId) || state.files[0];
  keep.yaml = merged.yaml;
  keep.view = { name: "order" };
  state.files = [keep];
  state.fileId = keep.id;
  activateFile(keep);
  const skipped = merged.skipped.length ? ` ${merged.skipped.length} duplicate ${merged.skipped.length === 1 ? "name was" : "names were"} left out.` : "";
  toast(`Merged ${count} files into rule set ${merged.rulesetName}.${skipped}`);
}

applyTheme(localStorage.getItem(THEME_KEY) || systemTheme());
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
  if (!localStorage.getItem(THEME_KEY)) applyTheme(systemTheme());
});

try {
  const saved = localStorage.getItem(STORE);
  if (saved) {
    const parsed = JSON.parse(saved);
    if (Array.isArray(parsed.files) && parsed.files.length) {
      state.files = parsed.files.map((file) => ({
        id: file.id,
        name: file.name || "workspace.yaml",
        yaml: file.yaml || "",
        view: file.view || { name: "overview" },
      }));
      const slot = state.files.find((file) => file.id === parsed.fileId) || state.files[0];
      applyFile(slot);
    } else if (parsed.yaml) {
      state.files = [{ id: "file-1", name: parsed.fileName || "workspace.yaml", yaml: parsed.yaml, view: { name: "overview" } }];
      applyFile(state.files[0]);
    }
  }
} catch {
  localStorage.removeItem(STORE);
}

document.getElementById("cluster-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  connectCluster();
});
document.getElementById("cluster-kubeconfig")?.addEventListener("input", fillKubeContexts);
document.getElementById("cluster-kube-file")?.addEventListener("change", async (event) => {
  const file = event.target.files?.[0];
  event.target.value = "";
  if (!file) return;
  const box = document.getElementById("cluster-kubeconfig");
  if (box) box.value = await file.text();
  setClusterMode("kubeconfig");
  fillKubeContexts();
});

render();
restoreClusterSession();
if (state.ws) toast("Restored your last session.");
