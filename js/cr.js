// Kubernetes custom resources used by the Coraza operator:
// RuleSource (SecLang), RuleData (phrase lists), RuleSet (order).

import { isBaseConfiguration } from "./catalog.js";
import { rulesTextFromPieces, splitRules } from "./seclang.js";

export function splitDocuments(text) {
  const docs = [];
  const re = /^---[ \t]*\r?\n/gm;
  let last = 0;
  for (const match of text.matchAll(re)) {
    docs.push(text.slice(last, match.index));
    last = match.index + match[0].length;
  }
  docs.push(text.slice(last));
  return docs;
}

function splitLines(text) {
  if (text.endsWith("\n")) return text.slice(0, -1).split("\n");
  if (text === "") return [];
  return text.split("\n");
}

function unquote(value) {
  const text = String(value ?? "").trim();
  if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'"))) {
    return text.slice(1, -1);
  }
  return text;
}

function yamlScalar(value) {
  const text = String(value ?? "");
  if (
    text === "" ||
    /[:#{}[\],&*!|>'"%@`]|^\s|\s$/.test(text) ||
    /^(true|false|null|yes|no|on|off)$/i.test(text)
  ) {
    return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  }
  return text;
}

function lineStart(lines, index) {
  let at = 0;
  for (let i = 0; i < index; i++) at += lines[i].length + 1;
  return at;
}

function lineIndexAt(lines, offset) {
  let at = 0;
  for (let i = 0; i < lines.length; i++) {
    const next = at + lines[i].length + 1;
    if (offset < next) return i;
    at = next;
  }
  return Math.max(0, lines.length - 1);
}

function decodeDouble(text, start) {
  let out = "";
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\\") {
      const next = text[i + 1];
      if (next === "\n") {
        i += 2;
        while (text[i] === " " || text[i] === "\t") i++;
        continue;
      }
      if (next === "n") out += "\n";
      else if (next === "r") out += "\r";
      else if (next === "t") out += "\t";
      else if (next === "\"") out += "\"";
      else if (next === "\\") out += "\\";
      else if (next == null) break;
      else out += next;
      i += 2;
      continue;
    }
    if (ch === "\"") return { text: out, end: i + 1 };
    if (ch === "\n") {
      out += " ";
      i++;
      while (text[i] === " " || text[i] === "\t") i++;
      continue;
    }
    out += ch;
    i++;
  }
  return { text: out, end: i };
}

function decodeSingle(text, start) {
  let out = "";
  let i = start + 1;
  while (i < text.length) {
    if (text[i] === "'" && text[i + 1] === "'") {
      out += "'";
      i += 2;
      continue;
    }
    if (text[i] === "'") return { text: out, end: i + 1 };
    if (text[i] === "\n") {
      let breaks = 0;
      while (text[i] === "\n") {
        breaks++;
        i++;
      }
      while (text[i] === " " || text[i] === "\t") i++;
      out += breaks > 1 ? "\n".repeat(breaks - 1) : " ";
      continue;
    }
    out += text[i];
    i++;
  }
  return { text: out, end: i };
}

function decodeQuoted(text, start) {
  if (text[start] === "\"") return decodeDouble(text, start);
  if (text[start] === "'") return decodeSingle(text, start);
  return { text: "", end: start };
}

export function unwrapList(text) {
  const lines = splitLines(text.endsWith("\n") ? text : `${text}\n`);
  const isList = lines.some((line) => line === "items:") && lines.some((line) => /^kind:\s*List\s*$/.test(line));
  if (!isList) return null;
  const docs = [];
  let current = null;
  let inItems = false;
  let itemIndent = null;
  for (const line of lines) {
    if (!inItems) {
      if (line === "items:") inItems = true;
      continue;
    }
    if (itemIndent == null) {
      if (line.trim() === "") continue;
      const mark = line.match(/^(\s*)- (.*)$/);
      if (!mark) return null;
      itemIndent = mark[1].length;
      current = [mark[2]];
      continue;
    }
    const marker = `${" ".repeat(itemIndent)}- `;
    if (line.startsWith(marker)) {
      if (current) docs.push(current.join("\n"));
      current = [line.slice(marker.length)];
      continue;
    }
    if (line.trim() !== "" && line.search(/\S/) <= itemIndent) break;
    if (!current) continue;
    const dedent = itemIndent + 2;
    if (line.trim() === "") current.push("");
    else if (line.startsWith(" ".repeat(dedent))) current.push(line.slice(dedent));
    else current.push(line);
  }
  if (current) docs.push(current.join("\n"));
  if (!docs.length) return null;
  return docs.map((doc) => (doc.endsWith("\n") ? doc : `${doc}\n`)).join("---\n");
}

export function extractLiteral(lines, start) {
  let probe = start;
  while (probe < lines.length && lines[probe].trim() === "") probe++;
  if (probe >= lines.length) return { text: "", end: lines.length };
  const indent = lines[probe].search(/\S/);
  const out = [];
  let end = start;
  for (; end < lines.length; end++) {
    const line = lines[end];
    if (line.trim() === "") {
      out.push("");
      continue;
    }
    if (line.search(/\S/) < indent) break;
    out.push(line.slice(indent));
  }
  return { text: out.length ? `${out.join("\n")}\n` : "", end };
}

function parseHeader(original) {
  const lines = splitLines(original);
  let apiVersion = "";
  let kind = "";
  let name = "";
  let namespace = "";
  const annotations = {};
  let section = "";
  let inAnnotations = false;
  for (const line of lines) {
    if (/^spec:\s*$/.test(line)) break;
    const top = line.match(/^([A-Za-z][A-Za-z0-9]*):\s*(.*)$/);
    if (top && !line.startsWith(" ")) {
      section = top[1];
      inAnnotations = false;
      if (top[1] === "apiVersion") apiVersion = unquote(top[2]);
      if (top[1] === "kind") kind = unquote(top[2]);
      continue;
    }
    if (section !== "metadata") continue;
    const meta = line.match(/^  ([A-Za-z0-9_.-]+):\s*(.*)$/);
    if (meta) {
      inAnnotations = meta[1] === "annotations";
      if (meta[1] === "name") name = unquote(meta[2]);
      if (meta[1] === "namespace") namespace = unquote(meta[2]);
      continue;
    }
    if (inAnnotations) {
      const ann = line.match(/^    ([^:]+):\s*(.*)$/);
      if (ann) annotations[unquote(ann[1].trim())] = unquote(ann[2]);
    }
  }
  return { apiVersion, kind, name, namespace, annotations };
}

function scalarAt(original, lines, index, mark) {
  const at = lineStart(lines, index) + mark;
  const decoded = decodeQuoted(original, at);
  const text = decoded.text.endsWith("\n") || decoded.text === "" ? decoded.text : `${decoded.text}\n`;
  return { text, line: lineIndexAt(lines, decoded.end) };
}

function extractRules(original) {
  const lines = splitLines(original);
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*rules:\s*\|[+-]?\s*$/.test(lines[i])) return extractLiteral(lines, i + 1).text;
    const quoted = lines[i].match(/^\s*rules:\s*(['"])/);
    if (quoted) return scalarAt(original, lines, i, quoted.index + quoted[0].length - 1).text;
  }
  return "";
}

function extractFiles(original) {
  const lines = splitLines(original);
  const files = [];
  let inFiles = false;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*files:\s*$/.test(lines[i])) {
      inFiles = true;
      continue;
    }
    if (!inFiles) continue;
    const key = lines[i].match(/^    ([^:\n]+):\s*\|[+-]?\s*$/);
    if (key) {
      const block = extractLiteral(lines, i + 1);
      files.push({ name: unquote(key[1].trim()), text: block.text, dirty: false, generated: null });
      i = block.end - 1;
      continue;
    }
    const quoted = lines[i].match(/^    ([^:\n]+):\s*(['"])/);
    if (!quoted) continue;
    const block = scalarAt(original, lines, i, quoted.index + quoted[0].length - 1);
    files.push({ name: unquote(quoted[1].trim()), text: block.text, dirty: false, generated: null });
    i = block.line;
  }
  return files;
}

function extractRuleSet(original) {
  const sources = [];
  const data = [];
  let section = "";
  for (const line of splitLines(original)) {
    if (/^\s*sources:\s*$/.test(line)) {
      section = "sources";
      continue;
    }
    if (/^\s*data:\s*$/.test(line)) {
      section = "data";
      continue;
    }
    const item = line.match(/^\s*-\s*name:\s*(.+?)\s*$/);
    if (!item) {
      if (line.trim() && !line.trim().startsWith("-") && !line.startsWith(" ")) section = "";
      continue;
    }
    const name = unquote(item[1]);
    if (section === "data") data.push({ name });
    else if (section === "sources") sources.push({ name });
  }
  return { sources, data };
}

function parseDocument(original) {
  const header = parseHeader(original);
  const doc = {
    originalText: original,
    dirty: false,
    apiVersion: header.apiVersion || "waf.k8s.coraza.io/v1alpha1",
    kind: header.kind || "Unknown",
    name: header.name || "unnamed",
    namespace: header.namespace || "",
    annotations: header.annotations,
    pieces: [],
    files: [],
    sources: [],
    data: [],
  };
  if (doc.kind === "RuleSource") doc.pieces = splitRules(extractRules(original));
  else if (doc.kind === "RuleData") doc.files = extractFiles(original);
  else if (doc.kind === "RuleSet") {
    const lists = extractRuleSet(original);
    doc.sources = lists.sources;
    doc.data = lists.data;
  }
  return doc;
}

export function parseWorkspace(text) {
  const source = unwrapList(text) ?? text;
  const docs = splitDocuments(source).map(parseDocument).filter((doc) => doc.originalText.trim());
  let n = 1;
  for (const doc of docs) {
    doc.id = `d${n++}`;
    for (const piece of doc.pieces) {
      if (piece.type === "rule") piece.uid = `p${n++}`;
    }
    for (const file of doc.files) file.uid = `f${n++}`;
  }
  return { original: text, docs, nextId: n };
}

export function nextUid(ws, prefix = "p") {
  const id = `${prefix}${ws.nextId++}`;
  return id;
}

function renderMeta(doc) {
  let out = `  name: ${yamlScalar(doc.name)}\n`;
  if (doc.namespace) out += `  namespace: ${yamlScalar(doc.namespace)}\n`;
  const keys = Object.keys(doc.annotations || {});
  if (keys.length) {
    out += "  annotations:\n";
    for (const key of keys) {
      out += `    ${key}: ${yamlScalar(doc.annotations[key])}\n`;
    }
  }
  return out;
}

function indentBlock(text, spaces) {
  const pad = " ".repeat(spaces);
  const normalized = text === "" || text.endsWith("\n") ? text : `${text}\n`;
  return normalized
    .split("\n")
    .map((line, index, all) => {
      if (index === all.length - 1 && line === "") return "";
      if (line === "") return "";
      return pad + line;
    })
    .join("\n");
}

function emitRuleSource(doc) {
  const rules = rulesTextFromPieces(doc.pieces);
  const body = indentBlock(rules, 4);
  return (
    `apiVersion: ${doc.apiVersion}\n` +
    `kind: RuleSource\n` +
    `metadata:\n${renderMeta(doc)}` +
    `spec:\n  rules: |\n${body.endsWith("\n") || body === "" ? body : `${body}\n`}`
  );
}

function emitRuleData(doc) {
  let body = "";
  for (const file of doc.files) {
    const text = file.dirty ? file.generated : file.text;
    body += `    ${file.name}: |\n${indentBlock(text, 6)}`;
  }
  return (
    `apiVersion: ${doc.apiVersion}\n` +
    `kind: RuleData\n` +
    `metadata:\n${renderMeta(doc)}` +
    `spec:\n  files:\n${body}`
  );
}

function emitRuleSet(doc) {
  let spec = "spec:\n  sources:\n";
  for (const source of doc.sources) spec += `    - name: ${source.name}\n`;
  if (doc.data?.length) {
    spec += "  data:\n";
    for (const item of doc.data) spec += `    - name: ${item.name}\n`;
  }
  return `apiVersion: ${doc.apiVersion}\nkind: RuleSet\nmetadata:\n${renderMeta(doc)}${spec}`;
}

export function singleRuleSource(name, rules, apiVersion = "waf.k8s.coraza.io/v1alpha1") {
  const text = String(rules || "").replace(/\s*$/, "\n");
  const body = indentBlock(text, 4);
  return (
    `apiVersion: ${apiVersion}\n` +
    `kind: RuleSource\n` +
    `metadata:\n  name: ${yamlScalar(name)}\n` +
    `spec:\n  rules: |\n${body}`
  );
}

export function injectYaml({ name, rules, apiVersion = "waf.k8s.coraza.io/v1alpha1", ruleset = null }) {
  const sources = (ruleset?.sources || []).map((item) => ({ name: item.name }));
  if (!sources.some((item) => item.name === name)) {
    const after = sources.findIndex((item) => item.name === "base-rules");
    sources.splice(after >= 0 ? after + 1 : sources.length, 0, { name });
  }
  const setName = ruleset?.name || `${name}-ruleset`;
  const set = emitRuleSet({
    apiVersion: ruleset?.apiVersion || apiVersion,
    name: setName,
    namespace: ruleset?.namespace || "",
    annotations: ruleset?.annotations || {},
    sources,
    data: ruleset?.data || [],
  });
  return `# RuleSource ${name} and the RuleSet ${setName} that runs it.\n${singleRuleSource(name, rules, apiVersion)}---\n${set}`;
}

function docChanged(doc) {
  return Boolean(
    doc.dirty
    || (doc.pieces || []).some((piece) => piece.dirty)
    || (doc.files || []).some((file) => file.dirty),
  );
}

export function emitDoc(doc) {
  if (!docChanged(doc) && doc.originalText != null) return doc.originalText;
  if (doc.kind === "RuleSource") return emitRuleSource(doc);
  if (doc.kind === "RuleData") return emitRuleData(doc);
  if (doc.kind === "RuleSet") return emitRuleSet(doc);
  return doc.originalText || "";
}

export function specForDoc(doc) {
  if (doc?.kind === "RuleSource") return { rules: rulesTextFromPieces(doc.pieces || []) };
  if (doc?.kind === "RuleSet") {
    const spec = {
      sources: (doc.sources || []).filter((item) => item?.name).map((item) => ({ name: item.name })),
    };
    const data = (doc.data || []).filter((item) => item?.name).map((item) => ({ name: item.name }));
    if (data.length) spec.data = data;
    return spec;
  }
  if (doc?.kind === "RuleData") {
    const files = {};
    for (const file of doc.files || []) files[file.name] = file.dirty && file.generated != null ? file.generated : file.text;
    return { files };
  }
  return null;
}

// A full object replace keeps fields the studio does not edit, such as
// emptyRulesPolicy. Omitting RuleSet data clears it. RuleData files replace
// the map, so a removed file does not stay behind from the live object.
export function mergeResourceSpec(kind, liveSpec, nextSpec) {
  const spec = { ...(liveSpec || {}), ...(nextSpec || {}) };
  if (kind === "RuleSet") {
    if (Array.isArray(nextSpec?.sources)) spec.sources = nextSpec.sources.map((item) => ({ ...item }));
    if (nextSpec && Object.prototype.hasOwnProperty.call(nextSpec, "data")) {
      spec.data = nextSpec.data.map((item) => ({ ...item }));
    } else {
      delete spec.data;
    }
  }
  if (kind === "RuleData" && nextSpec?.files && typeof nextSpec.files === "object") {
    spec.files = { ...nextSpec.files };
  }
  return spec;
}

export function phraseFileName(value) {
  const name = String(value || "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$/.test(name)) return "";
  return name;
}

export function phraseBody(value) {
  const text = String(value || "").replace(/\r\n/g, "\n").replace(/^\uFEFF/, "");
  if (!text.trim()) return "";
  return text.endsWith("\n") ? text : `${text}\n`;
}

// RuleSource.spec.rules has minLength 1. An empty string is rejected and the object stays.
export function sourceRulesBlank(doc) {
  return doc?.kind === "RuleSource" && !rulesTextFromPieces(doc.pieces || []).trim();
}

function rulesetNamesBlank(doc) {
  return doc?.kind === "RuleSet" && !(doc.sources || []).some((item) => String(item?.name || "").trim());
}

export function classifyClusterEdits(updatedDocs, deletedDocs) {
  const deleted = [];
  const seen = new Set();
  const pushDeleted = (doc) => {
    const kind = doc?.kind;
    const name = doc?.name;
    if (!kind || !name) return;
    const key = `${kind}/${name}`;
    if (seen.has(key)) return;
    seen.add(key);
    deleted.push({ kind, name, deleted: true });
  };
  for (const doc of deletedDocs || []) pushDeleted(doc);
  const updated = [];
  for (const doc of updatedDocs || []) {
    if (!doc?.kind || !doc?.name || seen.has(`${doc.kind}/${doc.name}`)) continue;
    if (sourceRulesBlank(doc) || rulesetNamesBlank(doc)) {
      pushDeleted(doc);
      continue;
    }
    const spec = specForDoc(doc);
    if (!spec) continue;
    if (doc.kind === "RuleSource" && !String(spec.rules || "").trim()) {
      pushDeleted(doc);
      continue;
    }
    if (doc.kind === "RuleSet" && !(spec.sources || []).length) {
      pushDeleted(doc);
      continue;
    }
    updated.push({ kind: doc.kind, name: doc.name, spec });
  }
  updated.sort((left, right) => (left.kind === "RuleSet" ? 1 : 0) - (right.kind === "RuleSet" ? 1 : 0));
  return { updated, deleted };
}

export function fileSourceOrder(ws) {
  const names = [];
  const seen = new Set();
  const push = (name) => {
    if (!name || seen.has(name)) return;
    seen.add(name);
    names.push(name);
  };
  for (const doc of ws?.docs || []) {
    if (doc.kind !== "RuleSet") continue;
    for (const source of doc.sources || []) push(source.name);
  }
  for (const doc of ws?.docs || []) {
    if (doc.kind === "RuleSource") push(doc.name);
  }
  return names;
}

export function mergeFileYaml(entries) {
  const parsed = (entries || []).map((entry) => ({
    name: entry?.name || "workspace.yaml",
    prefer: Boolean(entry?.prefer),
    ws: parseWorkspace(entry?.yaml || ""),
  })).filter((entry) => entry.ws.docs.length);
  const bySource = new Map();
  const byData = new Map();
  const skipped = [];
  for (const entry of parsed) {
    for (const doc of entry.ws.docs) {
      if (doc.kind === "RuleSource") {
        if (bySource.has(doc.name)) skipped.push({ kind: "RuleSource", name: doc.name, file: entry.name });
        else bySource.set(doc.name, doc);
      } else if (doc.kind === "RuleData") {
        if (byData.has(doc.name)) skipped.push({ kind: "RuleData", name: doc.name, file: entry.name });
        else byData.set(doc.name, doc);
      }
    }
  }
  const sources = [];
  const seen = new Set();
  const take = (name) => {
    if (!name || seen.has(name) || !bySource.has(name)) return;
    seen.add(name);
    sources.push(name);
  };
  for (const entry of parsed) {
    for (const name of fileSourceOrder(entry.ws)) take(name);
  }
  const data = [];
  const seenData = new Set();
  const takeData = (name) => {
    if (!name || seenData.has(name) || !byData.has(name)) return;
    seenData.add(name);
    data.push(name);
  };
  for (const entry of parsed) {
    for (const doc of entry.ws.docs) {
      if (doc.kind !== "RuleSet") continue;
      for (const item of doc.data || []) takeData(item.name);
    }
  }
  for (const name of byData.keys()) takeData(name);
  const preferred = parsed.find((entry) => entry.prefer);
  const picked = preferred?.ws.docs.find((doc) => doc.kind === "RuleSet")
    || parsed.flatMap((entry) => entry.ws.docs).find((doc) => doc.kind === "RuleSet");
  const ruleset = {
    apiVersion: picked?.apiVersion || "waf.k8s.coraza.io/v1alpha1",
    name: picked?.name || "custom-ruleset",
    namespace: picked?.namespace || "",
    annotations: { ...(picked?.annotations || {}) },
    sources: sources.map((name) => ({ name })),
    data: data.map((name) => ({ name })),
    dirty: true,
    originalText: "",
  };
  const chunks = [
    ...sources.map((name) => emitDoc(bySource.get(name)).trim()),
    ...data.map((name) => emitDoc(byData.get(name)).trim()),
    emitRuleSet(ruleset).trim(),
  ].filter(Boolean);
  return {
    yaml: chunks.length ? `${chunks.join("\n---\n")}\n` : "",
    rulesetName: ruleset.name,
    sources,
    data,
    skipped,
    fileCount: parsed.length,
  };
}

export function serializeWorkspace(ws) {
  if (!ws.docs.some(docChanged)) return ws.original;
  return ws.docs.map(emitDoc).join("---\n");
}

export function workspaceDirty(ws) {
  return Boolean(ws && ws.docs.some(docChanged));
}

export function findDoc(ws, id) {
  return ws.docs.find((doc) => doc.id === id) || null;
}

export function findPiece(doc, uid) {
  return doc?.pieces?.find((piece) => piece.uid === uid) || null;
}

export function insertPiece(doc, piece) {
  const last = doc.pieces.at(-1);
  if (last && last.type === "gap" && last.text === "") doc.pieces.splice(doc.pieces.length - 1, 0, piece);
  else doc.pieces.push(piece);
  doc.dirty = true;
}

export function slugify(name) {
  let text = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
  if (!text) text = "custom-rules";
  if (!/^[a-z]/.test(text)) text = `r-${text}`.slice(0, 63);
  return text;
}

export function blankSource(ws, name) {
  const doc = {
    id: nextUid(ws, "d"),
    originalText: "",
    dirty: true,
    apiVersion: "waf.k8s.coraza.io/v1alpha1",
    kind: "RuleSource",
    name,
    namespace: "",
    annotations: {},
    pieces: [{ type: "gap", text: "" }],
    files: [],
    sources: [],
    data: [],
  };
  const rulesetAt = ws.docs.findIndex((item) => item.kind === "RuleSet");
  if (rulesetAt >= 0) ws.docs.splice(rulesetAt, 0, doc);
  else ws.docs.push(doc);
  return doc;
}

export function ensureRuleSet(ws) {
  const existing = ws.docs.find((doc) => doc.kind === "RuleSet");
  if (existing) return existing;
  const doc = {
    id: nextUid(ws, "d"),
    originalText: "",
    dirty: true,
    apiVersion: "waf.k8s.coraza.io/v1alpha1",
    kind: "RuleSet",
    name: "custom-ruleset",
    namespace: "",
    annotations: {},
    pieces: [],
    files: [],
    sources: ws.docs.filter((item) => item.kind === "RuleSource").map((item) => ({ name: item.name })),
    data: ws.docs.filter((item) => item.kind === "RuleData").map((item) => ({ name: item.name })),
  };
  ws.docs.push(doc);
  return doc;
}

export function removeSource(ws, doc) {
  const index = ws.docs.findIndex((item) => item.id === doc.id);
  if (index >= 0) ws.docs.splice(index, 1);
  for (const ruleset of ws.docs) {
    if (ruleset.kind !== "RuleSet") continue;
    const next = (ruleset.sources || []).filter((item) => item.name !== doc.name);
    if (next.length !== ruleset.sources.length) {
      ruleset.sources = next;
      ruleset.dirty = true;
    }
  }
}

export function uniqueSourceName(ws, base) {
  const taken = new Set(ws.docs.map((doc) => doc.name).filter(Boolean));
  const root = slugify(base).slice(0, 50);
  if (!taken.has(root)) return root;
  let n = 2;
  while (taken.has(`${root}-${n}`) && n < 100) n += 1;
  return `${root}-${n}`.slice(0, 63);
}

export function blankRuleData(ws, name) {
  const doc = {
    id: nextUid(ws, "d"),
    originalText: "",
    dirty: true,
    apiVersion: "waf.k8s.coraza.io/v1alpha1",
    kind: "RuleData",
    name,
    namespace: "",
    annotations: {},
    pieces: [],
    files: [],
    sources: [],
    data: [],
  };
  const rulesetAt = ws.docs.findIndex((item) => item.kind === "RuleSet");
  if (rulesetAt >= 0) ws.docs.splice(rulesetAt, 0, doc);
  else ws.docs.push(doc);
  return doc;
}

export function addDataFile(ws, doc, name, text) {
  const body = phraseBody(text);
  const file = { uid: nextUid(ws, "f"), name, text: body, dirty: true, generated: body };
  doc.files.push(file);
  doc.dirty = true;
  return file;
}

export function attachData(ruleset, name) {
  if (!ruleset || ruleset.kind !== "RuleSet" || !name) return false;
  const data = ruleset.data || [];
  if (data.some((item) => item.name === name)) return false;
  ruleset.data = [...data, { name }];
  ruleset.dirty = true;
  return true;
}

export function detachData(ruleset, name) {
  if (!ruleset || ruleset.kind !== "RuleSet" || !name) return false;
  const data = ruleset.data || [];
  const next = data.filter((item) => item.name !== name);
  if (next.length === data.length) return false;
  ruleset.data = next;
  ruleset.dirty = true;
  return true;
}

function detachPiece(doc, piece) {
  const index = doc.pieces.findIndex((item) => item.uid === piece.uid);
  if (index < 0) return null;
  const [removed] = doc.pieces.splice(index, 1);
  doc.dirty = true;
  return removed;
}

function sourceHasRules(doc) {
  return (doc.pieces || []).some((item) => item.type === "rule");
}

export function movePiece(ws, from, piece, to) {
  if (!from || !to || from.id === to.id) return null;
  const removed = detachPiece(from, piece);
  if (!removed) return null;
  insertPiece(to, removed);
  if (!sourceHasRules(from)) removeSource(ws, from);
  return removed;
}

export function extractPiece(ws, from, piece, rulesetName = "") {
  const id = piece.links?.[0]?.actions?.id;
  const name = uniqueSourceName(ws, id ? `${from.name}-${id}` : `${from.name}-rule`);
  const ruleset = rulesetName
    ? ws.docs.find((doc) => doc.kind === "RuleSet" && doc.name === rulesetName)
    : ws.docs.find((doc) => doc.kind === "RuleSet");
  const at = ruleset ? ruleset.sources.findIndex((item) => item.name === from.name) : -1;
  const to = blankSource(ws, name);
  const removed = movePiece(ws, from, piece, to);
  if (!removed) {
    removeSource(ws, to);
    return null;
  }
  if (at >= 0 && ruleset && !ruleset.sources.some((item) => item.name === name)) {
    const fromStill = ruleset.sources.findIndex((item) => item.name === from.name);
    const insertAt = fromStill >= 0 ? fromStill + 1 : Math.min(at, ruleset.sources.length);
    ruleset.sources.splice(insertAt, 0, { name });
    ruleset.dirty = true;
  }
  return to;
}

export function placeInRuleSet(ws, name, { after = "", ruleset = "" } = {}) {
  const named = ruleset ? ws.docs.find((doc) => doc.kind === "RuleSet" && doc.name === ruleset) : null;
  const target = named || (ruleset ? null : ensureRuleSet(ws));
  if (!target) return null;
  if (target.sources.some((item) => item.name === name)) return target;
  const sources = target.sources;
  let at;
  if (after) {
    const index = sources.findIndex((item) => item.name === after);
    at = index >= 0 ? index + 1 : sources.length;
  } else {
    let lastBase = -1;
    const sourceDoc = (sourceName) => (ws.docs || []).find((doc) => doc.kind === "RuleSource" && doc.name === sourceName) || null;
    sources.forEach((item, index) => {
      if (isBaseConfiguration(item.name, sourceDoc(item.name))) lastBase = index;
    });
    at = isBaseConfiguration(name, sourceDoc(name)) || lastBase >= 0 ? lastBase + 1 : sources.length;
  }
  sources.splice(at, 0, { name });
  target.dirty = true;
  return target;
}
