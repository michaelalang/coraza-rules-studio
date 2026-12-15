// Learning mode is a trailing SecRuleEngine DetectionOnly. Block and drop stay
// in the rules. Set sharp removes that override and the stored engine value
// applies again.

import { blankSource, nextUid, removeSource, uniqueSourceName } from "./cr.js";
import { rulesTextFromPieces, splitRules } from "./seclang.js";

const MARKER = "rule-studio-learning";
const STORED = "rule-studio-enforcement:";

function sourceText(doc) {
  return rulesTextFromPieces(doc?.pieces || []);
}

export function isLearningSource(doc) {
  return sourceText(doc).includes(`# ${MARKER}`);
}

function sourcesOf(ws, ruleset) {
  return (ruleset?.sources || []).map((item) => (ws?.docs || []).find((doc) => doc.kind === "RuleSource" && doc.name === item.name) || null);
}

function engineDirectives(doc) {
  return (doc?.pieces || []).filter((piece) => piece.type === "rule" && piece.links?.[0]?.kind === "config" && piece.links[0].directive === "SecRuleEngine");
}

function directiveValue(piece) {
  return String(piece.links?.[0]?.argsRaw || "").trim().replace(/^["']|["']$/g, "");
}

function storedValue(doc) {
  const match = sourceText(doc).match(new RegExp(`# ${STORED}\\s*(\\S+)`));
  return match ? match[1] : "";
}

export function engineEnforcement(ws, ruleset) {
  let sharp = "";
  let learning = false;
  let stored = "";
  for (const doc of sourcesOf(ws, ruleset)) {
    if (!doc) continue;
    if (isLearningSource(doc)) {
      learning = true;
      stored = storedValue(doc) || stored;
      continue;
    }
    for (const piece of engineDirectives(doc)) sharp = directiveValue(piece) || sharp;
  }
  return {
    learning,
    mode: learning ? "DetectionOnly" : (sharp || "unset"),
    stored: stored || sharp || "On",
  };
}

function writeDirective(piece, value) {
  const next = String(piece.text || "").replace(/SecRuleEngine\s+\S+/, `SecRuleEngine ${value}`);
  piece.text = next;
  piece.generated = next;
  piece.dirty = true;
  if (piece.links?.[0]) piece.links[0].argsRaw = value;
}

function ensureSharpDirective(ws, ruleset, value) {
  const docs = sourcesOf(ws, ruleset).filter((doc) => doc && !isLearningSource(doc));
  let last = null;
  let lastDoc = null;
  for (const doc of docs) {
    for (const piece of engineDirectives(doc)) {
      last = piece;
      lastDoc = doc;
    }
  }
  if (last) {
    if (directiveValue(last) !== value) {
      writeDirective(last, value);
      lastDoc.dirty = true;
    }
    return lastDoc;
  }
  const host = docs[0];
  if (!host) return null;
  const piece = splitRules(`SecRuleEngine ${value}\n`).find((item) => item.type === "rule");
  if (!piece) return host;
  piece.uid = nextUid(ws);
  piece.dirty = true;
  piece.generated = piece.text;
  host.pieces.unshift(piece);
  host.dirty = true;
  return host;
}

export function setEngineMode(ws, ruleset, mode) {
  const allowed = new Set(["On", "DetectionOnly", "Off"]);
  if (!ws || !ruleset || !allowed.has(mode)) return { updated: [], deleted: [] };
  const updated = [];
  const deleted = [];
  const info = engineEnforcement(ws, ruleset);
  if (info.learning && mode !== "DetectionOnly") {
    const turned = setEngineLearning(ws, ruleset, false);
    updated.push(...(turned.updated || []));
    deleted.push(...(turned.deleted || []));
  }
  if (engineEnforcement(ws, ruleset).mode === mode) return { updated, deleted };
  const host = ensureSharpDirective(ws, ruleset, mode);
  if (host && !updated.includes(host)) updated.push(host);
  if (ruleset.dirty && !updated.includes(ruleset)) updated.push(ruleset);
  return { updated, deleted };
}

export function setEngineLearning(ws, ruleset, enabled) {
  const updated = [];
  const deleted = [];
  if (!ws || !ruleset) return { ruleset: null, updated, deleted };
  const info = engineEnforcement(ws, ruleset);
  if (enabled) {
    const existing = sourcesOf(ws, ruleset).find((doc) => doc && isLearningSource(doc));
    if (existing) {
      const index = ruleset.sources.findIndex((item) => item.name === existing.name);
      if (index >= 0 && index !== ruleset.sources.length - 1) {
        const [item] = ruleset.sources.splice(index, 1);
        ruleset.sources.push(item);
        ruleset.dirty = true;
        updated.push(ruleset);
      }
      return { ruleset, updated, deleted };
    }
    const stored = info.mode === "unset" ? "On" : info.mode;
    const doc = blankSource(ws, uniqueSourceName(ws, `studio-learning-${ruleset.name}`));
    doc.namespace = ruleset.namespace || "";
    doc.pieces = splitRules(`# ${MARKER}\n# ${STORED} ${stored}\nSecRuleEngine DetectionOnly\n`);
    for (const piece of doc.pieces) {
      if (piece.type === "rule") {
        piece.uid = nextUid(ws);
        piece.dirty = true;
        piece.generated = piece.text;
      }
    }
    doc.dirty = true;
    doc.originalText = "";
    ruleset.sources.push({ name: doc.name });
    ruleset.dirty = true;
    updated.push(doc, ruleset);
    return { ruleset, updated, deleted };
  }
  const learning = sourcesOf(ws, ruleset).find((doc) => doc && isLearningSource(doc));
  const stored = learning ? (storedValue(learning) || "On") : (info.mode === "DetectionOnly" ? "On" : (info.stored || "On"));
  if (learning) {
    ruleset.sources = ruleset.sources.filter((item) => item.name !== learning.name);
    ruleset.dirty = true;
    updated.push(ruleset);
    const stillUsed = (ws.docs || []).some((doc) => doc.kind === "RuleSet" && doc !== ruleset && (doc.sources || []).some((item) => item.name === learning.name));
    if (!stillUsed) {
      removeSource(ws, learning);
      deleted.push(learning);
    }
  }
  const host = ensureSharpDirective(ws, ruleset, stored === "DetectionOnly" ? "On" : stored);
  if (host && !updated.includes(host)) updated.push(host);
  return { ruleset, updated, deleted };
}

function copiedPieces(ws, doc) {
  const pieces = splitRules(sourceText(doc));
  for (const piece of pieces) {
    if (piece.type === "rule") {
      piece.uid = nextUid(ws);
      piece.dirty = true;
      piece.generated = piece.text;
    }
  }
  return pieces;
}

export function cloneAppliedRules(ws, ruleset, requestedName = "") {
  const name = uniqueSourceName(ws, requestedName || `${ruleset.name}-copy`);
  const names = new Map();
  const sources = [];
  for (const item of ruleset.sources || []) {
    const doc = (ws.docs || []).find((entry) => entry.kind === "RuleSource" && entry.name === item.name);
    if (!doc) {
      names.set(item.name, item.name);
      continue;
    }
    const copy = blankSource(ws, uniqueSourceName(ws, `${item.name}-${name}`));
    copy.namespace = doc.namespace || ruleset.namespace || "";
    copy.annotations = { ...(doc.annotations || {}) };
    copy.pieces = copiedPieces(ws, doc);
    copy.dirty = true;
    copy.originalText = "";
    names.set(item.name, copy.name);
    sources.push(copy);
  }
  const copy = {
    id: nextUid(ws, "d"),
    originalText: "",
    dirty: true,
    apiVersion: ruleset.apiVersion || "waf.k8s.coraza.io/v1alpha1",
    kind: "RuleSet",
    name,
    namespace: ruleset.namespace || "",
    annotations: { ...(ruleset.annotations || {}) },
    pieces: [],
    files: [],
    sources: (ruleset.sources || []).map((item) => ({ name: names.get(item.name) || item.name })),
    data: (ruleset.data || []).map((item) => ({ name: item.name })),
  };
  ws.docs.push(copy);
  return { ruleset: copy, sources };
}
