import { isBaseConfiguration } from "./catalog.js";
import { nextUid } from "./cr.js";
import { splitRules, suggestId } from "./seclang.js";

function blockingPattern() {
  return /tx\.blocking_paranoia_level=\d+/gi;
}

function detectionPattern() {
  return /tx\.detection_paranoia_level=\d+/gi;
}

function sourcesFor(ws, ruleset) {
  if (ruleset) {
    return (ruleset.sources || [])
      .map((item) => (ws?.docs || []).find((doc) => doc.kind === "RuleSource" && doc.name === item.name))
      .filter(Boolean);
  }
  return (ws?.docs || []).filter((doc) => doc.kind === "RuleSource");
}

function liveText(piece) {
  if (piece?.dirty && piece.generated != null) return piece.generated;
  return piece?.text || "";
}

function levelIn(text, pattern) {
  let found = "";
  const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
  const scan = new RegExp(pattern.source, flags);
  for (const match of String(text || "").matchAll(scan)) {
    const digits = match[0].match(/(\d+)$/);
    if (digits) found = digits[1];
  }
  return found;
}

function unsetDefault(text) {
  return /&TX:(?:blocking|detection)_paranoia_level/i.test(text) && /@eq\s+0/i.test(text);
}

export function paranoiaLevel(ws, ruleset) {
  let chosen = "";
  let fallback = "";
  for (const doc of sourcesFor(ws, ruleset)) {
    for (const piece of doc.pieces || []) {
      if (piece.type !== "rule") continue;
      const text = liveText(piece);
      const value = levelIn(text, blockingPattern()) || levelIn(text, detectionPattern());
      if (!value) continue;
      if (unsetDefault(text)) fallback = value;
      else chosen = value;
    }
  }
  const raw = Number(chosen || fallback || 1);
  if (raw < 1) return 1;
  if (raw > 4) return 4;
  return raw;
}

export function paranoiaCopy(level) {
  const n = Number(level) || 1;
  if (n <= 1) return "Level 1. The core rules run, and their scores can block the request. Stricter rules stay off.";
  if (n >= 4) return "Level 4, the highest. Every paranoia level runs, and those scores can block the request.";
  return `Level ${n}. Rules written for paranoia 1 through ${n} run, and their scores can block the request. Higher rules stay off.`;
}

function patchPiece(piece, level) {
  const before = liveText(piece);
  const next = before
    .replace(blockingPattern(), (match) => match.replace(/=\d+$/, `=${level}`))
    .replace(detectionPattern(), (match) => match.replace(/=\d+$/, `=${level}`));
  if (next === before) return false;
  piece.text = next;
  piece.generated = next;
  piece.dirty = true;
  for (const link of piece.links || []) {
    const setvars = link.actions?.setvars;
    if (!setvars) continue;
    for (let i = 0; i < setvars.length; i += 1) {
      setvars[i] = String(setvars[i])
        .replace(blockingPattern(), (match) => match.replace(/=\d+$/, `=${level}`))
        .replace(detectionPattern(), (match) => match.replace(/=\d+$/, `=${level}`));
    }
  }
  return true;
}

function paranoiaHost(docs) {
  return docs.find((doc) => /901|initialization/i.test(doc.name))
    || docs.find((doc) => isBaseConfiguration(doc.name, doc))
    || docs[0]
    || null;
}

function addParanoiaRule(ws, doc, level) {
  const id = suggestId(ws.docs);
  const text = `SecAction "id:${id},phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=${level},setvar:tx.detection_paranoia_level=${level}"`;
  const piece = splitRules(`${text}\n`).find((item) => item.type === "rule");
  if (!piece) return false;
  piece.uid = nextUid(ws);
  piece.dirty = true;
  piece.generated = piece.text;
  doc.pieces.unshift(piece);
  doc.dirty = true;
  return true;
}

// Sets detection and blocking paranoia together so rules through that level
// run and their scores count toward blocking. A detection value that copies
// the blocking level is left alone.
export function setParanoiaLevel(ws, ruleset, rawLevel) {
  const level = Number(rawLevel);
  if (!ws || ![1, 2, 3, 4].includes(level)) return [];
  const docs = sourcesFor(ws, ruleset);
  const changed = [];
  let found = false;
  for (const doc of docs) {
    let docChanged = false;
    for (const piece of doc.pieces || []) {
      if (piece.type !== "rule") continue;
      const text = liveText(piece);
      if (blockingPattern().test(text) || detectionPattern().test(text)) found = true;
      if (patchPiece(piece, level)) docChanged = true;
    }
    if (docChanged) {
      doc.dirty = true;
      changed.push(doc);
    }
  }
  if (found) return changed;
  const host = paranoiaHost(docs);
  if (!host || !addParanoiaRule(ws, host, level)) return changed;
  return [host];
}
