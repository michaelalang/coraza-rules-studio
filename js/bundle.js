import { serializeLinks } from "./seclang.js";

// CRS detection rules use the disruptive action "block". The request is denied
// later, when the anomaly score crosses the threshold. Rules without a score
// variable still use that action, so the bundle switch treats every "block"
// rule as scoring and remembers the ones that had no score.
const ANOMALY = /(?:inbound|outbound)_anomaly_score/;
const WAS_BLOCK = "studio/was-block";

function linkScores(link) {
  return (link?.actions?.setvars || []).some((item) => ANOMALY.test(item));
}

function wasBlock(link) {
  return (link?.actions?.tags || []).includes(WAS_BLOCK);
}

export function bundleMode(doc) {
  let scoring = 0;
  let blocking = 0;
  for (const piece of doc?.pieces || []) {
    if (piece.type !== "rule") continue;
    for (const link of piece.links || []) {
      const disruptive = link?.actions?.disruptive;
      if (disruptive === "block") scoring += 1;
      else if (disruptive === "deny" && (linkScores(link) || wasBlock(link))) blocking += 1;
    }
  }
  return { scoring, blocking };
}

export function bundleModeSummary(doc) {
  const mode = bundleMode(doc);
  let note = "";
  if (mode.scoring && !mode.blocking) {
    note = " A match adds to the anomaly score. Block on match switches every scoring rule in this source to deny the request immediately.";
  } else if (mode.blocking && !mode.scoring) {
    note = " A match blocks the request. Score on match switches every blocking rule in this source back to anomaly scoring.";
  } else if (mode.scoring && mode.blocking) {
    note = " Some rules add to the anomaly score and some block immediately. Each switch applies to every rule in this source that is in the other mode.";
  }
  return { ...mode, note };
}

// Returns how many rules changed. Scaffolding, setup, and rules that do not
// score stay as they were, including their original text.
export function setBundleMode(doc, mode) {
  if (!doc || (mode !== "block" && mode !== "score")) return 0;
  let changed = 0;
  for (const piece of doc.pieces || []) {
    if (piece.type !== "rule") continue;
    let pieceChanged = false;
    for (const link of piece.links || []) {
      const actions = link?.actions;
      if (!actions) continue;
      if (mode === "block" && actions.disruptive === "block") {
        actions.disruptive = "deny";
        actions.disruptiveValue = "";
        if (!actions.status) actions.status = "403";
        if (!linkScores(link) && !wasBlock(link)) actions.tags = [...(actions.tags || []), WAS_BLOCK];
        pieceChanged = true;
      } else if (mode === "score" && actions.disruptive === "deny" && (linkScores(link) || wasBlock(link))) {
        actions.disruptive = "block";
        actions.disruptiveValue = "";
        actions.status = "";
        actions.tags = (actions.tags || []).filter((tag) => tag !== WAS_BLOCK);
        pieceChanged = true;
      }
    }
    if (!pieceChanged) continue;
    const text = serializeLinks(piece.links);
    piece.generated = text;
    piece.text = text;
    piece.dirty = true;
    changed += 1;
  }
  if (changed) doc.dirty = true;
  return changed;
}
