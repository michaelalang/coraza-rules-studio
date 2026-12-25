import { CONFIG_TITLES, isBaseConfiguration } from "./catalog.js";
import { blankSource, insertPiece, nextUid, placeInRuleSet } from "./cr.js";
import { splitRules } from "./seclang.js";

const PHASES = [
  ["1", "On headers", "Runs before the body is read."],
  ["2", "On the body", "Runs after parameters are parsed."],
  ["3", "On the response", "Runs on response headers."],
  ["4", "On the response body", "Runs when the response body is read."],
  ["5", "At logging", "Runs while the audit log is written."],
];

const onOff = [["On", "On", "Turn this on."], ["Off", "Off", "Turn this off."]];

// Directives Coraza accepts as engine configuration. SecRule, SecAction, and
// the remove/update directives stay rules. SecUploadDir is left out because
// the Wasm build rejects it.
export const ENGINE_SETTINGS = [
  { directive: "SecRuleEngine", group: "Engine", detail: "Enforce, watch, or turn the engine off.", value: "On", choices: [["On", "Enforce", "Matches can block."], ["DetectionOnly", "Watch", "Matches are logged and allowed."], ["Off", "Off", "Rules are not evaluated."]] },
  { directive: "SecDefaultAction", group: "Engine", detail: "The action a rule uses when it does not name one.", value: "", repeat: "phase" },
  { directive: "SecComponentSignature", group: "Engine", detail: "Name reported with the rules.", value: "rules-studio" },
  { directive: "SecServerSignature", group: "Engine", detail: "Server name the engine reports.", value: "rules-studio" },
  { directive: "SecWebAppID", group: "Engine", detail: "Separates persistent collections per application.", value: "default" },
  { directive: "SecSensorID", group: "Engine", detail: "Name written into audit records.", value: "rules-studio" },
  { directive: "SecArgumentsLimit", group: "Engine", detail: "How many parameters the engine will process.", value: "1000" },
  { directive: "SecIgnoreRuleCompilationErrors", group: "Engine", detail: "Keep loading when a rule fails to compile.", value: "Off", choices: onOff },
  { directive: "SecRequestBodyAccess", group: "Request body", detail: "Read request bodies so parameter and upload rules can see them.", value: "On", choices: onOff },
  { directive: "SecRequestBodyLimit", group: "Request body", detail: "Largest request body the engine will buffer, in bytes.", value: "13107200" },
  { directive: "SecRequestBodyNoFilesLimit", group: "Request body", detail: "Largest request body the engine will buffer when files are not counted.", value: "131072" },
  { directive: "SecRequestBodyInMemoryLimit", group: "Request body", detail: "How much of a request body stays in memory, in bytes.", value: "131072" },
  { directive: "SecRequestBodyLimitAction", group: "Request body", detail: "What happens when a request body is over the limit.", value: "Reject", choices: [["Reject", "Reject", "Refuse the request."], ["ProcessPartial", "Process partial", "Inspect only the part that fits."]] },
  { directive: "SecResponseBodyAccess", group: "Response body", detail: "Read response bodies so leakage rules can see them.", value: "On", choices: onOff },
  { directive: "SecResponseBodyMimeType", group: "Response body", detail: "Response types the engine reads. Other types are skipped.", value: "text/plain text/html text/xml application/json" },
  { directive: "SecResponseBodyMimeTypesClear", group: "Response body", detail: "Clears the list of response types before you set a new one.", value: "" },
  { directive: "SecResponseBodyLimit", group: "Response body", detail: "Largest response body the engine will buffer, in bytes.", value: "524288" },
  { directive: "SecResponseBodyLimitAction", group: "Response body", detail: "What happens when a response body is over the limit.", value: "ProcessPartial", choices: [["ProcessPartial", "Process partial", "Inspect only the part that fits."], ["Reject", "Reject", "Refuse the response."]] },
  { directive: "SecAuditEngine", group: "Audit log", detail: "Which transactions are written to the audit log.", value: "RelevantOnly", choices: [["RelevantOnly", "Relevant only", "Log matches and error statuses."], ["On", "On", "Log every transaction."], ["Off", "Off", "Do not write an audit log."]] },
  { directive: "SecAuditLog", group: "Audit log", detail: "File that receives the audit log.", value: "/dev/stdout" },
  { directive: "SecAuditLogType", group: "Audit log", detail: "How audit records are written.", value: "Serial", choices: [["Serial", "Serial", "One file, one record after another."], ["Concurrent", "Concurrent", "One file per transaction, plus an index."]] },
  { directive: "SecAuditLogFormat", group: "Audit log", detail: "Layout of each audit record.", value: "JSON", choices: [["JSON", "JSON", "One JSON record."], ["Native", "Native", "The classic audit log layout."], ["OCSF", "OCSF", "Open Cybersecurity Schema Framework."]] },
  { directive: "SecAuditLogParts", group: "Audit log", detail: "Which parts of the transaction are recorded. A and Z are required.", value: "ABIJDEFHZ" },
  { directive: "SecAuditLogRelevantStatus", group: "Audit log", detail: "Response statuses that count as relevant when the audit log is set to relevant only.", value: '"^(?:5|4(?!04))"' },
  { directive: "SecAuditLogDir", group: "Audit log", detail: "Directory for concurrent audit records.", value: "/tmp/audit" },
  { directive: "SecAuditLogDirMode", group: "Audit log", detail: "Permissions for directories the audit log creates, in octal.", value: "0750" },
  { directive: "SecAuditLogFileMode", group: "Audit log", detail: "Permissions for audit files, in octal.", value: "0640" },
  { directive: "SecDataDir", group: "Audit log", detail: "Directory for persistent collections.", value: "/tmp" },
  { directive: "SecDebugLog", group: "Debug", detail: "File that receives the debug log.", value: "/dev/stderr" },
  { directive: "SecDebugLogLevel", group: "Debug", detail: "How much debug detail to write, from 0 through 9.", value: "0" },
  { directive: "SecUploadKeepFiles", group: "Uploads", detail: "Keep files after the request is inspected.", value: "Off", choices: onOff },
  { directive: "SecUploadFileMode", group: "Uploads", detail: "Permissions for stored uploads, in octal.", value: "0600" },
  { directive: "SecUploadFileLimit", group: "Uploads", detail: "How many uploaded files one request may contain.", value: "10" },
  { directive: "SecConnEngine", group: "Other", detail: "The engine accepts this directive.", value: "Off" },
  { directive: "SecConnReadStateLimit", group: "Other", detail: "The engine accepts this directive.", value: "0" },
  { directive: "SecConnWriteStateLimit", group: "Other", detail: "The engine accepts this directive.", value: "0" },
  { directive: "SecCollectionTimeout", group: "Other", detail: "The engine accepts this directive.", value: "600" },
  { directive: "SecPcreMatchLimit", group: "Other", detail: "The engine accepts this directive.", value: "1000" },
  { directive: "SecPcreMatchLimitRecursion", group: "Other", detail: "The engine accepts this directive.", value: "1000" },
];

export function settingSpec(directive) {
  return ENGINE_SETTINGS.find((item) => item.directive === directive) || null;
}

export function settingTitle(directive) {
  return CONFIG_TITLES[directive] || settingSpec(directive)?.directive || directive;
}

export function settingKey(directive, argsRaw) {
  if (directive !== "SecDefaultAction") return directive;
  const phase = String(argsRaw || "").match(/phase\s*:\s*([0-9])/i);
  return phase ? `SecDefaultAction:${phase[1]}` : "SecDefaultAction";
}

export function settingValue(argsRaw) {
  const text = String(argsRaw || "").trim();
  if (text.length >= 2 && ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'")))) {
    return text.slice(1, -1);
  }
  return text;
}

function collect(docs) {
  const rows = [];
  for (const doc of docs) {
    for (const piece of doc.pieces || []) {
      if (piece.type !== "rule") continue;
      const link = piece.links?.[0];
      if (link?.kind !== "config") continue;
      const phase = link.directive === "SecDefaultAction" ? (String(link.argsRaw || "").match(/phase\s*:\s*([0-9])/i) || [])[1] : "";
      rows.push({
        doc,
        piece,
        directive: link.directive,
        argsRaw: link.argsRaw || "",
        key: settingKey(link.directive, link.argsRaw),
        title: phase ? `${settingTitle(link.directive)}, phase ${phase}` : settingTitle(link.directive),
        detail: settingSpec(link.directive)?.detail || "",
        group: settingSpec(link.directive)?.group || "Other",
      });
    }
  }
  const order = new Map(ENGINE_SETTINGS.map((item, index) => [item.directive, index]));
  rows.sort((left, right) => (order.get(left.directive) ?? 1000) - (order.get(right.directive) ?? 1000) || left.key.localeCompare(right.key));
  return rows;
}

export function settingsContext(ws, ruleset) {
  const sources = (ws?.docs || []).filter((doc) => doc.kind === "RuleSource");
  const names = ruleset ? new Set((ruleset.sources || []).map((item) => item.name)) : null;
  const docs = names ? sources.filter((doc) => names.has(doc.name)) : sources;
  const rows = collect(docs);
  const present = new Set(rows.map((row) => row.key));
  const missing = [];
  for (const spec of ENGINE_SETTINGS) {
    if (spec.repeat === "phase") {
      for (const [phase, label, detail] of PHASES) {
        const key = `SecDefaultAction:${phase}`;
        if (present.has(key)) continue;
        missing.push({
          ...spec,
          key,
          title: `Default action, phase ${phase}`,
          detail: `${label}. ${detail}`,
          value: `"phase:${phase},log,auditlog,pass"`,
        });
      }
      continue;
    }
    if (!present.has(spec.directive)) missing.push({ ...spec, key: spec.directive, title: settingTitle(spec.directive) });
  }
  const elsewhere = names ? collect(sources.filter((doc) => !names.has(doc.name))) : [];
  return { rows, missing, elsewhere };
}

export function settingHost(ws, ruleset) {
  const docs = (ws?.docs || []).filter((doc) => doc.kind === "RuleSource");
  const listed = new Set((ruleset?.sources || []).map((item) => item.name));
  const inSet = ruleset ? docs.filter((doc) => listed.has(doc.name)) : docs;
  const pick = (list) => list.find((doc) => doc.name === "base-rules")
    || list.find((doc) => isBaseConfiguration(doc.name, doc) && !String(doc.name).includes("learning"))
    || list.find((doc) => isBaseConfiguration(doc.name, doc))
    || null;
  return pick(inSet) || pick(docs);
}

function insertSettingPiece(doc, piece) {
  const pieces = doc.pieces || [];
  const at = pieces.findIndex((item) => item.type === "rule" && item.links?.[0]?.kind !== "config");
  if (at < 0) {
    insertPiece(doc, piece);
    return;
  }
  pieces.splice(at, 0, piece);
  doc.dirty = true;
}

export function addEngineSetting(ws, ruleset, { directive, value = "" } = {}) {
  const key = settingKey(directive, value);
  if (settingsContext(ws, ruleset).rows.some((row) => row.key === key)) return null;
  let doc = settingHost(ws, ruleset);
  if (!doc) {
    doc = blankSource(ws, "base-rules");
    if (ruleset?.namespace) doc.namespace = ruleset.namespace;
  }
  const listed = ruleset ? (ruleset.sources || []).some((item) => item.name === doc.name) : (ws.docs || []).some((item) => item.kind === "RuleSet" && (item.sources || []).some((source) => source.name === doc.name));
  if (!listed) placeInRuleSet(ws, doc.name, { ruleset: ruleset?.name || "" });
  const text = `${directive}${value ? ` ${value}` : ""}`;
  const parsed = splitRules(`${text}\n`).find((piece) => piece.type === "rule");
  if (!parsed || parsed.links?.[0]?.kind !== "config") return null;
  const piece = { type: "rule", text, generated: text, dirty: true, links: parsed.links, uid: nextUid(ws) };
  insertSettingPiece(doc, piece);
  return { doc, piece };
}

export function omitConfiguredSettings(sections) {
  return (sections || [])
    .map((section) => ({ ...section, items: section.items.filter((piece) => piece.links?.[0]?.kind !== "config") }))
    .filter((section) => section.items.length);
}

export function withoutSettings(counts) {
  return { ...(counts || {}), config: 0 };
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function configuredCard(row) {
  const value = settingValue(row.argsRaw);
  return `<button class="pf-v6-c-card pf-m-clickable studio-card" type="button" data-action="open" data-id="${esc(row.piece.uid)}" data-doc="${esc(row.doc.id)}">
    <div class="pf-v6-c-card__title"><h3 class="pf-v6-c-card__title-text">${esc(row.title)}</h3>${value ? `<span class="pf-v6-c-badge pf-m-read">${esc(value)}</span>` : ""}</div>
    <div class="pf-v6-c-card__body"><p>${esc(row.detail || row.directive)}</p><p class="pf-v6-c-helper-text">Saved in ${esc(row.doc.name)}</p></div>
  </button>`;
}

function missingRow(item) {
  return `<article class="studio-setting">
    <div><h3 class="pf-v6-c-title pf-m-md">${esc(item.title)}</h3><p>${esc(item.detail)}</p></div>
    <button class="pf-v6-c-button pf-m-secondary" type="button" data-action="add-setting" data-directive="${esc(item.directive)}" data-value="${esc(item.value || "")}">Add</button>
  </article>`;
}

export function settingsPageHtml({ title, place = "", context, blockedMessage = "" }) {
  const lede = "These settings configure the engine. They are saved in the engine configuration source for now.";
  if (blockedMessage) {
    return `<div class="studio-page"><p class="studio-kicker">Engine</p><h1 class="pf-v6-c-title pf-m-2xl">${esc(title)}</h1><p>${esc(lede)}</p><p class="pf-v6-c-helper-text">${esc(blockedMessage)}</p></div>`;
  }
  const groups = [];
  for (const item of context.missing) {
    const group = groups.find((entry) => entry.name === item.group);
    if (group) group.items.push(item);
    else groups.push({ name: item.group, items: [item] });
  }
  const configured = context.rows.length
    ? `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Configured</h2><div class="studio-rules">${context.rows.map(configuredCard).join("")}</div></section>`
    : `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Configured</h2><p class="pf-v6-c-helper-text">No engine settings are configured yet.</p></section>`;
  const missing = groups.map((group) => {
    const body = group.items.map(missingRow).join("");
    const open = group.name === "Other" ? "" : " open";
    return `<details class="studio-fold" data-fold="settings:${esc(group.name)}"${open}><summary><span class="studio-fold__title">${esc(group.name)}</span><span class="pf-v6-c-badge pf-m-read">${group.items.length}</span></summary><div class="studio-fold__body studio-settings">${body}</div></details>`;
  }).join("");
  const elsewhere = context.elsewhere?.length
    ? `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Not on this engine</h2><p class="pf-v6-c-helper-text">These settings are in a source this engine does not run.</p><div class="studio-rules">${context.elsewhere.map(configuredCard).join("")}</div></section>`
    : "";
  return `<div class="studio-page">
    <p class="studio-kicker">Engine</p>
    <h1 class="pf-v6-c-title pf-m-2xl">${esc(title)}</h1>
    <p>${esc(lede)}</p>
    ${place ? `<p class="pf-v6-c-helper-text">${esc(place)}</p>` : ""}
    ${configured}
    <section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Not configured</h2><p class="pf-v6-c-helper-text">Add a setting and it is written into the engine configuration source.</p>${missing}</section>
    ${elsewhere}
  </div>`;
}
