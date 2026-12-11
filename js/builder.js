import { emptyActions, serializeLinks, splitRules, splitVarTokens } from "./seclang.js";

export const PLACES = [
  { id: "header", label: "Header", names: true, nameLabel: "Header name", nameNoun: "header", namePlaceholder: "User-Agent", collection: "REQUEST_HEADERS", token: "REQUEST_HEADERS", phase: "1" },
  { id: "cookie", label: "Cookie", names: true, nameLabel: "Cookie name", nameNoun: "cookie", namePlaceholder: "session", collection: "REQUEST_COOKIES", token: "REQUEST_COOKIES", phase: "1" },
  { id: "parameter", label: "Parameter", names: true, nameLabel: "Parameter name", nameNoun: "parameter", namePlaceholder: "id", collection: "ARGS", token: "ARGS", phase: "2" },
  { id: "query-parameter", label: "Query parameter", names: true, nameLabel: "Parameter name", nameNoun: "parameter", namePlaceholder: "id", collection: "ARGS_GET", token: "ARGS_GET", phase: "1" },
  { id: "body-parameter", label: "Body parameter", names: true, nameLabel: "Parameter name", nameNoun: "parameter", namePlaceholder: "name", collection: "ARGS_POST", token: "ARGS_POST", phase: "2" },
  { id: "path", label: "Path", names: false, token: "REQUEST_FILENAME", phase: "1" },
  { id: "url", label: "URL", names: false, token: "REQUEST_URI", phase: "1" },
  { id: "query", label: "Query string", names: false, token: "QUERY_STRING", phase: "1" },
  { id: "method", label: "HTTP method", names: false, token: "REQUEST_METHOD", phase: "1" },
  { id: "body", label: "Request body", names: false, token: "REQUEST_BODY", phase: "2" },
  { id: "upload", label: "Upload file name", names: false, token: "FILES_NAMES", phase: "2" },
  { id: "client", label: "Client address", names: false, token: "REMOTE_ADDR", phase: "1" },
  { id: "response-header", label: "Response header", names: true, nameLabel: "Header name", nameNoun: "header", namePlaceholder: "Content-Type", collection: "RESPONSE_HEADERS", token: "RESPONSE_HEADERS", phase: "3" },
  { id: "response-status", label: "Response status", names: false, token: "RESPONSE_STATUS", phase: "3" },
  { id: "response-body", label: "Response body", names: false, token: "RESPONSE_BODY", phase: "4" },
];

export const COMPARES = [
  { id: "equals", label: "equals", needsValue: true },
  { id: "contains", label: "contains", needsValue: true },
  { id: "starts", label: "starts with", needsValue: true },
  { id: "ends", label: "ends with", needsValue: true },
  { id: "pattern", label: "matches pattern", needsValue: true },
  { id: "greater", label: "is a number above", needsValue: true },
  { id: "less", label: "is a number below", needsValue: true },
  { id: "longer", label: "is longer than", needsValue: true },
  { id: "oneof", label: "is one of", needsValue: true },
  { id: "sqli", label: "looks like SQL injection", needsValue: false },
  { id: "xss", label: "looks like scripting", needsValue: false },
  { id: "present", label: "is present", needsValue: false },
  { id: "missing", label: "is missing", needsValue: false },
];

export const BUILDER_EXAMPLES = [
  { id: "header", label: "Header equals a value", rows: [{ place: "header", scope: "named", name: "", compare: "equals", value: "" }] },
  { id: "path", label: "Path starts with", rows: [{ place: "path", scope: "named", name: "", compare: "starts", value: "" }] },
  { id: "parameter", label: "Parameter contains", rows: [{ place: "parameter", scope: "named", name: "", compare: "contains", value: "" }] },
  { id: "cookie", label: "Cookie equals a value", rows: [{ place: "cookie", scope: "named", name: "", compare: "equals", value: "" }] },
  { id: "client", label: "Client address equals", rows: [{ place: "client", scope: "named", name: "", compare: "equals", value: "" }] },
  { id: "response-body", label: "Response body matches", rows: [{ place: "response-body", scope: "named", name: "", compare: "pattern", value: "" }] },
];

const SQLI_TRANSFORMS = ["none", "utf8toUnicode", "urlDecodeUni", "removeNulls"];
const XSS_TRANSFORMS = ["none", "urlDecodeUni", "htmlEntityDecode", "jsDecode"];
const SCORE = "tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}";

export function blankRow() {
  return { place: "header", scope: "named", name: "", names: [""], compare: "equals", value: "" };
}

export function placeById(id) {
  return PLACES.find((item) => item.id === id) || PLACES[0];
}

export function compareById(id) {
  return COMPARES.find((item) => item.id === id) || COMPARES[0];
}

function named(row) {
  return Boolean(placeById(row.place).names && row.scope !== "any");
}

export function fieldNames(row) {
  const listed = Array.isArray(row.names) ? row.names.map((item) => String(item).trim()).filter(Boolean) : [];
  if (listed.length) return [...new Set(listed)];
  const one = String(row.name || "").trim();
  return one ? [one] : [];
}

export function nameSlots(row) {
  if (!Array.isArray(row.names) || !row.names.length) row.names = [String(row.name || "")];
  return row.names;
}

function badName(row) {
  return named(row) && fieldNames(row).some((name) => /[|\s]/.test(name));
}

export function rowComplete(row) {
  if (named(row) && !fieldNames(row).length) return false;
  if (badName(row)) return false;
  if (compareById(row.compare).needsValue && !String(row.value ?? "").trim()) return false;
  return true;
}

export function valuePlaceholder(row) {
  if (row.compare === "longer") return "8192";
  if (row.compare === "greater" || row.compare === "less") return "10";
  if (row.compare === "oneof") return row.place === "method" ? "GET POST" : "admin root";
  if (row.compare === "pattern") return "select.+from";
  if (row.place === "path") return "/admin";
  if (row.place === "response-body") return row.compare === "pattern" ? String.raw`\b(?:\d{4}[ -]?){3}\d{4}\b` : "4111111111111111";
  if (row.place === "response-status") return "500";
  if (row.place === "method") return "POST";
  if (row.place === "client") return "203.0.113.10";
  if (row.place === "header") return "curl";
  if (row.place === "url") return "/login";
  if (row.place === "parameter" || row.place === "query-parameter" || row.place === "body-parameter") return "1' OR '1'='1";
  return "value";
}

function matchValue(row) {
  const value = String(row.value ?? "").trim();
  if (row.place !== "method") return value;
  return value.split(/\s+/).filter(Boolean).map((part) => part.toUpperCase()).join(" ");
}

function placePhrase(row) {
  const place = placeById(row.place);
  if (place.names && row.scope === "any") {
    if (place.id === "header") return "any header";
    if (place.id === "cookie") return "any cookie";
    if (place.id === "query-parameter") return "any query parameter";
    if (place.id === "body-parameter") return "any body parameter";
    return "any parameter";
  }
  if (place.names) {
    const names = fieldNames(row);
    if (!names.length) return `a ${place.nameNoun}`;
    if (names.length === 1) return `the ${names[0]} ${place.nameNoun}`;
    const listed = names.length === 2 ? `${names[0]} or ${names[1]}` : `${names.slice(0, -1).join(", ")}, or ${names.at(-1)}`;
    return `the ${listed} ${place.nameNoun}`;
  }
  if (place.id === "path") return "the path";
  if (place.id === "url") return "the URL";
  if (place.id === "query") return "the query string";
  if (place.id === "method") return "the HTTP method";
  if (place.id === "body") return "the request body";
  if (place.id === "upload") return "an uploaded file name";
  if (place.id === "client") return "the client address";
  if (place.id === "response-body") return "the response body";
  if (place.id === "response-status") return "the response status";
  return place.label.toLowerCase();
}

function comparePhrase(row) {
  const value = row.place === "method" ? matchValue(row) : String(row.value ?? "").trim();
  switch (row.compare) {
    case "equals": return `equals ${value}`;
    case "contains": return `contains ${value}`;
    case "starts": return `starts with ${value}`;
    case "ends": return `ends with ${value}`;
    case "pattern": return `matches ${value}`;
    case "greater": return `is a number above ${value}`;
    case "less": return `is a number below ${value}`;
    case "longer": return `is longer than ${value} characters`;
    case "oneof": return `is one of ${value}`;
    case "sqli": return "looks like SQL injection";
    case "xss": return "looks like scripting";
    case "present": return "is present";
    case "missing": return "is missing";
    default: return compareById(row.compare).label;
  }
}

function clause(row) {
  const compare = compareById(row.compare);
  if (badName(row) || (named(row) && !fieldNames(row).length)) {
    const noun = placeById(row.place).nameNoun;
    return compare.needsValue ? `a ${noun} ${compare.label} …` : `a ${noun} ${comparePhrase(row)}`;
  }
  if (compare.needsValue && !String(row.value ?? "").trim()) return `${placePhrase(row)} ${compare.label} …`;
  return `${placePhrase(row)} ${comparePhrase(row)}`;
}

export function builderSentence(form) {
  const rows = form.rows || [];
  if (!rows.length) return "Say where to look and what the value should be.";
  const verb = form.outcome === "score" ? "Add a score" : form.outcome === "log" ? "Log the request" : "Block the request";
  const clauses = rows.map(clause);
  if (clauses.length === 1) return `${verb} if ${clauses[0]}.`;
  return `${verb} if ${clauses.slice(0, -1).join(", ")} and ${clauses.at(-1)}.`;
}

const PHASE_RANK = { 1: 1, 2: 2, 3: 3, 4: 4, 5: 5 };
const PHASE_OF = {
  RESPONSE_BODY: "4",
  RESPONSE_HEADERS: "3",
  RESPONSE_HEADERS_NAMES: "3",
  RESPONSE_STATUS: "3",
  RESPONSE_PROTOCOL: "3",
  RESPONSE_CONTENT_TYPE: "3",
  RESPONSE_CONTENT_LENGTH: "3",
  REQUEST_BODY: "2",
  ARGS: "2",
  ARGS_POST: "2",
  ARGS_NAMES: "2",
  ARGS_POST_NAMES: "2",
  FILES: "2",
  FILES_NAMES: "2",
  FILES_SIZES: "2",
  FILES_TMPNAMES: "2",
  FILES_COMBINED_SIZE: "2",
  REQBODY_ERROR: "2",
  REQBODY_PROCESSOR_ERROR: "2",
  MULTIPART_STRICT_ERROR: "2",
  XML: "2",
};

function collectionOf(token) {
  const text = String(token || "").trim().replace(/^[&!]+/, "");
  const colon = text.indexOf(":");
  return (colon >= 0 ? text.slice(0, colon) : text).toUpperCase();
}

const PHASE_INFO = [
  ["1", "Request headers", "Runs before the body is read. The URL, headers, cookies, and query string are available."],
  ["2", "Request body", "Runs after the request body arrives. Parameters and uploads can be read. The URL and headers are still available."],
  ["3", "Response headers", "Runs when the response status and headers are ready. The request is still available."],
  ["4", "Response body", "Runs when the response body is available. Use this to catch a value in the page. The request is still available."],
  ["5", "Logging", "Runs while the audit log is written. The request cannot be blocked in this phase."],
];

export function phaseForVariables(variableRaws) {
  let phase = "1";
  for (const raw of variableRaws || []) {
    for (const token of splitVarTokens(String(raw || ""))) {
      const next = PHASE_OF[collectionOf(token)] || "1";
      if (PHASE_RANK[next] > PHASE_RANK[phase]) phase = next;
    }
  }
  return phase;
}

function tooEarlyNote(id, required) {
  if (PHASE_RANK[required] >= 4 && PHASE_RANK[id] < 4) return "Too early. The response body is not available yet.";
  if (PHASE_RANK[required] >= 3 && PHASE_RANK[id] < 3) return "Too early. Response headers are not available yet.";
  if (PHASE_RANK[required] >= 2 && PHASE_RANK[id] < 2) return "Too early. Parameters and the request body are not available yet.";
  return "Too early for these conditions.";
}

export function phasePlan(variableRaws, { blocking = true } = {}) {
  const required = phaseForVariables(variableRaws);
  const options = PHASE_INFO.map(([id, label, detail]) => {
    const blocks = id === "5" && blocking;
    const available = !blocks && PHASE_RANK[id] >= PHASE_RANK[required];
    let note = "";
    if (blocks) note = "This phase cannot block. It only writes to the log.";
    else if (!available) note = tooEarlyNote(id, required);
    else if (id === required) note = "Earliest phase that can see every condition.";
    else note = "This phase can also see every condition.";
    return { id, label, detail, available, note };
  });
  const applicable = options.filter((option) => option.available).map((option) => option.id);
  return { required, applicable, options, needsChoice: applicable.length > 1 };
}

export function resolvePhase(variableRaws, chosen, chosenFor, { blocking = true } = {}) {
  const plan = phasePlan(variableRaws, { blocking });
  const pick = String(chosen || "");
  const keep = pick && String(chosenFor || "") === plan.required && plan.applicable.includes(pick);
  return { ...plan, phase: keep ? pick : plan.required };
}

export function alignRulePhase(links, { picked = false, blocking = true } = {}) {
  const actions = links?.[0]?.actions;
  if (!actions) return "";
  const raws = (links || []).map((link) => link?.variablesRaw || "");
  const required = phaseForVariables(raws);
  const plan = resolvePhase(raws, picked ? actions.phase : "", picked ? required : "", { blocking });
  actions.phase = plan.phase;
  return plan.phase;
}

export function builderPhase(rows) {
  return phaseForVariables((rows || []).map((row) => tokenFor(row)));
}

export function builderPhasePlan(form) {
  const rows = form?.rows || [];
  return resolvePhase(rows.map((row) => tokenFor(row)), form?.phase, form?.phaseFor, { blocking: form?.outcome !== "log" });
}

export function phaseCopy(rows, form = {}) {
  const plan = builderPhasePlan({ ...form, rows });
  const option = plan.options.find((item) => item.id === plan.phase);
  if (!option) return "";
  if (plan.needsChoice) return `Phase ${plan.phase}, ${option.label}. ${option.detail} Other phases can also run this rule. Choose one in the form.`;
  return `Phase ${plan.phase}, ${option.label}. ${option.detail}`;
}

function tokenFor(row) {
  const place = placeById(row.place);
  const bases = place.names && row.scope !== "any"
    ? fieldNames(row).map((name) => `${place.collection}:${name}`)
    : [place.token];
  return bases.map((base) => (row.compare === "missing" ? `&${base}` : base)).join("|");
}

function operatorFor(row) {
  const value = matchValue(row);
  if (row.place === "client" && (row.compare === "equals" || row.compare === "oneof")) {
    return { negated: false, name: "ipMatch", arg: value };
  }
  switch (row.compare) {
    case "equals": return { negated: false, name: "streq", arg: value };
    case "contains": return { negated: false, name: "contains", arg: value };
    case "starts": return { negated: false, name: "beginsWith", arg: value };
    case "ends": return { negated: false, name: "endsWith", arg: value };
    case "pattern": return { negated: false, name: "rx", arg: value };
    case "greater": return { negated: false, name: "gt", arg: value };
    case "less": return { negated: false, name: "lt", arg: value };
    case "longer": return { negated: false, name: "gt", arg: value };
    case "oneof": return { negated: false, name: "within", arg: value };
    case "sqli": return { negated: false, name: "detectSQLi", arg: "" };
    case "xss": return { negated: false, name: "detectXSS", arg: "" };
    case "present": return { negated: false, name: "unconditionalMatch", arg: "" };
    case "missing": return { negated: false, name: "eq", arg: "0" };
    default: return { negated: false, name: "streq", arg: value };
  }
}

function transformsFor(row) {
  if (row.compare === "sqli") return [...SQLI_TRANSFORMS];
  if (row.compare === "xss") return [...XSS_TRANSFORMS];
  if (row.compare === "longer") return ["none", "length"];
  if (row.place === "response-body" && row.compare === "pattern") return ["none", "urlDecodeUni"];
  return ["none"];
}

function shell(variablesRaw, operator, actions) {
  return {
    kind: "rule",
    directive: "SecRule",
    variablesRaw,
    operator,
    marker: "",
    argsRaw: "",
    exception: null,
    actionList: [],
    error: "",
    actions,
  };
}

function defaultMessage(rows) {
  const text = rows.map((row) => `${placePhrase(row)} ${comparePhrase(row)}`).join(" and ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function validateRows(rows) {
  if (!rows.length) return "Add what to match.";
  for (const row of rows) {
    const place = placeById(row.place);
    if (named(row) && !fieldNames(row).length) return `Name the ${place.nameNoun}.`;
    if (badName(row)) return `Use the ${place.nameNoun} name on its own, such as ${place.namePlaceholder}. The value belongs in the value field.`;
    if (compareById(row.compare).needsValue && !String(row.value ?? "").trim()) return "Enter the value to match.";
  }
  return "";
}

function listedTags(form) {
  if (!Array.isArray(form.tags)) return null;
  const tags = [];
  for (const tag of form.tags) {
    const text = String(tag ?? "").trim();
    if (text && !tags.includes(text)) tags.push(text);
  }
  return tags;
}

function tagsFor(form, rows) {
  const listed = listedTags(form);
  const tags = listed ? listed.slice() : ["custom"];
  if (!listed) {
    if (rows.some((row) => row.compare === "sqli")) tags.push("attack-sqli");
    if (rows.some((row) => row.compare === "xss")) tags.push("attack-xss");
  }
  const pending = String(form.pendingTag ?? "").split(",").map((item) => item.trim()).filter(Boolean);
  for (const tag of pending) {
    if (!tags.includes(tag)) tags.push(tag);
  }
  return tags;
}

export function linksFromBuilder(form, id) {
  const rows = form.rows || [];
  const error = validateRows(rows);
  if (error) return { ok: false, error };
  const phase = builderPhasePlan(form).phase;
  const tags = tagsFor(form, rows);
  const starter = emptyActions();
  starter.id = String(form.ruleId || id);
  starter.phase = phase;
  starter.msg = (form.message || "").trim() || defaultMessage(rows);
  starter.logdata = "Matched %{MATCHED_VAR_NAME}: %{MATCHED_VAR}";
  starter.severity = form.outcome === "log" ? "INFO" : "CRITICAL";
  starter.ver = String(form.version ?? "custom/1").trim() || "custom/1";
  starter.tags = tags;
  starter.log = "log";
  if (form.outcome === "score") {
    starter.disruptive = "block";
    starter.setvars = [SCORE];
  } else if (form.outcome === "log") {
    starter.disruptive = "pass";
  } else {
    starter.disruptive = "deny";
    starter.status = String(form.status || "403").trim() || "403";
    if (!/^\d{3}$/.test(starter.status)) return { ok: false, error: "Use an HTTP status such as 403." };
  }
  const links = rows.map((row, index) => {
    const actions = index === 0 ? starter : emptyActions();
    actions.transforms = transformsFor(row);
    actions.multiMatch = row.compare === "sqli" || row.compare === "xss";
    return shell(tokenFor(row), operatorFor(row), actions);
  });
  const text = serializeLinks(links);
  const parsed = splitRules(`${text}\n`).filter((piece) => piece.type === "rule");
  if (parsed.length !== 1 || parsed[0].links.some((link) => link.kind === "unknown") || !builderFromLinks(parsed[0].links)) {
    return { ok: false, error: "Could not build a valid rule from these fields." };
  }
  return { ok: true, links: parsed[0].links, text, phase };
}

export function builderPreview(form, id = "1000001") {
  const rows = form.rows || [];
  const readyRows = rows.filter(rowComplete);
  if (!readyRows.length || readyRows.length !== rows.length) {
    return { ready: false, text: "", phase: phaseCopy(readyRows.length ? readyRows : rows, form) };
  }
  const built = linksFromBuilder(form, form.ruleId || id);
  if (!built.ok) return { ready: false, text: "", phase: "" };
  return { ready: true, text: built.text, phase: phaseCopy(rows, form) };
}

function sameList(left, right) {
  return JSON.stringify(left || []) === JSON.stringify(right || []);
}

function compareFromLink(link) {
  const name = link.operator?.name;
  const transforms = link.actions?.transforms || [];
  if (name === "detectSQLi" && sameList(transforms, SQLI_TRANSFORMS)) return "sqli";
  if (name === "detectXSS" && sameList(transforms, XSS_TRANSFORMS)) return "xss";
  if (name === "gt" && sameList(transforms, ["none", "length"])) return "longer";
  if (name === "unconditionalMatch" && sameList(transforms, ["none"])) return "present";
  if (name === "rx" && sameList(transforms, ["none", "urlDecodeUni"])) {
    const tokens = splitVarTokens(link.variablesRaw || "");
    if (tokens.length === 1 && collectionOf(tokens[0]) === "RESPONSE_BODY") return "pattern";
  }
  if (!sameList(transforms, ["none"])) return "";
  if (name === "ipMatch") return (link.operator.arg || "").includes(" ") ? "oneof" : "equals";
  if (name === "streq") return "equals";
  if (name === "contains") return "contains";
  if (name === "beginsWith") return "starts";
  if (name === "endsWith") return "ends";
  if (name === "rx") return "pattern";
  if (name === "gt") return "greater";
  if (name === "lt") return "less";
  if (name === "within") return "oneof";
  if (name === "eq" && link.operator.arg === "0") return "missing";
  return "";
}

function rowFromToken(token, compare) {
  let missing = false;
  if (token.startsWith("&")) {
    missing = true;
    token = token.slice(1);
  }
  if (token.startsWith("!") || token.includes("/")) return null;
  const plain = {
    REQUEST_HEADERS: "header",
    REQUEST_COOKIES: "cookie",
    ARGS: "parameter",
    ARGS_GET: "query-parameter",
    ARGS_POST: "body-parameter",
    REQUEST_FILENAME: "path",
    REQUEST_URI: "url",
    QUERY_STRING: "query",
    REQUEST_METHOD: "method",
    REQUEST_BODY: "body",
    FILES_NAMES: "upload",
    REMOTE_ADDR: "client",
    RESPONSE_BODY: "response-body",
    RESPONSE_STATUS: "response-status",
    RESPONSE_HEADERS: "response-header",
  };
  if (plain[token]) {
    const place = placeById(plain[token]);
    if (missing && compare !== "missing") return null;
    if (!missing && compare === "missing") return null;
    return { place: place.id, scope: place.names ? "any" : "named", name: "", compare, value: "" };
  }
  const colon = token.indexOf(":");
  if (colon < 0) return null;
  const collection = token.slice(0, colon);
  const name = token.slice(colon + 1);
  const namedPlace = {
    REQUEST_HEADERS: "header",
    REQUEST_COOKIES: "cookie",
    ARGS: "parameter",
    ARGS_GET: "query-parameter",
    ARGS_POST: "body-parameter",
    RESPONSE_HEADERS: "response-header",
  }[collection];
  if (!namedPlace || !name) return null;
  if (missing !== (compare === "missing")) return null;
  return { place: namedPlace, scope: "named", name, compare, value: "" };
}

function rowFromLink(link) {
  if (link.kind !== "rule" || link.directive !== "SecRule" || link.operator?.negated) return null;
  const tokens = splitVarTokens(link.variablesRaw || "");
  if (!tokens.length) return null;
  const compare = compareFromLink(link);
  if (!compare) return null;
  const parts = tokens.map((token) => rowFromToken(token, compare));
  if (parts.some((part) => !part)) return null;
  const first = parts[0];
  if (parts.some((part) => part.place !== first.place || part.scope !== first.scope)) return null;
  if (first.scope === "any" && parts.length !== 1) return null;
  const names = parts.map((part) => part.name).filter(Boolean);
  const row = { ...first, name: names[0] || "", names: first.scope === "named" && placeById(first.place).names ? names : [] };
  if (compare !== "sqli" && compare !== "xss" && compare !== "present" && compare !== "missing") {
    row.value = link.operator.arg || "";
  }
  const actions = link.actions || emptyActions();
  if (actions.ctls?.length || actions.skip || actions.skipAfter || actions.other?.length || actions.capture) return null;
  if (compare !== "sqli" && compare !== "xss" && actions.multiMatch) return null;
  return { row, actions };
}

export function builderFromLinks(links) {
  if (!links?.length) return null;
  const parsed = links.map(rowFromLink);
  if (parsed.some((item) => !item)) return null;
  const first = parsed[0].actions;
  for (const item of parsed.slice(1)) {
    const actions = item.actions;
    if (actions.id || actions.msg || actions.disruptive || actions.setvars?.length || actions.tags?.length) return null;
  }
  let outcome = "";
  if (first.disruptive === "deny") outcome = "deny";
  else if (first.disruptive === "block" && sameList(first.setvars, [SCORE])) outcome = "score";
  else if (first.disruptive === "pass" && first.log === "log" && !first.setvars?.length) outcome = "log";
  else return null;
  if (outcome !== "score" && first.setvars?.length) return null;
  return {
    message: first.msg || "",
    outcome,
    status: first.status || "403",
    ruleId: first.id || "",
    version: first.ver || "custom/1",
    tags: [...(first.tags || [])],
    phase: first.phase || "",
    phaseFor: phaseForVariables(links.map((link) => link.variablesRaw || "")),
    rows: parsed.map((item) => item.row),
  };
}
