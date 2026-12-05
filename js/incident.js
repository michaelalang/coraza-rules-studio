import { emptyActions, serializeLinks } from "./seclang.js";
import { slugify } from "./cr.js";

function linkShell(extra) {
  return {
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
    ...extra,
  };
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const PLACE_TOKENS = {
  url: ["REQUEST_URI"],
  path: ["REQUEST_FILENAME"],
  args: ["ARGS", "ARGS_NAMES"],
  headers: ["REQUEST_HEADERS", "REQUEST_HEADERS_NAMES"],
  cookies: ["REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"],
  body: ["REQUEST_BODY"],
  files: ["FILES", "FILES_NAMES"],
};

export const FIELD_KINDS = [
  { id: "header", label: "Header", placeholder: "Content-Encoding" },
  { id: "cookie", label: "Cookie", placeholder: "session" },
  { id: "parameter", label: "Parameter", placeholder: "id" },
  { id: "query-parameter", label: "Query parameter", placeholder: "q" },
  { id: "body-parameter", label: "Body parameter", placeholder: "name" },
];

const FIELD_COLLECTION = {
  header: "REQUEST_HEADERS",
  cookie: "REQUEST_COOKIES",
  parameter: "ARGS",
  "query-parameter": "ARGS_GET",
  "body-parameter": "ARGS_POST",
};

const BODY_FIELDS = new Set(["parameter", "body-parameter"]);

export const VALUE_COMPARES = [
  { id: "equals", label: "equals" },
  { id: "contains", label: "contains" },
  { id: "starts", label: "starts with" },
  { id: "ends", label: "ends with" },
];

const COMPARE_OPERATOR = { equals: "streq", contains: "contains", starts: "beginsWith", ends: "endsWith" };
const KIND_NOUN = {
  header: "header",
  cookie: "cookie",
  parameter: "parameter",
  "query-parameter": "query parameter",
  "body-parameter": "body parameter",
};

export function patchStyle(form) {
  if (form.approach === "payload" || form.approach === "value") return form.approach;
  const hasValue = (form.fields || []).some((field) => String(field.value || "").trim());
  const hasPayload = (form.phrases || []).some((item) => String(item).trim())
    || String(form.regex || "").trim()
    || form.mode === "sqli"
    || form.mode === "xss";
  return hasPayload && !hasValue ? "payload" : "value";
}

export function valueFields(input) {
  return (Array.isArray(input.fields) ? input.fields : [])
    .map((field) => ({
      kind: field.kind || "header",
      name: String(field.name || "").trim(),
      compare: COMPARE_OPERATOR[field.compare] ? field.compare : "equals",
      value: String(field.value ?? "").trim(),
    }))
    .filter((field) => field.name && field.value && FIELD_COLLECTION[field.kind]);
}

function valueGroups(fields) {
  const groups = [];
  for (const field of fields) {
    const token = `${FIELD_COLLECTION[field.kind]}:${field.name}`;
    const existing = groups.find((group) => group.compare === field.compare && group.value === field.value);
    if (existing) {
      if (!existing.tokens.includes(token)) existing.tokens.push(token);
      if (!existing.labels.some((item) => item.name === field.name && item.kind === field.kind)) {
        existing.labels.push({ kind: field.kind, name: field.name });
      }
    } else {
      groups.push({
        compare: field.compare,
        value: field.value,
        tokens: [token],
        labels: [{ kind: field.kind, name: field.name }],
      });
    }
  }
  return groups;
}

function listNames(labels) {
  const names = labels.map((item) => item.name);
  const noun = KIND_NOUN[labels[0].kind] || "field";
  const sameKind = labels.every((item) => item.kind === labels[0].kind);
  const who = sameKind ? noun : "field";
  if (names.length === 1) return `the ${names[0]} ${who}`;
  if (names.length === 2) return `the ${names[0]} or ${names[1]} ${who}`;
  return `the ${names.slice(0, -1).join(", ")}, or ${names.at(-1)} ${who}`;
}

export function fieldJoiner(previous, field) {
  if (!previous) return "";
  const prevValue = String(previous.value || "").trim();
  const nextValue = String(field?.value || "").trim();
  const same = !prevValue || !nextValue
    || ((previous.compare || "equals") === (field?.compare || "equals") && prevValue === nextValue);
  return same ? "or" : "and";
}

export function incidentSentence(form) {
  const verb = form.outcome === "score" ? "Add a score" : form.outcome === "log" ? "Log the request" : "Block the request";
  if (patchStyle(form) === "payload") {
    return `${verb} if the payload shows up in the places you select.`;
  }
  const groups = valueGroups(valueFields(form));
  if (!groups.length) return `${verb} when a header, cookie, or parameter has the value you enter.`;
  const compareWord = { equals: "equals", contains: "contains", starts: "starts with", ends: "ends with" };
  const clauses = groups.map((group) => `${listNames(group.labels)} ${compareWord[group.compare]} ${group.value}`);
  let text = clauses.length === 1 ? clauses[0] : `${clauses.slice(0, -1).join(", ")} and ${clauses.at(-1)}`;
  if (String(form.pathPrefix || "").trim()) text += `, and the path starts with ${form.pathPrefix.trim()}`;
  if (String(form.method || "").trim()) text += `, and the method is ${form.method.trim().toUpperCase()}`;
  return `${verb} if ${text}.`;
}

export function fieldsOf(input) {
  const listed = (Array.isArray(input.fields) ? input.fields : [])
    .map((field) => ({ kind: field.kind || "header", name: String(field.name || "").trim() }))
    .filter((field) => field.name);
  if (!listed.length && String(input.headerName || "").trim()) {
    listed.push({ kind: "header", name: String(input.headerName).trim() });
  }
  return listed;
}

export function fieldsProblem(input) {
  for (const field of fieldsOf(input)) {
    if (!FIELD_COLLECTION[field.kind]) return "Choose header, cookie, or parameter.";
    if (/[|\s]/.test(field.name)) return "Use one name at a time, such as Content-Encoding. Add another field for Accept-Encoding.";
  }
  return "";
}

function specificTokens(input) {
  return fieldsOf(input).map((field) => `${FIELD_COLLECTION[field.kind]}:${field.name}`);
}

function chosenPlaces(form) {
  return Array.isArray(form.places)
    ? form.places
    : Object.entries(form.places || {}).filter(([, on]) => on).map(([name]) => name);
}

function looksInBody(places, fields) {
  return places.some((place) => place === "args" || place === "body" || place === "files")
    || fields.some((field) => BODY_FIELDS.has(field.kind));
}

export function incidentPreview(form, id = "1000001") {
  const style = patchStyle(form);
  const places = chosenPlaces(form);
  const fields = style === "value" ? valueFields(form) : fieldsOf(form);
  const problem = fieldsProblem(form);
  const needsBody = looksInBody(style === "value" ? [] : places, fields);
  const phase = problem
    ? problem
    : !fields.length && (style === "value" || !places.length)
      ? "Name a header, cookie, or parameter and enter the value, such as br."
      : needsBody
        ? "Runs after the body is read, because it looks at parameters, the body, or uploads."
        : "Runs as soon as the headers arrive.";
  const named = Boolean((form.identifier || "").trim() && (form.summary || "").trim());
  const recognized = style === "value"
    ? fields.length > 0
    : form.mode === "sqli" || form.mode === "xss"
      || (form.mode === "regex" && (form.regex || "").trim())
      || (form.mode !== "regex" && (form.phrases || []).some((item) => item.trim()));
  if (!named || !recognized || problem || (style === "payload" && !places.length && !fieldsOf(form).length)) {
    return { text: "", phase, ready: false };
  }
  const built = buildVirtualPatch({ ...form, places }, id);
  return { text: serializeLinks(built.links), phase, ready: true };
}

function chainLinks(starter, steps) {
  if (steps.length === 1) {
    Object.assign(starter, { transforms: steps[0].transforms, multiMatch: Boolean(steps[0].multiMatch) });
    return [linkShell({ variablesRaw: steps[0].variablesRaw, operator: steps[0].operator, actions: starter })];
  }
  return steps.map((step, index) => {
    const actions = index === 0 ? starter : emptyActions();
    actions.transforms = step.transforms;
    actions.multiMatch = Boolean(step.multiMatch);
    if (index === steps.length - 1 && steps.length > 1) actions.capture = true;
    return linkShell({ variablesRaw: step.variablesRaw, operator: step.operator, actions });
  });
}

export function buildVirtualPatch(input, id) {
  const style = patchStyle(input);
  const specific = specificTokens(input);
  const places = input.places?.length
    ? input.places
    : (specific.length || style === "value")
      ? []
      : ["args", "url"];
  const tokens = [];
  for (const place of places) {
    for (const token of PLACE_TOKENS[place] || []) tokens.push(token);
  }
  if (style !== "value") {
    for (const token of specific) tokens.push(token);
  }
  const variablesRaw = [...new Set(tokens)].join("|") || "ARGS|REQUEST_URI";

  let operator;
  let transforms = ["none", "urlDecodeUni", "htmlEntityDecode"];
  let multiMatch = false;
  const valueSteps = style === "value"
    ? valueGroups(valueFields(input)).map((group) => ({
      variablesRaw: group.tokens.join("|"),
      operator: { negated: false, name: COMPARE_OPERATOR[group.compare], arg: group.value },
      transforms: ["none"],
    }))
    : [];
  if (input.mode === "sqli") {
    operator = { negated: false, name: "detectSQLi", arg: "" };
    transforms = ["none", "utf8toUnicode", "urlDecodeUni", "removeNulls"];
    multiMatch = true;
  } else if (input.mode === "xss") {
    operator = { negated: false, name: "detectXSS", arg: "" };
    transforms = ["none", "utf8toUnicode", "urlDecodeUni", "htmlEntityDecode", "jsDecode"];
    multiMatch = true;
  } else if (input.mode === "regex") {
    operator = { negated: false, name: "rx", arg: input.regex.trim() };
  } else {
    const phrases = (input.phrases || []).map((item) => item.trim()).filter(Boolean);
    const body = phrases.map(escapeRegex).join("|");
    const wrapped = input.ignoreCase === false ? `(?:${body})` : `(?i:${body})`;
    operator = { negated: false, name: "rx", arg: wrapped };
  }

  const needsBody = style === "value"
    ? valueFields(input).some((field) => BODY_FIELDS.has(field.kind))
    : looksInBody(places, fieldsOf(input));
  const phase = input.phase && input.phase !== "auto" ? input.phase : needsBody ? "2" : "1";
  const identifier = (input.identifier || "untitled").trim();
  const summary = (input.summary || "custom signature").trim();
  const tags = ["virtual-patch"];
  if (/^CVE-\d{4}-\d+$/i.test(identifier)) tags.push(identifier.toUpperCase());
  else tags.push(slugify(identifier));

  const starter = emptyActions();
  starter.id = String(id);
  starter.phase = phase;
  starter.msg = `Virtual patch ${identifier}: ${summary}`;
  starter.logdata = "Matched %{MATCHED_VAR_NAME}: %{MATCHED_VAR}";
  starter.severity = "CRITICAL";
  starter.ver = identifier;
  starter.tags = tags;
  starter.log = "log";
  if (input.outcome === "score") {
    starter.disruptive = "block";
    starter.setvars = ["tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}"];
  } else if (input.outcome === "log") {
    starter.disruptive = "pass";
  } else {
    starter.disruptive = "deny";
    starter.status = input.status || "403";
  }

  const narrow = [];
  if (input.pathPrefix && input.pathPrefix.trim()) {
    narrow.push({
      variablesRaw: "REQUEST_FILENAME",
      operator: { negated: false, name: "beginsWith", arg: input.pathPrefix.trim() },
      transforms: ["none"],
    });
  }
  if (input.method && input.method.trim()) {
    narrow.push({
      variablesRaw: "REQUEST_METHOD",
      operator: { negated: false, name: "streq", arg: input.method.trim().toUpperCase() },
      transforms: ["none"],
    });
  }
  const matchSteps = style === "value" && valueSteps.length
    ? valueSteps
    : [{ variablesRaw, operator, transforms, multiMatch }];
  const links = chainLinks(starter, [...narrow, ...matchSteps]);

  const sourceName = slugify(identifier.startsWith("virtual-patch") ? identifier : `virtual-patch-${identifier}`);
  return { sourceName, links, phase, needsBody };
}

export function recipeLinks(recipeId, id) {
  const actions = emptyActions();
  actions.id = String(id);
  actions.phase = "2";
  actions.disruptive = "deny";
  actions.status = "403";
  actions.log = "log";
  actions.severity = "CRITICAL";
  actions.tags = ["custom"];
  actions.transforms = ["none", "urlDecodeUni"];
  actions.logdata = "Matched %{MATCHED_VAR_NAME}: %{MATCHED_VAR}";
  actions.ver = "custom/1";

  if (recipeId === "path") {
    actions.phase = "1";
    actions.msg = "Blocked URL path";
    actions.tags = ["custom", "path"];
    actions.transforms = ["none"];
    return [linkShell({
      variablesRaw: "REQUEST_FILENAME",
      operator: { negated: false, name: "rx", arg: "^/admin(?:/|$)" },
      actions,
    })];
  }
  if (recipeId === "phrase") {
    actions.msg = "Blocked a known payload";
    actions.phase = "2";
    return [linkShell({
      variablesRaw: "ARGS|REQUEST_URI|REQUEST_HEADERS",
      operator: { negated: false, name: "rx", arg: "(?i:placeholder-payload)" },
      actions,
    })];
  }
  if (recipeId === "sqli") {
    actions.msg = "SQL injection in user input";
    actions.disruptive = "block";
    actions.status = "";
    actions.multiMatch = true;
    actions.transforms = ["none", "utf8toUnicode", "urlDecodeUni", "removeNulls"];
    actions.setvars = [
      "tx.sql_injection_score=+%{tx.critical_anomaly_score}",
      "tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}",
    ];
    actions.tags = ["custom", "attack-sqli"];
    return [linkShell({
      variablesRaw: "ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_HEADERS:User-Agent",
      operator: { negated: false, name: "detectSQLi", arg: "" },
      actions,
    })];
  }
  if (recipeId === "xss") {
    actions.msg = "Script injection in parameters";
    actions.disruptive = "block";
    actions.status = "";
    actions.multiMatch = true;
    actions.transforms = ["none", "urlDecodeUni", "htmlEntityDecode"];
    actions.setvars = [
      "tx.xss_score=+%{tx.critical_anomaly_score}",
      "tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}",
    ];
    actions.tags = ["custom", "attack-xss"];
    return [linkShell({
      variablesRaw: "ARGS|ARGS_NAMES|REQUEST_COOKIES",
      operator: { negated: false, name: "detectXSS", arg: "" },
      actions,
    })];
  }
  if (recipeId === "header") {
    actions.phase = "1";
    actions.status = "431";
    actions.msg = "HTTP header is too large";
    actions.transforms = ["none", "length"];
    actions.tags = ["custom", "protocol"];
    return [linkShell({
      variablesRaw: "REQUEST_HEADERS|REQUEST_HEADERS_NAMES",
      operator: { negated: false, name: "gt", arg: "8192" },
      actions,
    })];
  }
  actions.msg = "";
  actions.variablesRaw = "ARGS";
  return [linkShell({
    variablesRaw: "ARGS|REQUEST_URI",
    operator: { negated: false, name: "rx", arg: "" },
    actions,
  })];
}
