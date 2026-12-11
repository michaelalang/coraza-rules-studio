// SecLang reader and writer for Coraza / ModSecurity rules stored in RuleSource objects.
// Untouched rule text is kept verbatim. Serialization is only used after an edit.

const DISRUPTIVE = new Set(["deny", "pass", "drop", "allow", "block", "redirect", "proxy"]);

export function emptyActions() {
  return {
    id: "",
    phase: "",
    disruptive: "",
    disruptiveValue: "",
    status: "",
    msg: "",
    logdata: "",
    severity: "",
    ver: "",
    tags: [],
    transforms: [],
    setvars: [],
    ctls: [],
    skipAfter: "",
    skip: "",
    log: "",
    audit: "",
    capture: false,
    multiMatch: false,
    chain: false,
    other: [],
  };
}

export function cutQuoted(s) {
  if (!s || s[0] !== '"') {
    throw new Error("expected a quoted string");
  }
  let escapes = 0;
  for (let i = 1; i < s.length; i++) {
    const c = s[i];
    if (c !== '"') {
      escapes = c === "\\" ? escapes + 1 : 0;
      continue;
    }
    if (escapes % 2 === 1) {
      escapes = 0;
      continue;
    }
    return [s.slice(0, i + 1), s.slice(i + 1)];
  }
  throw new Error("missing the closing quote");
}

export function unescapeQuoted(s) {
  if (!s.includes("\\")) return s;
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && s[i + 1] === '"') {
      out += '"';
      i++;
      continue;
    }
    out += s[i];
  }
  return out;
}

function stripDoubleQuotes(s) {
  if (s.length >= 2 && s[0] === '"' && s.at(-1) === '"') return s.slice(1, -1);
  return s;
}

// Action values keep Coraza's backslash escapes in the file. The editor works
// with the characters the author meant: \' and \" become quotes.
export function decodeActionValue(raw) {
  let v = String(raw ?? "").trim();
  if (v.length >= 2 && v[0] === "'" && v.at(-1) === "'") v = v.slice(1, -1);
  let out = "";
  for (let i = 0; i < v.length; i++) {
    if (v[i] === "\\" && (v[i + 1] === "'" || v[i + 1] === '"')) {
      out += v[i + 1];
      i++;
      continue;
    }
    out += v[i];
  }
  return out;
}

export function parseActionList(actions) {
  const items = [];
  let cur = "";
  let inQuote = false;
  for (let i = 0; i < actions.length; i++) {
    const c = actions[i];
    if (c === "\\" && i + 1 < actions.length) {
      cur += c + actions[i + 1];
      i++;
      continue;
    }
    if (c === "'") {
      inQuote = !inQuote;
      cur += c;
      continue;
    }
    if (c === "," && !inQuote) {
      if (cur.trim()) items.push(cur.trim());
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim()) items.push(cur.trim());
  return items.map(parseOneAction);
}

function parseOneAction(raw) {
  const i = raw.indexOf(":");
  if (i === -1) return { key: raw.toLowerCase(), value: "" };
  return {
    key: raw.slice(0, i).trim().toLowerCase(),
    value: decodeActionValue(raw.slice(i + 1)),
  };
}

export function fieldsFromActions(list) {
  const fields = emptyActions();
  for (const action of list) {
    switch (action.key) {
      case "id":
        fields.id = action.value;
        break;
      case "phase":
        fields.phase = action.value;
        break;
      case "status":
        fields.status = action.value;
        break;
      case "msg":
        fields.msg = action.value;
        break;
      case "logdata":
        fields.logdata = action.value;
        break;
      case "severity":
        fields.severity = action.value;
        break;
      case "ver":
        fields.ver = action.value;
        break;
      case "tag":
        fields.tags.push(action.value);
        break;
      case "t":
        fields.transforms.push(action.value);
        break;
      case "setvar":
        fields.setvars.push(action.value);
        break;
      case "ctl":
        fields.ctls.push(action.value);
        break;
      case "skipafter":
        fields.skipAfter = action.value;
        break;
      case "skip":
        fields.skip = action.value;
        break;
      case "log":
        fields.log = "log";
        break;
      case "nolog":
        fields.log = "nolog";
        break;
      case "auditlog":
        fields.audit = "auditlog";
        break;
      case "noauditlog":
        fields.audit = "noauditlog";
        break;
      case "capture":
        fields.capture = true;
        break;
      case "multimatch":
        fields.multiMatch = true;
        break;
      case "chain":
        fields.chain = true;
        break;
      default:
        if (DISRUPTIVE.has(action.key)) {
          fields.disruptive = action.key;
          fields.disruptiveValue = action.value;
        } else {
          fields.other.push(action);
        }
    }
  }
  return fields;
}

export function parseOperator(inner) {
  let s = inner.trim();
  let negated = false;
  if (s.startsWith("!")) {
    negated = true;
    s = s.slice(1).trim();
  }
  if (!s.startsWith("@")) return { negated, name: "rx", arg: s };
  s = s.slice(1);
  const sp = s.search(/\s/);
  if (sp === -1) return { negated, name: s, arg: "" };
  return { negated, name: s.slice(0, sp), arg: s.slice(sp + 1).trim() };
}

export function logicalLine(raw) {
  let out = "";
  for (const line of String(raw).split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    out += trimmed.endsWith("\\") ? trimmed.slice(0, -1) : trimmed;
  }
  return out.trim();
}

function parseSecRule(rest) {
  const sp = rest.search(/\s/);
  if (sp < 0) throw new Error("this SecRule has no operator");
  const variablesRaw = rest.slice(0, sp).trim();
  let after = rest.slice(sp).trim();
  if (!after.startsWith('"')) throw new Error("the operator must be quoted");
  const [opTok, rest1] = cutQuoted(after);
  const operator = parseOperator(unescapeQuoted(stripDoubleQuotes(opTok)));
  after = rest1.trim();
  let actionList = [];
  if (after) {
    const [actTok] = cutQuoted(after);
    actionList = parseActionList(stripDoubleQuotes(actTok));
  }
  return {
    kind: "rule",
    directive: "SecRule",
    variablesRaw,
    operator,
    actionList,
    actions: fieldsFromActions(actionList),
  };
}

function parseSecAction(rest) {
  const trimmed = rest.trim();
  if (!trimmed.startsWith('"')) throw new Error("SecAction expects a quoted action list");
  const [tok] = cutQuoted(trimmed);
  const actionList = parseActionList(stripDoubleQuotes(tok));
  return {
    kind: "action",
    directive: "SecAction",
    variablesRaw: "",
    operator: null,
    actionList,
    actions: fieldsFromActions(actionList),
  };
}

function parseMarker(rest) {
  let name = rest.trim();
  if (name.startsWith('"')) name = unescapeQuoted(stripDoubleQuotes(cutQuoted(name)[0]));
  return baseLink({ kind: "marker", directive: "SecMarker", marker: name });
}

function parseException(directive, rest) {
  const trimmed = rest.trim();
  const sp = trimmed.search(/\s/);
  if (sp < 0) throw new Error("this exception is missing its target");
  const id = trimmed.slice(0, sp);
  let target = trimmed.slice(sp).trim();
  if (target.startsWith('"')) target = unescapeQuoted(stripDoubleQuotes(cutQuoted(target)[0]));
  const by = /ByTag$/i.test(directive) ? "tag" : "id";
  return baseLink({
    kind: "exception",
    directive,
    exception: { by, id, target },
  });
}

function parseConfig(directive, rest) {
  return baseLink({ kind: "config", directive, argsRaw: rest.trim() });
}

function baseLink(extra) {
  return {
    kind: "unknown",
    directive: "",
    variablesRaw: "",
    operator: null,
    marker: "",
    argsRaw: "",
    exception: null,
    actionList: [],
    actions: emptyActions(),
    error: "",
    ...extra,
  };
}

export function parseStatement(raw) {
  try {
    const logical = logicalLine(raw);
    const match = logical.match(/^(Sec[A-Za-z0-9]+)\s*([\s\S]*)$/);
    if (!match) {
      return baseLink({ kind: "unknown", raw, error: "Not a SecLang directive" });
    }
    const directive = match[1];
    const rest = match[2] ?? "";
    if (directive === "SecRule") return parseSecRule(rest);
    if (directive === "SecAction") return parseSecAction(rest);
    if (directive === "SecMarker") return parseMarker(rest);
    if (/^SecRule(Update|Remove)/.test(directive)) return parseException(directive, rest);
    return parseConfig(directive, rest);
  } catch (err) {
    return baseLink({ kind: "unknown", raw, error: err.message || String(err) });
  }
}

function isDirectiveStart(line) {
  const trimmed = line.trim();
  return Boolean(trimmed) && !trimmed.startsWith("#") && /^Sec[A-Za-z]/.test(trimmed);
}

// Split rule text into gaps (comments, blank lines) and directives.
// Concatenating piece text with newlines reproduces the original string.
export function splitRules(text) {
  const lines = String(text).split("\n");
  const groups = [];
  let current = { type: "gap", lines: [] };
  const push = () => {
    if (current.type === "gap" && current.lines.length === 0) return;
    groups.push(current);
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (isDirectiveStart(line)) {
      push();
      current = { type: "stmt", lines: [line] };
      continue;
    }
    if (current.type === "stmt") {
      const trimmed = line.trim();
      if (trimmed === "" || trimmed.startsWith("#")) {
        let j = i;
        while (j < lines.length && (lines[j].trim() === "" || lines[j].trim().startsWith("#"))) j++;
        if (j >= lines.length || isDirectiveStart(lines[j])) {
          push();
          current = { type: "gap", lines: [line] };
          continue;
        }
      }
      current.lines.push(line);
      continue;
    }
    current.lines.push(line);
  }
  push();

  const pieces = [];
  const textOf = (bundle) => bundle.map((group) => group.lines.join("\n")).join("\n");
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i];
    if (group.type === "gap") {
      pieces.push({ type: "gap", text: group.lines.join("\n") });
      continue;
    }
    const bundle = [group];
    const links = [parseStatement(group.lines.join("\n"))];
    let tail = links[0];
    while (tail.actions?.chain) {
      const next = groups[i + 1];
      if (!next || next.type !== "stmt") break;
      const child = parseStatement(next.lines.join("\n"));
      if (child.kind !== "rule" && child.kind !== "action") break;
      bundle.push(next);
      links.push(child);
      tail = child;
      i++;
    }
    pieces.push({
      type: "rule",
      text: textOf(bundle),
      links,
      dirty: false,
      generated: null,
    });
  }
  return pieces;
}

export function rulesTextFromPieces(pieces) {
  return (pieces || []).map((piece) => {
    if (piece.type === "rule" && piece.dirty && piece.generated != null) return piece.generated;
    return piece.text || "";
  }).join("\n");
}

const QUOTED_ACTION_KEYS = new Set(["msg", "logdata", "tag", "ver", "setvar", "severity"]);

function quoteActionValue(key, value) {
  const text = value == null ? "" : String(value);
  const escaped = text.replace(/'/g, "\\'").replace(/"/g, '\\"');
  if (QUOTED_ACTION_KEYS.has(key) || text === "" || /[^A-Za-z0-9_./:%{}+\-=]/.test(text)) {
    return `'${escaped}'`;
  }
  return text;
}

export function actionParts(actions, emitChain) {
  const parts = [];
  const push = (key, value) => {
    if (value === "" || value == null) parts.push(key);
    else parts.push(`${key}:${quoteActionValue(key, value)}`);
  };
  if (actions.id) push("id", actions.id);
  if (actions.phase) push("phase", actions.phase);
  if (actions.disruptive) {
    if (actions.disruptiveValue) push(actions.disruptive, actions.disruptiveValue);
    else parts.push(actions.disruptive);
  }
  if (actions.status) push("status", actions.status);
  for (const transform of actions.transforms || []) push("t", transform);
  if (actions.log) parts.push(actions.log);
  if (actions.audit) parts.push(actions.audit);
  if (actions.capture) parts.push("capture");
  if (actions.multiMatch) parts.push("multiMatch");
  if (actions.msg) push("msg", actions.msg);
  if (actions.logdata) push("logdata", actions.logdata);
  for (const tag of actions.tags || []) push("tag", tag);
  if (actions.severity) push("severity", actions.severity);
  if (actions.ver) push("ver", actions.ver);
  for (const setvar of actions.setvars || []) push("setvar", setvar);
  for (const ctl of actions.ctls || []) push("ctl", ctl);
  if (actions.skipAfter) push("skipAfter", actions.skipAfter);
  if (actions.skip) push("skip", actions.skip);
  for (const other of actions.other || []) {
    if (other.value) push(other.key, other.value);
    else parts.push(other.key);
  }
  if (emitChain) parts.push("chain");
  return parts;
}

export function formatOperator(operator) {
  const bang = operator.negated ? "!" : "";
  const arg = operator.arg ? ` ${operator.arg}` : "";
  const inner = `${bang}@${operator.name}${arg}`.replace(/"/g, '\\"');
  return `"${inner}"`;
}

function formatRuleLine(directiveLine, parts, indent) {
  const pad = " ".repeat(indent);
  const cont = " ".repeat(indent + 4);
  if (!parts.length) return `${pad}${directiveLine}`;
  if (parts.length <= 3 && parts.join(",").length < 72 && !parts.some((part) => part.includes("'"))) {
    return `${pad}${directiveLine} "${parts.join(",")}"`;
  }
  if (parts.length === 1) {
    return `${pad}${directiveLine} \\\n${cont}"${parts[0]}"`;
  }
  const lines = [`${pad}${directiveLine} \\`];
  parts.forEach((part, index) => {
    if (index === 0) lines.push(`${cont}"${part},\\`);
    else if (index === parts.length - 1) lines.push(`${cont}${part}"`);
    else lines.push(`${cont}${part},\\`);
  });
  return lines.join("\n");
}

export function serializeLink(link, depth, emitChain) {
  const indent = depth * 4;
  const pad = " ".repeat(indent);
  if (link.kind === "marker") {
    return `${pad}SecMarker "${String(link.marker).replace(/"/g, '\\"')}"`;
  }
  if (link.kind === "exception") {
    const target = String(link.exception.target).replace(/"/g, '\\"');
    return `${pad}${link.directive} ${link.exception.id} "${target}"`;
  }
  if (link.kind === "config") {
    const args = link.argsRaw ? ` ${link.argsRaw}` : "";
    return `${pad}${link.directive}${args}`;
  }
  if (link.kind === "unknown") return link.raw || "";
  if (link.kind === "action" || link.directive === "SecAction") {
    return formatRuleLine("SecAction", actionParts(link.actions, emitChain), indent);
  }
  const head = `SecRule ${String(link.variablesRaw || "").trim()} ${formatOperator(link.operator)}`;
  return formatRuleLine(head, actionParts(link.actions, emitChain), indent);
}

export function serializeLinks(links) {
  return links.map((link, index) => serializeLink(link, index, index < links.length - 1)).join("\n");
}

export function cloneLinks(links) {
  return JSON.parse(JSON.stringify(links));
}

// Split a variable expression on | while respecting /regex/ selectors.
export function splitVarTokens(raw) {
  const parts = [];
  let buf = "";
  let regex = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (regex) {
      buf += c;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (c === "\\") {
        escaped = true;
        continue;
      }
      if (c === "/") regex = false;
      continue;
    }
    if (c === "|") {
      if (buf) parts.push(buf);
      buf = "";
      continue;
    }
    buf += c;
    if (c === "/" && /:[^|]*\/$/.test(buf) && !/^(?:!|&)*(?:XML|JSON):/i.test(buf)) regex = true;
  }
  if (buf) parts.push(buf);
  return parts;
}

export function roleOf(link) {
  if (!link) return "unknown";
  if (link.kind === "marker") return "marker";
  if (link.kind === "exception") return "exception";
  if (link.kind === "config") return "config";
  if (link.kind === "unknown") return "unknown";
  const actions = link.actions || emptyActions();
  const vars = link.variablesRaw || "";
  if (
    actions.skipAfter &&
    !actions.msg &&
    link.operator &&
    ["lt", "gt", "ge", "eq"].includes(link.operator.name) &&
    /PARANOIA_LEVEL/i.test(vars)
  ) {
    return "scaffold";
  }
  if (!actions.msg && actions.skipAfter && (actions.disruptive === "pass" || !actions.disruptive)) {
    return "scaffold";
  }
  if (
    !actions.msg &&
    (actions.disruptive === "pass" || !actions.disruptive) &&
    actions.log !== "log" &&
    (actions.setvars.length || actions.ctls.length || link.kind === "action")
  ) {
    return "setup";
  }
  return "signal";
}

export function collectIds(docs) {
  const ids = [];
  for (const doc of docs) {
    for (const piece of doc.pieces || []) {
      if (piece.type !== "rule") continue;
      for (const link of piece.links) {
        if (link.actions?.id) ids.push(String(link.actions.id));
      }
    }
  }
  return ids;
}

export function suggestId(docs) {
  const used = new Set(collectIds(docs));
  let n = 1000001;
  while (used.has(String(n))) n++;
  return String(n);
}
