import { configCopy, CONFIG_TITLES } from "./catalog.js";
import { roleOf, splitVarTokens } from "./seclang.js";

const VAR_PHRASES = {
  ARGS: "parameter values",
  ARGS_GET: "query parameters",
  ARGS_POST: "body parameters",
  ARGS_NAMES: "parameter names",
  ARGS_GET_NAMES: "query parameter names",
  ARGS_POST_NAMES: "body parameter names",
  REQUEST_URI: "the URL",
  REQUEST_URI_RAW: "the raw URL",
  REQUEST_FILENAME: "the URL path",
  REQUEST_BASENAME: "the file name",
  REQUEST_METHOD: "the HTTP method",
  REQUEST_PROTOCOL: "the protocol",
  QUERY_STRING: "the query string",
  REQUEST_HEADERS: "request headers",
  REQUEST_HEADERS_NAMES: "header names",
  REQUEST_COOKIES: "cookies",
  REQUEST_COOKIES_NAMES: "cookie names",
  REQUEST_BODY: "the raw body",
  REQUEST_LINE: "the request line",
  RESPONSE_BODY: "the response body",
  RESPONSE_HEADERS: "response headers",
  RESPONSE_STATUS: "the status code",
  FILES: "uploaded files",
  FILES_NAMES: "uploaded file names",
  MATCHED_VARS: "the earlier match",
  MATCHED_VAR: "the matched value",
  TX: "a stored value",
  REQBODY_ERROR: "a body parsing error",
  REQBODY_PROCESSOR: "the body parser",
  MULTIPART_STRICT_ERROR: "a multipart parsing error",
  REMOTE_ADDR: "the client address",
  UNIQUE_ID: "the request id",
};

function humanizeKey(name) {
  return name.toLowerCase().replace(/_/g, " ");
}

export function describeToken(token) {
  let text = token;
  let negated = false;
  let count = false;
  if (text.startsWith("!")) {
    negated = true;
    text = text.slice(1);
  }
  if (text.startsWith("&")) {
    count = true;
    text = text.slice(1);
  }
  const colon = text.indexOf(":");
  const name = colon === -1 ? text : text.slice(0, colon);
  const selector = colon === -1 ? "" : text.slice(colon + 1);
  let phrase = VAR_PHRASES[name] || humanizeKey(name);
  if (name === "TX" && selector) phrase = `the setting ${humanizeKey(selector)}`;
  else if (name === "XML" && selector === "/*") phrase = "XML values";
  else if (name === "XML" && selector === "//@*") phrase = "XML attributes";
  else if (selector.startsWith("/") && selector.endsWith("/") && selector.length > 2) {
    const pattern = selector.slice(1, -1);
    if (name.includes("COOKIE")) phrase = `cookies whose names match ${pattern}`;
    else if (name.endsWith("_NAMES")) phrase = `${phrase} matching ${pattern}`;
    else phrase = `${phrase} matching ${pattern}`;
  } else if (selector && name.startsWith("REQUEST_HEADERS")) phrase = `the ${selector} header`;
  else if (selector && name.includes("COOKIE")) phrase = `the cookie ${selector}`;
  else if (selector && name === "ARGS") phrase = `the parameter ${selector}`;
  else if (selector) phrase = `${phrase} (${selector})`;
  if (count) phrase = `the number of ${phrase}`;
  if (negated) phrase = `everything except ${phrase}`;
  return phrase;
}

export function describeVariables(raw) {
  if (!raw) return "the request";
  const tokens = splitVarTokens(raw);
  if (!tokens.length) return raw;
  const phrases = tokens.map(describeToken);
  if (phrases.length === 1) return phrases[0];
  if (phrases.length === 2) return `${phrases[0]} or ${phrases[1]}`;
  if (phrases.length > 4) {
    return `${phrases.slice(0, 3).join(", ")}, and ${phrases.length - 3} more`;
  }
  return `${phrases.slice(0, -1).join(", ")}, or ${phrases[phrases.length - 1]}`;
}

function clip(value, max = 72) {
  const text = String(value ?? "");
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

export function describeMatch(operator, transforms = []) {
  if (!operator) return "matches";
  const arg = operator.arg || "";
  const shown = clip(arg);
  const neg = operator.negated;
  if ((transforms || []).includes("length") && ["gt", "ge", "lt", "le", "eq"].includes(operator.name)) {
    const cmp = {
      gt: ["is longer than", "is not longer than"],
      ge: ["is at least", "is shorter than"],
      lt: ["is shorter than", "is not shorter than"],
      le: ["is at most", "is longer than"],
      eq: ["is exactly", "is not exactly"],
    }[operator.name];
    return `${neg ? cmp[1] : cmp[0]} ${shown} characters`;
  }
  const rows = {
    detectSQLi: ["looks like SQL injection", "does not look like SQL injection"],
    detectXSS: ["looks like cross-site scripting", "does not look like cross-site scripting"],
    rx: ["matches a pattern", "does not match a pattern"],
    pm: ["contains a listed phrase", "does not contain a listed phrase"],
    pmFromFile: [`contains a phrase from ${shown}`, `does not contain a phrase from ${shown}`],
    contains: [`contains “${shown}”`, `does not contain “${shown}”`],
    streq: [`is “${shown}”`, `is not “${shown}”`],
    eq: [`equals ${shown}`, `does not equal ${shown}`],
    gt: [`is greater than ${shown}`, `is not greater than ${shown}`],
    ge: [`is at least ${shown}`, `is below ${shown}`],
    lt: [`is less than ${shown}`, `is not below ${shown}`],
    le: [`is at most ${shown}`, `is above ${shown}`],
    beginsWith: [`starts with “${shown}”`, `does not start with “${shown}”`],
    endsWith: [`ends with “${shown}”`, `does not end with “${shown}”`],
    within: [`is one of ${shown}`, `is outside ${shown}`],
    ipMatch: [`is in ${shown}`, `is outside ${shown}`],
    validateUtf8Encoding: ["is not valid UTF-8", "is valid UTF-8"],
    validateUrlEncoding: ["has invalid URL encoding", "has valid URL encoding"],
    validateByteRange: [`uses bytes outside ${shown}`, `stays inside bytes ${shown}`],
    unconditionalMatch: ["is present", "is absent"],
  };
  const row = rows[operator.name];
  if (!row) return `${neg ? "does not match" : "matches"} @${operator.name}${arg ? ` ${shown}` : ""}`;
  return neg ? row[1] : row[0];
}

export function describeOutcome(actions) {
  if (!actions) return "Continue";
  if (actions.disruptive === "deny") {
    return actions.status ? `Block with HTTP ${actions.status}` : "Block the request";
  }
  if (actions.disruptive === "drop") return "Drop the connection";
  if (actions.disruptive === "allow") return "Allow the request and skip later rules";
  if (actions.disruptive === "redirect") return "Redirect the client";
  if (actions.disruptive === "block") return "Add a score";
  if (actions.log === "log" && actions.msg && (actions.disruptive === "pass" || !actions.disruptive)) {
    return "Log the match and continue";
  }
  if (actions.setvars?.length && !actions.msg) return "Store a value and continue";
  return "Continue";
}

const SCORE_NAMES = {
  critical_anomaly_score: "critical",
  error_anomaly_score: "error",
  warning_anomaly_score: "warning",
  notice_anomaly_score: "notice",
  sql_injection_score: "the SQL injection score",
  xss_score: "the XSS score",
  rce_score: "the command-injection score",
  lfi_score: "the local-file score",
  rfi_score: "the remote-file score",
  php_injection_score: "the PHP score",
  session_fixation_score: "the session score",
  http_violation_score: "the protocol score",
  inbound_anomaly_score_pl1: "the inbound score",
  inbound_anomaly_score_pl2: "the paranoia-2 score",
  inbound_anomaly_score_pl3: "the paranoia-3 score",
  inbound_anomaly_score_pl4: "the paranoia-4 score",
  outbound_anomaly_score_pl1: "the outbound score",
  anomaly_score: "the total score",
};

function scoreName(key) {
  return SCORE_NAMES[key.toLowerCase()] || humanizeKey(key);
}

export function describeScores(setvars = []) {
  const notes = [];
  for (const entry of setvars) {
    const plus = entry.match(/^tx\.([A-Za-z0-9_]+)=\+%\{tx\.([A-Za-z0-9_]+)\}$/i);
    if (plus) {
      notes.push(`Adds ${scoreName(plus[2])} points to ${scoreName(plus[1])}.`);
      continue;
    }
    const set = entry.match(/^tx\.([A-Za-z0-9_]+)=(.*)$/i);
    if (set) notes.push(`Sets ${scoreName(set[1])} to ${set[2]}.`);
  }
  return notes;
}

export function sentenceFor(link, links = [link]) {
  if (!link) return "";
  if (link.kind === "marker") return `Later rules can skip ahead to “${link.marker}”.`;
  if (link.kind === "exception") {
    const place = describeToken(link.exception.target.replace(/^!/, ""));
    const which = link.exception.by === "tag" ? `rules tagged ${link.exception.id}` : `rule ${link.exception.id}`;
    return `Do not apply ${which} to ${place}.`;
  }
  if (link.kind === "config") return configCopy(link.directive, link.argsRaw);
  if (link.kind === "unknown") return link.error || "Kept as SecLang so the original text is not rewritten.";
  const actions = link.actions;
  if (link.directive === "SecAction") {
    const outcome = describeOutcome(actions);
    return actions.msg ? `${outcome}. ${actions.msg}` : `${outcome}.`;
  }
  const where = describeVariables(link.variablesRaw);
  let what = describeMatch(link.operator, actions.transforms);
  const manyTargets = splitVarTokens(link.variablesRaw || "").length > 1;
  if (manyTargets && what.startsWith("is ")) what = `are ${what.slice(3)}`;
  if (actions.skipAfter && !actions.msg) {
    return `If ${where} ${what}, skip ahead to ${actions.skipAfter}.`;
  }
  const outcome = describeOutcome(actions);
  const many = manyTargets;
  let sentence;
  if (link.operator?.name === "detectSQLi" || link.operator?.name === "detectXSS") {
    const verb = many ? "look" : "looks";
    const noun = link.operator.name === "detectSQLi" ? "SQL injection" : "cross-site scripting";
    sentence = `${outcome} if ${where} ${verb} like ${noun}.`;
  } else {
    sentence = `${outcome} if ${where} ${what}.`;
  }
  if (links.length > 1) sentence += ` ${links.length} conditions must all match.`;
  return sentence;
}

export function titleFor(piece) {
  const link = piece.links[0];
  if (link.kind === "config") return CONFIG_TITLES[link.directive] || link.directive;
  if (link.kind === "marker") return link.marker;
  if (link.kind === "exception") {
    const target = link.exception.target.replace(/^!/, "");
    return `Ignore ${describeToken(target)}`;
  }
  if (link.actions?.msg) return link.actions.msg;
  return sentenceFor(link, piece.links);
}

const SEVERITY = {
  "0": ["Emergency", "bad"],
  "1": ["Alert", "bad"],
  "2": ["Critical", "bad"],
  "3": ["Error", "warn"],
  "4": ["Warning", "warn"],
  "5": ["Notice", "ok"],
  "6": ["Info", "ok"],
  "7": ["Debug", ""],
  EMERGENCY: ["Emergency", "bad"],
  ALERT: ["Alert", "bad"],
  CRITICAL: ["Critical", "bad"],
  ERROR: ["Error", "warn"],
  WARNING: ["Warning", "warn"],
  NOTICE: ["Notice", "ok"],
  INFO: ["Info", "ok"],
  DEBUG: ["Debug", ""],
};

export function severityInfo(value) {
  if (!value) return null;
  const hit = SEVERITY[String(value).toUpperCase()] || SEVERITY[String(value)];
  if (!hit) return { label: String(value), tone: "" };
  return { label: hit[0], tone: hit[1] };
}

const PHASE_LABEL = {
  1: "On headers",
  2: "On the body",
  3: "On the response",
  4: "On the response body",
  5: "At logging",
};

export function pillsFor(link) {
  if (!link || link.kind === "marker" || link.kind === "exception" || link.kind === "config") {
    if (link?.kind === "exception") return [{ tone: "", text: `Rule ${link.exception.id}` }];
    if (link?.kind === "config") return [{ tone: "", text: "Setting" }];
    return [];
  }
  const pills = [];
  const severity = severityInfo(link.actions?.severity);
  if (severity) pills.push({ tone: severity.tone, text: severity.label });
  if (link.actions?.phase) pills.push({ tone: "", text: PHASE_LABEL[link.actions.phase] || `Phase ${link.actions.phase}` });
  const level = (link.actions?.tags || []).find((tag) => tag.startsWith("paranoia-level/"));
  if (level) pills.push({ tone: "", text: `Level ${level.split("/")[1]}` });
  const disruptive = link.actions?.disruptive;
  if (disruptive === "deny" || disruptive === "drop") pills.push({ tone: "bad", text: "Blocks" });
  else if (disruptive === "block") pills.push({ tone: "score", text: "Scores" });
  else if (disruptive === "allow") pills.push({ tone: "ok", text: "Allows" });
  else if (link.actions?.log === "log" && disruptive === "pass") pills.push({ tone: "", text: "Logs" });
  return pills;
}

export function headingFromGap(text) {
  let found = null;
  for (const line of String(text).split("\n")) {
    let value = line.trim();
    if (value.startsWith("#")) value = value.replace(/^#\s?/, "");
    const match = value.match(/^-=+\s*(?:\[([^\]]+)\]|(.+?))\s*=-+\s*(?:\((.*)\))?\s*$/);
    if (match) found = { title: (match[1] || match[2]).trim(), note: (match[3] || "").trim() };
  }
  return found;
}

export function filterAccepts(filter, role) {
  if (filter === "all") return true;
  if (filter === "signals") return role === "signal";
  if (filter === "setup") return role === "setup" || role === "config";
  if (filter === "exceptions") return role === "exception";
  if (filter === "scaffold") return role === "scaffold" || role === "marker";
  return true;
}

export function defaultFilter(doc) {
  const counts = { signal: 0, setup: 0, config: 0, exception: 0 };
  for (const piece of doc.pieces || []) {
    if (piece.type !== "rule") continue;
    const role = roleOf(piece.links[0]);
    counts[role] = (counts[role] || 0) + 1;
  }
  if (counts.exception > counts.signal && counts.exception > 0) return "exceptions";
  if (counts.config + counts.setup > counts.signal && counts.config + counts.setup > 0) return "setup";
  if (counts.signal > 0) return "signals";
  if ((counts.scaffold || 0) + (counts.marker || 0) > 0) return "scaffold";
  return "signals";
}

export function countLabel(counts) {
  if (counts.signal) return `${counts.signal} rules`;
  if (counts.exception) return `${counts.exception} exceptions`;
  const setup = (counts.setup || 0) + (counts.config || 0);
  if (setup) return setup === 1 ? "1 setup rule" : `${setup} setup rules`;
  const checks = (counts.scaffold || 0) + (counts.marker || 0);
  if (checks) return checks === 1 ? "1 check" : `${checks} checks`;
  return "empty";
}

export function navCount(counts) {
  if (counts.signal) return counts.signal;
  if (counts.exception) return counts.exception;
  const setup = (counts.setup || 0) + (counts.config || 0);
  if (setup) return setup;
  return (counts.scaffold || 0) + (counts.marker || 0);
}

export function sectionsFor(doc, filter) {
  const sections = [];
  let current = { title: "", note: "", items: [] };
  let pending = null;
  const push = () => {
    if (current.items.length) sections.push(current);
  };
  for (const piece of doc.pieces || []) {
    if (piece.type === "gap") {
      const heading = headingFromGap(piece.text);
      if (heading) pending = heading;
      continue;
    }
    if (!filterAccepts(filter, roleOf(piece.links[0]))) continue;
    if (pending) {
      push();
      current = { title: pending.title, note: pending.note, items: [] };
      pending = null;
    }
    current.items.push(piece);
  }
  push();
  return sections;
}

export function countRoles(doc) {
  const counts = {};
  for (const piece of doc.pieces || []) {
    if (piece.type !== "rule") continue;
    const role = roleOf(piece.links[0]);
    counts[role] = (counts[role] || 0) + 1;
  }
  return counts;
}

export function workspaceInsights(docs) {
  const settings = {};
  let signals = 0;
  let exceptions = 0;
  let parsesJson = false;
  let parsesXml = false;
  for (const doc of docs) {
    if (doc.kind !== "RuleSource") continue;
    for (const piece of doc.pieces) {
      if (piece.type !== "rule") continue;
      const link = piece.links[0];
      const role = roleOf(link);
      if (role === "signal") signals++;
      if (role === "exception") exceptions++;
      for (const entry of link.actions?.setvars || []) {
        const match = entry.match(/^tx\.([A-Za-z0-9_]+)=(.+)$/i);
        if (match && settings[match[1].toLowerCase()] == null) settings[match[1].toLowerCase()] = match[2];
      }
      for (const linkItem of piece.links) {
        for (const ctl of linkItem.actions?.ctls || []) {
          if (/requestBodyProcessor=JSON/i.test(ctl)) parsesJson = true;
          if (/requestBodyProcessor=XML/i.test(ctl)) parsesXml = true;
        }
      }
    }
  }
  const files = docs.filter((doc) => doc.kind === "RuleData").reduce((sum, doc) => sum + doc.files.length, 0);
  return {
    signals,
    exceptions,
    files,
    settings,
    parsesJson,
    parsesXml,
    sources: docs.filter((doc) => doc.kind === "RuleSource").length,
  };
}
