import { splitRules, splitVarTokens } from "./seclang.js";

export function compileSecLang(text) {
  const source = String(text || "").trim();
  if (!source) return { ok: false, error: "There is no SecLang to compile." };
  let pieces = [];
  try {
    pieces = splitRules(source.endsWith("\n") ? source : `${source}\n`).filter((piece) => piece.type === "rule");
  } catch (error) {
    return { ok: false, error: error?.message || "Could not compile this SecLang." };
  }
  if (!pieces.length) return { ok: false, error: "There is no SecLang to compile." };
  const unknown = pieces.flatMap((piece) => piece.links || []).find((link) => link.kind === "unknown");
  if (unknown) return { ok: false, error: unknown.error || "Could not compile this SecLang." };
  return { ok: true, links: pieces[0].links, statements: pieces[0].links.length };
}

function safeDecode(value) {
  try {
    return decodeURIComponent(String(value).replace(/\+/g, " "));
  } catch {
    return String(value).replace(/\+/g, " ");
  }
}

function formPairs(text) {
  const out = [];
  for (const part of String(text || "").split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    out.push({
      name: safeDecode(eq < 0 ? part : part.slice(0, eq)),
      value: safeDecode(eq < 0 ? "" : part.slice(eq + 1)),
    });
  }
  return out;
}

function headerRows(request) {
  return (request.headers || []).filter((row) => String(row.name || "").trim());
}

function cookieRows(request) {
  const raw = headerRows(request)
    .filter((row) => row.name.toLowerCase() === "cookie")
    .map((row) => row.value)
    .join("; ");
  const out = [];
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    out.push({ name: part.slice(0, eq).trim(), value: part.slice(eq + 1).trim() });
  }
  return out;
}

function named(rows, name) {
  if (!name) return rows.map((row) => row.value);
  return rows.filter((row) => row.name.toLowerCase() === name.toLowerCase()).map((row) => row.value);
}

function rawValues(token, request) {
  const colon = token.indexOf(":");
  const collection = colon < 0 ? token : token.slice(0, colon);
  const name = colon < 0 ? "" : token.slice(colon + 1);
  const query = formPairs(request.query);
  const body = formPairs(request.body);
  if (collection === "REQUEST_HEADERS") return named(headerRows(request), name);
  if (collection === "REQUEST_COOKIES") return named(cookieRows(request), name);
  if (collection === "ARGS") return named([...query, ...body], name);
  if (collection === "ARGS_GET") return named(query, name);
  if (collection === "ARGS_POST") return named(body, name);
  if (collection === "REQUEST_METHOD") return [String(request.method || "GET")];
  if (collection === "REQUEST_FILENAME") return [String(request.path || "/")];
  if (collection === "REQUEST_URI") {
    const path = String(request.path || "/");
    const queryText = String(request.query || "");
    return [queryText ? `${path}?${queryText}` : path];
  }
  if (collection === "QUERY_STRING") return [String(request.query || "")];
  if (collection === "REQUEST_BODY") return [String(request.body || "")];
  if (collection === "REMOTE_ADDR") return [String(request.client || "")];
  if (collection === "FILES_NAMES") return [];
  return null;
}

function valuesFor(token, request) {
  let count = false;
  let name = token;
  if (name.startsWith("&")) {
    count = true;
    name = name.slice(1);
  }
  const values = rawValues(name, request);
  if (values == null) return null;
  return count ? [String(values.length)] : values;
}

function applyTransforms(value, transforms) {
  let current = String(value ?? "");
  for (const name of transforms || []) {
    if (!name || name === "none") continue;
    if (name === "lowercase") current = current.toLowerCase();
    else if (name === "uppercase") current = current.toUpperCase();
    else if (name === "length") current = String(current.length);
    else if (name === "urlDecode" || name === "urlDecodeUni") current = safeDecode(current);
    else if (name === "trim" || name === "removeWhitespace") current = current.trim();
    else return { supported: false, name };
  }
  return { supported: true, value: current };
}

function ipv4(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((part) => Number(part));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0);
}

function ipMatch(ip, arg) {
  return String(arg).split(/[\s,]+/).filter(Boolean).some((item) => {
    if (item === ip) return true;
    const slash = item.indexOf("/");
    if (slash < 0) return false;
    const base = ipv4(item.slice(0, slash));
    const addr = ipv4(ip);
    const bits = Number(item.slice(slash + 1));
    if (base == null || addr == null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    if (bits === 0) return true;
    const mask = bits === 32 ? 0xffffffff : ((~0 << (32 - bits)) >>> 0);
    return (base & mask) === (addr & mask);
  });
}

function applyOperator(name, arg, value) {
  if (name === "unconditionalMatch") return { supported: true, matched: true };
  if (name === "streq") return { supported: true, matched: value === arg };
  if (name === "contains") return { supported: true, matched: value.includes(arg) };
  if (name === "beginsWith") return { supported: true, matched: value.startsWith(arg) };
  if (name === "endsWith") return { supported: true, matched: value.endsWith(arg) };
  if (name === "rx") {
    try {
      return { supported: true, matched: new RegExp(arg).test(value) };
    } catch {
      return { supported: false, name: "rx" };
    }
  }
  if (name === "eq" || name === "gt" || name === "lt" || name === "ge" || name === "le") {
    const left = Number(value);
    const right = Number(arg);
    if (!Number.isFinite(left) || !Number.isFinite(right)) return { supported: true, matched: false };
    const matched = name === "eq" ? left === right
      : name === "gt" ? left > right
        : name === "lt" ? left < right
          : name === "ge" ? left >= right
            : left <= right;
    return { supported: true, matched };
  }
  if (name === "within") {
    return { supported: true, matched: String(arg).split(/\s+/).filter(Boolean).includes(value) };
  }
  if (name === "ipMatch") return { supported: true, matched: ipMatch(value, arg) };
  return { supported: false, name: name || "operator" };
}

function evalLink(link, request) {
  if (link.kind === "action") return { matched: true, decided: true, text: "The action runs for every request." };
  if (link.kind !== "rule") return { matched: false, decided: false, text: "This directive is not checked against the sample request." };
  const operator = link.operator || { name: "rx", arg: "", negated: false };
  if (operator.name === "detectSQLi" || operator.name === "detectXSS") {
    return { matched: false, decided: false, text: `@${operator.name} needs the Coraza engine.` };
  }
  if (operator.name === "unconditionalMatch") {
    return { matched: !operator.negated, decided: true, text: "The condition matches every request." };
  }
  const tokens = splitVarTokens(link.variablesRaw || "");
  if (!tokens.length) return { matched: false, decided: false, text: "The rule has no target." };
  if (tokens.some((token) => token.startsWith("!") || token.includes("/"))) {
    return { matched: false, decided: false, text: "This target uses an exclusion or a selector this check does not evaluate yet." };
  }
  let sawValue = false;
  for (const token of tokens) {
    const values = valuesFor(token, request);
    if (values == null) {
      return { matched: false, decided: false, text: `This check does not evaluate ${token} yet.` };
    }
    for (const value of values) {
      sawValue = true;
      const transformed = applyTransforms(value, link.actions?.transforms || []);
      if (!transformed.supported) {
        return { matched: false, decided: false, text: `The ${transformed.name} transform needs the Coraza engine.` };
      }
      const result = applyOperator(operator.name, operator.arg || "", transformed.value);
      if (!result.supported) {
        return { matched: false, decided: false, text: `@${result.name} needs the Coraza engine.` };
      }
      const matched = operator.negated ? !result.matched : result.matched;
      if (matched) return { matched: true, decided: true, text: `Matched ${token}.` };
    }
  }
  if (!sawValue) return { matched: false, decided: true, text: `No value for ${tokens.join(" or ")}.` };
  return { matched: false, decided: true, text: `Did not match ${tokens.join(" or ")}.` };
}

export function replayRequest(links, request) {
  const steps = [];
  for (const link of links || []) {
    const step = evalLink(link, request || {});
    steps.push(step);
    if (!step.decided || !step.matched) {
      return { matched: false, decided: step.decided, steps, actions: links[0]?.actions || {} };
    }
  }
  return { matched: true, decided: true, steps, actions: links[0]?.actions || {} };
}

export function replaySummary(compiled, replayed) {
  const compiledLine = `Compiled ${compiled.statements} statement${compiled.statements === 1 ? "" : "s"}.`;
  if (!replayed.decided) {
    const why = replayed.steps.find((step) => !step.decided);
    return { tone: "warn", title: "Compiled, match not decided", detail: `${compiledLine} ${why?.text || "An operator in this rule is not evaluated here."}` };
  }
  const steps = replayed.steps.map((step) => step.text).join(" ");
  if (!replayed.matched) {
    return { tone: "info", title: "Would not match", detail: `${compiledLine} ${steps}` };
  }
  const actions = replayed.actions || {};
  if (actions.disruptive === "deny") {
    return { tone: "bad", title: `Would block with HTTP ${actions.status || "403"}`, detail: `${compiledLine} ${steps}` };
  }
  if (actions.disruptive === "block") {
    return { tone: "warn", title: "Would add to the anomaly score", detail: `${compiledLine} ${steps}` };
  }
  if (actions.disruptive === "pass") {
    return { tone: "ok", title: "Would match and allow", detail: `${compiledLine} ${steps}` };
  }
  return { tone: "info", title: "Would match", detail: `${compiledLine} ${steps}` };
}
