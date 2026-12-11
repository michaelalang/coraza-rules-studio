// A cURL command copied from a browser network panel becomes one blocking rule.
// Header values stay as copied. Common browser headers are left out so the next
// visit still matches.

const SKIP_HEADERS = new Set([
  "accept",
  "accept-language",
  "accept-encoding",
  "cache-control",
  "pragma",
  "priority",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "sec-fetch-dest",
  "sec-fetch-mode",
  "sec-fetch-site",
  "sec-fetch-user",
  "user-agent",
  "upgrade-insecure-requests",
  "connection",
  "content-length",
  "cookie",
  "host",
]);

const VALUE_FLAGS = new Set([
  "-H", "--header",
  "-b", "--cookie",
  "-X", "--request",
  "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json",
  "-A", "--user-agent",
  "-e", "--referer", "--referrer",
  "--url",
  "-u", "--user",
]);

function decodePiece(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function tokenize(text) {
  const source = String(text || "").replace(/\r\n/g, "\n").replace(/\\[ \t]*\n/g, " ").replace(/\^[ \t]*\n/g, " ");
  const tokens = [];
  let i = 0;
  while (i < source.length) {
    while (i < source.length && /\s/.test(source[i])) i += 1;
    if (i >= source.length) break;
    const quote = source[i] === "'" || source[i] === '"' ? source[i] : "";
    if (quote) {
      i += 1;
      let buf = "";
      while (i < source.length && source[i] !== quote) {
        if (quote === '"' && source[i] === "\\" && i + 1 < source.length) {
          const next = source[i + 1];
          if (next === "n") buf += "\n";
          else if (next === "t") buf += "\t";
          else if (next === '"' || next === "\\" || next === "$" || next === "`") buf += next;
          else buf += `\\${next}`;
          i += 2;
          continue;
        }
        buf += source[i];
        i += 1;
      }
      if (source[i] === quote) i += 1;
      tokens.push(buf);
      continue;
    }
    let buf = "";
    while (i < source.length && !/\s/.test(source[i])) {
      buf += source[i];
      i += 1;
    }
    tokens.push(buf);
  }
  return tokens;
}

function splitFlag(token) {
  if (token.startsWith("--")) {
    const eq = token.indexOf("=");
    if (eq > 2) return { name: token.slice(0, eq), value: token.slice(eq + 1), attached: true };
    return { name: token, value: "", attached: false };
  }
  if (token.startsWith("-") && token.length > 2) return { name: token.slice(0, 2), value: token.slice(2), attached: true };
  return { name: token, value: "", attached: false };
}

function parseHeader(raw) {
  const text = String(raw || "");
  const index = text.indexOf(":");
  if (index <= 0) return null;
  const name = text.slice(0, index).trim();
  const value = text.slice(index + 1).trim();
  if (!name) return null;
  return { name, value };
}

function parseCookies(raw) {
  const cookies = [];
  for (const part of String(raw || "").split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!name || /[|\s]/.test(name)) continue;
    cookies.push({ name, value });
  }
  return cookies;
}

function row(place, name, value) {
  return { place, scope: "named", name, names: name ? [name] : [], compare: "equals", value };
}

function formBody(body, contentType) {
  const type = String(contentType || "").toLowerCase();
  const text = String(body || "");
  const looksForm = type.includes("application/x-www-form-urlencoded") || (!type.includes("json") && !type.includes("xml") && /^[^=\s]+=/.test(text) && !text.startsWith("{") && !text.startsWith("["));
  if (!looksForm) return [row("body", "", text)];
  const rows = [];
  for (const [name, value] of new URLSearchParams(text)) {
    if (!name || /[|\s]/.test(name)) continue;
    rows.push(row("body-parameter", name, value));
  }
  return rows.length ? rows : [row("body", "", text)];
}

export function requestFromCurl(text) {
  const tokens = tokenize(text);
  if (!tokens.length) return { ok: false, error: "Paste a cURL command from the browser network panel." };
  let method = "";
  let url = "";
  let forceGet = false;
  const headers = [];
  const cookies = [];
  const bodies = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (/^curl(\.exe)?$/i.test(token)) continue;
    const flag = splitFlag(token);
    if (flag.name === "-G" || flag.name === "--get") {
      forceGet = true;
      continue;
    }
    if (flag.name === "-I" || flag.name === "--head") {
      method = method || "HEAD";
      continue;
    }
    if (flag.name.startsWith("-")) {
      if (!VALUE_FLAGS.has(flag.name)) continue;
      const arg = flag.attached ? flag.value : tokens[++i];
      if (arg == null) break;
      if (flag.name === "-H" || flag.name === "--header") {
        const header = parseHeader(arg);
        if (header) headers.push(header);
      } else if (flag.name === "-b" || flag.name === "--cookie") {
        cookies.push(...parseCookies(arg));
      } else if (flag.name === "-X" || flag.name === "--request") {
        method = String(arg || "").trim().toUpperCase();
      } else if (flag.name === "-A" || flag.name === "--user-agent") {
        headers.push({ name: "User-Agent", value: arg });
      } else if (flag.name === "-e" || flag.name === "--referer" || flag.name === "--referrer") {
        headers.push({ name: "Referer", value: arg });
      } else if (flag.name === "--url") {
        url = arg;
      } else if (flag.name === "--json") {
        headers.push({ name: "Content-Type", value: "application/json" });
        bodies.push(arg);
      } else if (flag.name === "-d" || flag.name.startsWith("--data")) {
        bodies.push(arg);
      }
      continue;
    }
    if (!url && /^https?:\/\//i.test(token)) url = token;
  }
  if (!url) return { ok: false, error: "The cURL command needs a URL." };
  let target;
  try {
    target = new URL(url);
  } catch {
    return { ok: false, error: "That URL could not be read." };
  }
  if (forceGet && bodies.length) {
    const extra = bodies.splice(0).join("&");
    target.search += `${target.search ? "&" : "?"}${extra}`;
  }
  if (!method) method = bodies.length ? "POST" : "GET";
  const contentType = headers.find((header) => header.name.toLowerCase() === "content-type")?.value || "";
  const hostHeader = headers.find((header) => header.name.toLowerCase() === "host");
  const rows = [
    row("method", "", method),
    row("path", "", decodePiece(target.pathname || "/") || "/"),
    row("header", hostHeader?.name || "Host", hostHeader ? hostHeader.value : target.host),
  ];
  for (const [name, value] of target.searchParams) {
    if (!name || /[|\s]/.test(name)) continue;
    rows.push(row("query-parameter", name, value));
  }
  for (const header of headers) {
    if (header.name.toLowerCase() === "cookie") cookies.push(...parseCookies(header.value));
  }
  const seenCookies = new Set();
  for (const cookie of cookies) {
    const key = cookie.name.toLowerCase();
    if (seenCookies.has(key)) continue;
    seenCookies.add(key);
    rows.push(row("cookie", cookie.name, cookie.value));
  }
  for (const header of headers) {
    const key = header.name.toLowerCase();
    if (SKIP_HEADERS.has(key) || (key === "content-type" && bodies.length)) continue;
    rows.push(row("header", header.name, header.value));
  }
  for (const body of bodies) rows.push(...formBody(body, contentType));
  const path = rows.find((item) => item.place === "path")?.value || "/";
  return { ok: true, rows, message: `Block ${method} ${path}` };
}
