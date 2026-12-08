// Kubernetes config and endpoint credentials for the standalone studio.
// Exec plugins and token files are refused: the browser cannot run them.

function indentOf(line) {
  return line.match(/^ */)[0].length;
}

function parseScalar(raw) {
  const text = String(raw ?? "").trim();
  if (text === "" || text === "~" || text === "null" || text === "Null" || text === "NULL") return "";
  if (text === "true" || text === "True" || text === "TRUE") return true;
  if (text === "false" || text === "False" || text === "FALSE") return false;
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
    return text.slice(1, -1).replace(/\\n/g, "\n").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }
  if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) return text.slice(1, -1);
  return text;
}

function parseLiteral(lines, index, parentIndent) {
  const collected = [];
  let blockIndent = null;
  while (index < lines.length) {
    const line = lines[index];
    if (!line.trim()) {
      if (blockIndent == null) {
        index += 1;
        continue;
      }
      collected.push("");
      index += 1;
      continue;
    }
    const indent = indentOf(line);
    if (blockIndent == null) {
      if (indent <= parentIndent) break;
      blockIndent = indent;
    }
    if (indent < blockIndent) break;
    collected.push(line.slice(blockIndent));
    index += 1;
  }
  return { value: collected.join("\n"), index };
}

function parseMap(lines, index, mapIndent) {
  const map = {};
  while (index < lines.length) {
    const line = lines[index];
    if (!line.trim()) {
      index += 1;
      continue;
    }
    if (indentOf(line) !== mapIndent) break;
    const trimmed = line.trim();
    if (trimmed.startsWith("- ") || trimmed === "-") break;
    const rest = line.slice(mapIndent);
    const colon = rest.indexOf(":");
    if (colon < 0) break;
    const key = rest.slice(0, colon).trim();
    const inline = rest.slice(colon + 1).trim();
    index += 1;
    if (inline === "|" || inline === "|-" || inline === "|+") {
      const block = parseLiteral(lines, index, mapIndent);
      map[key] = block.value;
      index = block.index;
      continue;
    }
    if (inline === "" || inline === ">" || inline === ">-" || inline === ">+") {
      let look = index;
      while (look < lines.length && !lines[look].trim()) look += 1;
      const next = lines[look] || "";
      const nextIndent = next ? indentOf(next) : -1;
      const sameLevelList = nextIndent === mapIndent && /^\s*-\s?/.test(next);
      if (look < lines.length && (nextIndent > mapIndent || sameLevelList)) {
        const nested = sameLevelList ? parseList(lines, look, nextIndent) : parseNode(lines, look, nextIndent);
        map[key] = nested.value;
        index = nested.index;
      } else map[key] = "";
      continue;
    }
    map[key] = parseScalar(inline);
  }
  return { value: map, index };
}

function parseList(lines, index, listIndent) {
  const list = [];
  while (index < lines.length) {
    const line = lines[index];
    if (!line.trim()) {
      index += 1;
      continue;
    }
    if (indentOf(line) !== listIndent) break;
    const trimmed = line.trim();
    if (!trimmed.startsWith("- ") && trimmed !== "-") break;
    const rest = trimmed === "-" ? "" : trimmed.slice(2);
    const contentIndent = line.indexOf("-") + 2;
    index += 1;
    if (!rest) {
      let look = index;
      while (look < lines.length && !lines[look].trim()) look += 1;
      if (look < lines.length && indentOf(lines[look]) >= contentIndent) {
        const nested = parseNode(lines, look, indentOf(lines[look]));
        list.push(nested.value);
        index = nested.index;
      } else list.push("");
      continue;
    }
    if (rest.includes(":")) {
      const synthetic = `${" ".repeat(contentIndent)}${rest}`;
      const nestedLines = [synthetic, ...lines.slice(index)];
      const nested = parseMap(nestedLines, 0, contentIndent);
      list.push(nested.value);
      index += nested.index - 1;
      continue;
    }
    list.push(parseScalar(rest));
  }
  return { value: list, index };
}

function parseNode(lines, index, nodeIndent) {
  let look = index;
  while (look < lines.length && !lines[look].trim()) look += 1;
  if (look >= lines.length) return { value: "", index: look };
  const line = lines[look];
  if (indentOf(line) < nodeIndent) return { value: "", index: look };
  const trimmed = line.trim();
  if (trimmed.startsWith("- ") || trimmed === "-") return parseList(lines, look, indentOf(line));
  return parseMap(lines, look, indentOf(line));
}

export function parseSimpleYaml(text) {
  const lines = String(text ?? "").replace(/^\uFEFF/, "").split(/\r?\n/);
  const content = lines.filter((line) => line.trim() && !/^\s*#/.test(line));
  if (!content.length) return "";
  return parseNode(content, 0, indentOf(content[0])).value;
}

export function decodeBase64(value) {
  const text = String(value ?? "").replace(/\s+/g, "");
  if (!text) return "";
  const binary = globalThis.atob(text);
  return binary;
}

function namedMap(items, childKey) {
  const map = new Map();
  for (const item of Array.isArray(items) ? items : []) {
    if (!item || typeof item !== "object" || !item.name) continue;
    map.set(String(item.name), item[childKey] && typeof item[childKey] === "object" ? item[childKey] : {});
  }
  return map;
}

function userAuth(name, user) {
  if (!user || typeof user !== "object") return { error: `Context user ${name || "unknown"} is missing.` };
  if (user.exec) {
    const command = user.exec.command || "exec";
    return { error: `User ${name} logs in with ${command}. Paste a bearer token, or use a kubeconfig whose user has a token or a client certificate.` };
  }
  if (user["auth-provider"]) {
    const provider = user["auth-provider"];
    const config = provider.config || {};
    const token = config["access-token"] || config["id-token"] || "";
    if (token) return { token: String(token) };
    return { error: `User ${name} uses ${provider.name || "an auth provider"} and has no stored token. Paste a bearer token instead.` };
  }
  if (user.tokenFile && !user.token) {
    return { error: `User ${name} reads a token file on disk. Paste the bearer token instead.` };
  }
  if (user.token) return { token: String(user.token) };
  if (user.username || user.password) {
    return { username: String(user.username || ""), password: String(user.password || "") };
  }
  if ((user["client-certificate"] || user["client-key"]) && !(user["client-certificate-data"] && user["client-key-data"])) {
    return { error: `User ${name} points at certificate files. Use a kubeconfig with certificate data, or paste a bearer token.` };
  }
  if (user["client-certificate-data"] || user["client-key-data"]) {
    if (!user["client-certificate-data"] || !user["client-key-data"]) {
      return { error: `User ${name} is missing a client certificate or key.` };
    }
    try {
      return {
        cert: decodeBase64(user["client-certificate-data"]),
        key: decodeBase64(user["client-key-data"]),
      };
    } catch {
      return { error: `User ${name} has certificate data that is not valid base64.` };
    }
  }
  return { error: `User ${name} has no token, password, or client certificate.` };
}

function normalizeServer(server) {
  let text = String(server || "").trim().replace(/\/+$/, "");
  if (!text) return "";
  if (!/^https?:\/\//i.test(text)) text = `https://${text}`;
  try {
    const url = new URL(text);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "";
    return url.origin + (url.pathname === "/" ? "" : url.pathname.replace(/\/+$/, ""));
  } catch {
    return "";
  }
}

function decodeBase64Url(value) {
  const text = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = text + "=".repeat((4 - (text.length % 4)) % 4);
  const binary = decodeBase64(padded);
  const bytes = Array.from(binary, (char) => `%${char.charCodeAt(0).toString(16).padStart(2, "0")}`);
  return decodeURIComponent(bytes.join(""));
}

export function namespaceFromToken(token) {
  const bearer = String(token || "").trim().replace(/^bearer\s+/i, "");
  const payload = bearer.split(".")[1];
  if (!payload) return "";
  try {
    const claims = JSON.parse(decodeBase64Url(payload));
    return String(claims?.["kubernetes.io/serviceaccount/namespace"] || "").trim();
  } catch {
    return "";
  }
}

export function connectionFromToken({ server, token, namespace = "", insecure = false, username = "", password = "", cert = "", key = "", ca = "", label = "" } = {}) {
  const api = normalizeServer(server);
  if (!api) return { error: "Enter the API server address, including https://." };
  let bearer = String(token || "").trim().replace(/^bearer\s+/i, "");
  if ((bearer.startsWith('"') && bearer.endsWith('"')) || (bearer.startsWith("'") && bearer.endsWith("'"))) {
    bearer = bearer.slice(1, -1).trim();
  }
  const user = String(username || "");
  const pass = String(password || "");
  const certificate = String(cert || "");
  const privateKey = String(key || "");
  if (!bearer && !certificate && !user) return { error: "Enter a bearer token, or choose a kubeconfig user that has one." };
  if (certificate && !privateKey) return { error: "The client certificate is missing its key." };
  let authority = String(ca || "");
  if (authority && !authority.includes("BEGIN")) {
    try {
      authority = decodeBase64(authority);
    } catch {
      return { error: "The cluster certificate authority is not valid base64." };
    }
  }
  return {
    server: api,
    token: bearer,
    username: bearer ? "" : user,
    password: bearer ? "" : pass,
    cert: certificate,
    key: privateKey,
    ca: authority,
    insecure: Boolean(insecure),
    namespace: String(namespace || "").trim(),
    label: label || api,
  };
}

export function kubeconfigContexts(text) {
  let doc;
  try {
    doc = parseSimpleYaml(text);
  } catch {
    return { error: "Could not read that Kubernetes config." };
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return { error: "This file is not a Kubernetes config." };
  const clusters = namedMap(doc.clusters, "cluster");
  const users = namedMap(doc.users, "user");
  const contexts = [];
  for (const item of Array.isArray(doc.contexts) ? doc.contexts : []) {
    const ctx = item?.context || {};
    const name = String(item?.name || "");
    if (!name) continue;
    const cluster = clusters.get(ctx.cluster) || {};
    const auth = userAuth(ctx.user || name, users.get(ctx.user) || null);
    const insecure = cluster["insecure-skip-tls-verify"] === true;
    let ca = "";
    if (!auth.error && cluster["certificate-authority-data"]) {
      try {
        ca = decodeBase64(cluster["certificate-authority-data"]);
      } catch {
        contexts.push({ name, error: `Cluster ${ctx.cluster || name} has a certificate authority that is not valid base64.` });
        continue;
      }
    }
    if (auth.error) {
      contexts.push({ name, namespace: String(ctx.namespace || ""), error: auth.error });
      continue;
    }
    const connection = connectionFromToken({
      server: cluster.server,
      token: auth.token,
      username: auth.username,
      password: auth.password,
      cert: auth.cert,
      key: auth.key,
      ca,
      insecure,
      namespace: ctx.namespace || "",
      label: name,
    });
    if (connection.error) {
      contexts.push({ name, namespace: String(ctx.namespace || ""), error: connection.error });
      continue;
    }
    contexts.push({ name, namespace: connection.namespace, connection });
  }
  if (!contexts.length) return { error: "This Kubernetes config has no contexts." };
  const current = String(doc["current-context"] || contexts[0].name);
  return { current, contexts };
}

export function connectionFromKubeconfig(text, contextName = "") {
  const parsed = kubeconfigContexts(text);
  if (parsed.error) return parsed;
  const wanted = contextName || parsed.current;
  const found = parsed.contexts.find((item) => item.name === wanted) || parsed.contexts.find((item) => item.connection);
  if (!found) return { error: "Choose a context from the Kubernetes config." };
  if (found.error) return { error: found.error };
  return { ...found.connection, context: found.name, contexts: parsed.contexts.map((item) => ({ name: item.name, namespace: item.namespace || "", error: item.error || "" })), current: parsed.current };
}
