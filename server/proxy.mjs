import http from "node:http";
import https from "node:https";

const MAX_BODY = 32 * 1024 * 1024;

export function allowedServer(server) {
  try {
    const url = new URL(String(server || ""));
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

export function allowedPath(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) return false;
  if (path.includes("\\") || path.includes("\0") || path.includes("\r") || path.includes("\n")) return false;
  const bare = path.split("?")[0];
  return bare === "/version" || bare.startsWith("/api/") || bare.startsWith("/apis/");
}

export function targetUrl(server, path) {
  if (!allowedServer(server)) {
    const error = new Error("Enter an http or https API server address.");
    error.status = 400;
    throw error;
  }
  if (!allowedPath(path)) {
    const error = new Error("That path is outside the Kubernetes API.");
    error.status = 400;
    throw error;
  }
  const base = new URL(server);
  const prefix = base.pathname.replace(/\/+$/, "");
  const suffix = path.startsWith("/") ? path : `/${path}`;
  const queryAt = suffix.indexOf("?");
  const barePath = queryAt === -1 ? suffix : suffix.slice(0, queryAt);
  const url = new URL(base.origin);
  url.pathname = `${prefix}${barePath}`.replace(/\/{2,}/g, "/") || "/";
  url.search = queryAt === -1 ? "" : suffix.slice(queryAt);
  if (url.origin !== base.origin) {
    const error = new Error("That path is outside the API server.");
    error.status = 400;
    throw error;
  }
  return url;
}

function headerValue(value) {
  return String(value ?? "").replace(/[\r\n]/g, "");
}

const CERT_ERRORS = new Set([
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "CERT_HAS_EXPIRED",
  "ERR_TLS_CERT_ALTNAME_INVALID",
]);

export function tlsOptions(spec) {
  const insecure = spec?.insecure === true || spec?.insecure === "true";
  const options = {
    rejectUnauthorized: !insecure,
    cert: spec?.cert || undefined,
    key: spec?.key || undefined,
    ca: insecure ? undefined : (spec?.ca || undefined),
  };
  if (insecure) options.checkServerIdentity = () => undefined;
  return options;
}

function tlsHint(error) {
  const code = error?.code || "";
  if (CERT_ERRORS.has(code)) {
    return "The API server certificate is not trusted. Turn on Skip TLS for a self-signed or private certificate, then connect again.";
  }
  if (code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "EHOSTUNREACH" || code === "EAI_AGAIN") {
    return `Could not reach the API server (${code}).`;
  }
  return error?.message || "Could not reach the API server.";
}

export function forwardKubernetes(spec) {
  const url = targetUrl(spec.server, spec.path);
  const headers = { accept: "application/json" };
  const token = headerValue(spec.token);
  const username = headerValue(spec.username);
  if (token) headers.authorization = `Bearer ${token}`;
  else if (username || spec.password) {
    headers.authorization = `Basic ${Buffer.from(`${username}:${headerValue(spec.password)}`).toString("base64")}`;
  }
  let payload;
  if (spec.body != null) {
    payload = typeof spec.body === "string" ? spec.body : JSON.stringify(spec.body);
    headers["content-type"] = "application/json";
    headers["content-length"] = Buffer.byteLength(payload);
  }
  const lib = url.protocol === "https:" ? https : http;
  const tls = url.protocol === "https:" ? tlsOptions(spec) : null;
  const agent = tls ? new https.Agent({ keepAlive: false, ...tls }) : undefined;
  return new Promise((resolve) => {
    const request = lib.request(url, { method: spec.method || "GET", headers, agent, ...tls }, (response) => {
      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        size += chunk.length;
        if (size > MAX_BODY) {
          request.destroy();
          resolve({ status: 502, body: null, message: "The API server response was too large." });
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let body = text;
        try {
          body = text ? JSON.parse(text) : null;
        } catch {
          body = text;
        }
        resolve({ status: response.statusCode || 0, body, message: "" });
        agent?.destroy();
      });
    });
    request.setTimeout(30000, () => {
      request.destroy();
      resolve({ status: 0, body: null, message: "The API server did not answer within 30 seconds." });
      agent?.destroy();
    });
    request.on("error", (error) => {
      resolve({ status: 0, body: null, message: tlsHint(error) });
      agent?.destroy();
    });
    if (payload) request.write(payload);
    request.end();
  });
}
