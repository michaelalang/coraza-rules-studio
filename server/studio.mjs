import { spawn } from "node:child_process";
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { forwardKubernetes } from "./proxy.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const examples = fileURLToPath(new URL("../../tmp/rules/", import.meta.url));
const port = Number(process.env.PORT || 8080);
const MAX_BODY = 32 * 1024 * 1024;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".yaml": "text/yaml; charset=utf-8",
  ".yml": "text/yaml; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".map": "application/json; charset=utf-8",
};

function rootPath(dir, urlPath) {
  const decoded = decodeURIComponent(urlPath.split("?")[0]);
  const relative = decoded.replace(/^\/+/, "");
  const full = normalize(join(dir, relative));
  const base = dir.endsWith(sep) ? dir : dir + sep;
  if (full !== dir && !full.startsWith(base)) return "";
  return full;
}

function fileFor(urlPath) {
  if (urlPath === "/" || urlPath.startsWith("/?")) return join(root, "index.html");
  if (urlPath.startsWith("/examples/")) {
    const name = urlPath.slice("/examples/".length).split("?")[0];
    if (name === "rules.yaml" && existsSync(join(root, "rules.yml"))) {
      const fromTmp = existsSync(examples) ? join(examples, "rules.yaml") : "";
      if (fromTmp && existsSync(fromTmp)) return fromTmp;
      return join(root, "rules.yml");
    }
    if (existsSync(examples)) {
      const candidate = rootPath(examples, `/${name}`);
      if (candidate && existsSync(candidate)) return candidate;
    }
  }
  const candidate = rootPath(root, urlPath);
  if (!candidate || !existsSync(candidate) || !statSync(candidate).isFile()) return "";
  return candidate;
}

function sendJson(response, status, body) {
  const payload = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(payload),
  });
  response.end(payload);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error("The request is too large."));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url || "/", "http://studio.local");
  if (url.pathname === "/api/k8s" && request.method === "GET") {
    sendJson(response, 200, { proxy: true });
    return;
  }
  if (url.pathname === "/api/k8s" && request.method === "POST") {
    try {
      const spec = JSON.parse(await readBody(request) || "{}");
      const result = await forwardKubernetes(spec);
      sendJson(response, 200, result);
    } catch (error) {
      sendJson(response, error.status || 400, { status: 0, body: null, message: error.message || "Could not call the API server." });
    }
    return;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    sendJson(response, 405, { message: "Method not allowed." });
    return;
  }
  const file = fileFor(url.pathname);
  if (!file) {
    sendJson(response, 404, { message: "Not found." });
    return;
  }
  response.writeHead(200, {
    "content-type": MIME[extname(file)] || "application/octet-stream",
    "cache-control": "no-store",
  });
  if (request.method === "HEAD") {
    response.end();
    return;
  }
  createReadStream(file).pipe(response);
});

let stopping = false;
let httpd;
if (process.env.STUDIO_HTTPD === "1") {
  httpd = spawn("/usr/bin/httpd", ["-DFOREGROUND"], { stdio: "inherit" });
  httpd.on("error", (error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
  httpd.on("exit", (code, signal) => {
    if (stopping) return;
    process.stderr.write(`httpd exited (${signal || code})\n`);
    process.exit(code ?? 1);
  });
}

server.listen(port, "0.0.0.0", () => {
  const published = httpd ? 8080 : port;
  process.stdout.write(`Rule Studio listening on ${published}\n`);
});

function shutdown() {
  if (stopping) return;
  stopping = true;
  if (httpd && httpd.exitCode === null && !httpd.signalCode) httpd.kill("SIGTERM");
  server.close(() => process.exit(0));
  server.closeAllConnections?.();
  setTimeout(() => process.exit(0), 500).unref();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
