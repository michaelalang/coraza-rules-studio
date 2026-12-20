import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { operatorChoices, phaseChoices } from "../js/catalog.js";
import { connectionFromKubeconfig, connectionFromToken, kubeconfigContexts, namespaceFromToken } from "../js/kube.js";

const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
const key = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n";
const b64 = (value) => Buffer.from(value).toString("base64");

function kubeconfig(user, extra = "") {
  return `apiVersion: v1
kind: Config
current-context: lab
clusters:
- name: lab
  cluster:
    server: https://api.lab:6443
    certificate-authority-data: ${b64(pem)}
    insecure-skip-tls-verify: true
users:
- name: me
  user:
${user}
contexts:
- name: lab
  context:
    cluster: lab
    user: me
    namespace: shop
- name: other
  context:
    cluster: lab
    user: me
    namespace: other
${extra}`;
}

test("token kubeconfig keeps the current context, namespace, and insecure flag", () => {
  const connection = connectionFromKubeconfig(kubeconfig("    token: secret-token"));
  assert.equal(connection.error, undefined);
  assert.equal(connection.context, "lab");
  assert.equal(connection.current, "lab");
  assert.equal(connection.server, "https://api.lab:6443");
  assert.equal(connection.token, "secret-token");
  assert.equal(connection.namespace, "shop");
  assert.equal(connection.insecure, true);
  assert.equal(connection.ca, pem);
  assert.equal(connection.contexts.length, 2);
});

test("client certificate data round-trips from base64", () => {
  const connection = connectionFromKubeconfig(kubeconfig(`    client-certificate-data: ${b64(pem)}
    client-key-data: ${b64(key)}`));
  assert.equal(connection.cert, pem);
  assert.equal(connection.key, key);
  assert.equal(connection.token, "");
});

test("basic auth is accepted and exec users are refused", () => {
  const basic = connectionFromKubeconfig(kubeconfig(`    username: alice
    password: secret`));
  assert.equal(basic.username, "alice");
  assert.equal(basic.password, "secret");
  assert.equal(basic.token, "");
  const exec = kubeconfigContexts(kubeconfig(`    exec:
      command: aws`));
  assert.match(exec.contexts[0].error, /aws/);
});

test("endpoint credentials accept a host and a bearer prefix", () => {
  assert.match(connectionFromToken({ server: "https://api.lab" }).error, /bearer token/i);
  assert.match(connectionFromToken({ server: "not a host", token: "secret" }).error, /API server/);
  const connection = connectionFromToken({ server: "api.lab:6443", token: "Bearer secret-token", namespace: "shop" });
  assert.equal(connection.server, "https://api.lab:6443");
  assert.equal(connection.token, "secret-token");
  assert.equal(connection.namespace, "shop");
  const header = Buffer.from(JSON.stringify({ "kubernetes.io/serviceaccount/namespace": "shop" })).toString("base64url");
  assert.equal(namespaceFromToken(`aaa.${header}.sig`), "shop");
});

test("the kubeconfig chooser is not limited to files with an extension", () => {
  const html = readFileSync("index.html", "utf8");
  const input = html.match(/<input id="cluster-kube-file"[^>]*>/)?.[0] || "";
  assert.match(input, /type="file"/);
  assert.equal(input.includes("accept="), false);
  assert.match(html, /\.kube\/config/);
});

test("phase and operator choices keep values the built-in lists do not name", () => {
  const phases = phaseChoices("");
  assert.equal(phases[0][0], "");
  assert.ok(phaseChoices("request").some(([id]) => id === "request"));
  assert.ok(operatorChoices("noMatch").some((item) => item.name === "noMatch"));
  assert.ok(operatorChoices("rx").every((item) => item.name !== "noMatch"));
});
