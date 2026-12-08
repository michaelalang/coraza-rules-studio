import assert from "node:assert/strict";
import test from "node:test";
import { targetUrl, tlsOptions } from "../server/proxy.mjs";

test("the proxy only forwards Kubernetes API paths on the chosen server", () => {
  assert.throws(() => targetUrl("file:///etc/passwd", "/version"));
  assert.throws(() => targetUrl("https://api.example.com", "/latest/meta-data"));
  assert.throws(() => targetUrl("https://api.example.com", "//evil.example/api/v1"));
  assert.throws(() => targetUrl("https://api.example.com", "https://evil.example/api/v1"));
  const version = targetUrl("https://api.example.com:6443", "/version");
  assert.equal(version.href, "https://api.example.com:6443/version");
  const apis = targetUrl("https://api.example.com", "/apis/waf.k8s.coraza.io/v1alpha1/namespaces/shop/engines");
  assert.equal(apis.origin, "https://api.example.com");
  const prefixed = targetUrl("https://rancher.example.com/k8s/clusters/c-abc", "/version");
  assert.equal(prefixed.href, "https://rancher.example.com/k8s/clusters/c-abc/version");
});

test("skip TLS accepts a self-signed certificate and ignores its name", () => {
  const skipped = tlsOptions({ insecure: true, ca: "PRIVATE-CA" });
  assert.equal(skipped.rejectUnauthorized, false);
  assert.equal(skipped.ca, undefined);
  assert.equal(skipped.checkServerIdentity("127.0.0.1", {}), undefined);
  const verified = tlsOptions({ insecure: false, ca: "PRIVATE-CA" });
  assert.equal(verified.rejectUnauthorized, true);
  assert.equal(verified.ca, "PRIVATE-CA");
  assert.equal(verified.checkServerIdentity, undefined);
});
