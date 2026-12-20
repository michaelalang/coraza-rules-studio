import assert from "node:assert/strict";
import test from "node:test";
import { parseWorkspace } from "../js/cr.js";
import { viewHtml } from "../js/views.js";
import { viewHtml as consoleView } from "../js/views.console.js";
import { wasmPluginYaml } from "../js/wasm.js";

const sample = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
  namespace: shop
spec:
  rules: |
    SecDefaultAction "phase:1,log,auditlog,pass"
    SecDefaultAction "phase:2,log,auditlog,pass"
    SecDefaultAction "phase:3,log,auditlog,pass"
    SecRuleEngine DetectionOnly
    SecRequestBodyAccess On
    SecRequestBodyLimit 2097152
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-942-application-attack-sqli
  namespace: shop
spec:
  rules: |
    SecRule ARGS "@detectSQLi" \\
        "id:942100,phase:2,block,t:none,msg:'SQL'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
  namespace: shop
spec:
  rules: |
    SecRule REQUEST_HEADERS:user-agent "@contains blockme" "id:1000004,phase:1,t:lowercase,deny"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: spare-rules
  namespace: shop
spec:
  rules: |
    SecRule ARGS "@rx spare" "id:1000002,phase:1,deny,status:403"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop-set
  namespace: shop
spec:
  sources:
    - name: base-rules
    - name: request-942-application-attack-sqli
    - name: custom-rules
`;

function rulesOf(yaml) {
  const marker = "    rules: |\n";
  const start = yaml.indexOf(marker);
  assert.ok(start >= 0);
  const body = yaml.slice(start + marker.length);
  const end = body.search(/\n {2}selector:/);
  return body.slice(0, end).split("\n").map((line) => line.replace(/^ {6}/, "")).join("\n").trim();
}

test("a WasmPlugin keeps configuration and rules in rule set order", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const custom = ws.docs.find((doc) => doc.name === "custom-rules");
  const rule = custom.pieces.find((piece) => piece.type === "rule");
  rule.dirty = true;
  rule.generated = `SecRule REQUEST_HEADERS:user-agent "@contains blockme" "id:1000004,phase:1,t:lowercase,deny,msg:'edited'"`;
  const engine = {
    name: "shop",
    namespace: "mockbin-production",
    ruleset: "shop-set",
    targetType: "Gateway",
    targetName: "gateway-v1",
  };
  const yaml = wasmPluginYaml(ws, { ruleset, engine });
  assert.match(yaml, /^apiVersion: extensions\.istio\.io\/v1alpha1\nkind: WasmPlugin\n/);
  assert.match(yaml, /name: gateway-v1-waf\n/);
  assert.match(yaml, /namespace: mockbin-production\n/);
  assert.match(yaml, /imagePullPolicy: IfNotPresent\n {2}phase: AUTHN\n/);
  assert.match(yaml, /default_directives: default\n {4}directives_map:\n {6}default:\n/);
  assert.match(yaml, /app: gateway-v1\n/);
  assert.match(yaml, /url: oci:\/\/ghcr\.io\/corazawaf\/coraza-proxy-wasm:latest\n$/);
  const rules = rulesOf(yaml);
  const recommendedAt = rules.indexOf("Include @recommended-conf");
  const setupAt = rules.indexOf("Include @crs-setup-conf");
  const engineAt = rules.indexOf("SecRuleEngine DetectionOnly");
  const limitAt = rules.indexOf("SecRequestBodyLimit 2097152");
  const includeAt = rules.indexOf("Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf");
  const customAt = rules.indexOf("msg:'edited'");
  assert.ok(recommendedAt === 0 && setupAt > recommendedAt && engineAt > setupAt && limitAt > engineAt && includeAt > limitAt && customAt > includeAt);
  assert.match(rules, /setvar:tx\.blocking_paranoia_level=1/);
  assert.equal(rules.includes('SecDefaultAction "phase:1,log,auditlog,pass"'), false);
  assert.equal(rules.includes('SecDefaultAction "phase:2,log,auditlog,pass"'), false);
  assert.match(rules, /SecDefaultAction "phase:3,log,auditlog,pass"/);
  assert.equal(rules.includes("id:1000002"), false);
  assert.equal(rules.includes("@detectSQLi"), false);
  assert.ok(yaml.length < 8000);
});

test("an edited Core Rule Set rule replaces that id and the rest of the file stays in the image", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const sql = ws.docs.find((doc) => doc.name === "request-942-application-attack-sqli");
  sql.pieces.unshift({ type: "gap", text: `BULK-MARKER-SHOULD-NOT-INLINE ${"x".repeat(4000)}` });
  const rule = sql.pieces.find((piece) => piece.links?.[0]?.actions?.id === "942100");
  rule.dirty = true;
  rule.generated = `SecRule ARGS "@detectSQLi" "id:942100,phase:2,deny,status:403,t:none,msg:'edited sql'"`;
  const rules = rulesOf(wasmPluginYaml(ws, { ruleset }));
  const includeAt = rules.indexOf("Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf");
  const removeAt = rules.indexOf("SecRuleRemoveById 942100");
  const editedAt = rules.indexOf("msg:'edited sql'");
  assert.ok(includeAt >= 0 && removeAt > includeAt && editedAt > removeAt);
  assert.equal(rules.includes("BULK-MARKER-SHOULD-NOT-INLINE"), false);
});

test("an edited rule reads Core Rule Set data files from the Wasm image", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-932-application-attack-rce
spec:
  rules: |
    SecRule ARGS "@pmFromFile unix-shell.data" \\
        "id:932160,phase:2,block,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
spec:
  rules: |
    SecRule ARGS "@pmFromFile shop-words.data" "id:1000008,phase:2,deny"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: request-932-application-attack-rce
    - name: custom-rules
`);
  const rce = ws.docs.find((doc) => doc.name === "request-932-application-attack-rce");
  const rule = rce.pieces.find((piece) => piece.links?.[0]?.actions?.id === "932160");
  rule.dirty = true;
  rule.generated = `SecRule ARGS "@pmFromFile unix-shell.data" "id:932160,phase:2,deny,status:403,t:none"`;
  const custom = ws.docs.find((doc) => doc.name === "custom-rules");
  const phrase = custom.pieces.find((piece) => piece.type === "rule");
  phrase.dirty = true;
  phrase.generated = `SecRule ARGS "@pmFromFile shop-words.data" "id:1000008,phase:2,deny"`;
  const rules = rulesOf(wasmPluginYaml(ws, { ruleset: ws.docs.find((doc) => doc.kind === "RuleSet") }));
  assert.match(rules, /@pmFromFile @owasp_crs\/unix-shell\.data/);
  assert.equal(/@pmFromFile unix-shell\.data/.test(rules), false);
  assert.match(rules, /@pmFromFile shop-words\.data/);
});

test("a configuration without the Core Rule Set keeps its own default actions", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    SecDefaultAction "phase:1,log,auditlog,pass"
    SecRuleEngine On
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: base-rules
`);
  const rules = rulesOf(wasmPluginYaml(ws, { ruleset: ws.docs.find((doc) => doc.kind === "RuleSet") }));
  assert.match(rules, /SecDefaultAction "phase:1,log,auditlog,pass"/);
  assert.equal(rules.includes("@crs-setup-conf"), false);
});

test("without an engine the plugin uses the rule set name and leaves an empty namespace out", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  ruleset.namespace = "";
  const yaml = wasmPluginYaml(ws, { ruleset, engine: null });
  assert.match(yaml, /name: shop-set-waf\n/);
  assert.equal(yaml.includes("namespace:"), false);
  assert.match(yaml, /app: shop-set\n/);
  assert.equal(wasmPluginYaml({ docs: [] }, { ruleset: { sources: [] } }), "");
});

test("both order pages offer the WasmPlugin export", () => {
  const ws = parseWorkspace(sample);
  const state = {
    ws,
    view: { name: "order" },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [],
    clusterEngine: null,
  };
  for (const render of [viewHtml, consoleView]) {
    assert.match(render(state), /data-action="export-wasm"/);
    assert.match(render(state), /Export WasmPlugin/);
  }
});
