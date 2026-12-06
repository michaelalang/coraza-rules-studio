import assert from "node:assert/strict";
import test from "node:test";
import { accessSummary, clusterContextAction, describeHostContext, readinessMap, resourceReadiness, savedClusterMatches, yamlFromClusterItems } from "../js/cluster.js";
import { mergeFileYaml, parseWorkspace } from "../js/cr.js";

const apiVersion = "waf.k8s.coraza.io/v1alpha1";

test("cluster yaml keeps the selected namespace and a custom/xxx version", () => {
  const rules = [
    "SecRule REQUEST_HEADERS:User-Agent \"@streq curl\" \\",
    "    \"id:1000001,\\",
    "    phase:1,\\",
    "    deny,\\",
    "    status:403,\\",
    "    t:none,\\",
    "    ver:'custom/xxx'\"",
  ].join("\n");
  const yaml = yamlFromClusterItems([
    { apiVersion, kind: "RuleSource", metadata: { name: "block", namespace: "shop" }, spec: { rules } },
    { apiVersion, kind: "RuleSource", metadata: { name: "other", namespace: "other" }, spec: { rules: "SecRule ARGS \"@rx no\" \"id:2,phase:2,deny\"" } },
    { apiVersion, kind: "Engine", metadata: { name: "waf", namespace: "shop" }, spec: {} },
    { apiVersion, kind: "RuleSet", metadata: { name: "default-ruleset", namespace: "shop" }, spec: { sources: [{ name: "block" }] } },
  ], "shop");
  const ws = parseWorkspace(yaml);
  assert.deepEqual(ws.docs.map((doc) => doc.kind), ["RuleSource", "RuleSet"]);
  assert.equal(ws.docs[0].name, "block");
  assert.equal(ws.docs[0].namespace, "shop");
  assert.equal(ws.docs[0].pieces.find((piece) => piece.links?.[0]?.actions?.id === "1000001").links[0].actions.ver, "custom/xxx");
  assert.deepEqual(ws.docs[1].sources.map((item) => item.name), ["block"]);
  assert.equal(yaml.includes("namespace: other"), false);
});

test("read-only access is a warning and all-namespaces is refused", () => {
  const reviews = {
    rulesources: { list: true, create: false, update: false, patch: false, delete: false },
    rulesets: { list: true, create: false, update: false, patch: false, delete: false },
    ruledata: { list: true, create: false, update: false, patch: false, delete: false },
  };
  assert.equal(accessSummary(reviews).readOnly, true);
  reviews.rulesources.update = true;
  assert.equal(accessSummary(reviews).readOnly, false);
  assert.equal(accessSummary({ rulesources: { list: null, create: false, update: false, patch: false, delete: false } }).loading, true);
  const denied = {
    rulesources: { list: false, create: false, update: false, patch: false, delete: false },
    rulesets: { list: false, create: false, update: false, patch: false, delete: false },
    ruledata: { list: false, create: false, update: false, patch: false, delete: false },
  };
  assert.equal(accessSummary(denied).listDenied, true);
  assert.equal(describeHostContext({ readOnly: true, namespace: "shop" }).title, "Read-only access");
  assert.match(describeHostContext({ readOnly: true, namespace: "shop" }).text, /namespace shop/);
  assert.equal(describeHostContext({ allNamespaces: true }).title, "Select a namespace");
  assert.equal(describeHostContext({ namespace: "shop", readOnly: false }).text, "");
});

test("a rule removal is not reloaded from an unchanged or failed cluster read", () => {
  assert.equal(clusterContextAction({ dirty: true }), "keep");
  assert.equal(clusterContextAction({ sameBaseline: true, dirty: true }), "banner");
  assert.equal(clusterContextAction({ error: "timed out", dirty: false }), "banner");
  assert.equal(clusterContextAction({ pending: true }), "ignore");
  assert.equal(clusterContextAction({ awaitingSave: true, saveMatches: false, dirty: false }), "keep");
  assert.equal(clusterContextAction({ awaitingSave: true, saveMatches: true }), "adopt");
  assert.equal(clusterContextAction({}), "replace");
  const items = [{ kind: "RuleSource", metadata: { name: "block-attack" }, spec: { rules: "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"\n" } }];
  assert.equal(savedClusterMatches(items, [{ kind: "RuleSource", name: "block-attack", spec: { rules: "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"" } }]), true);
  assert.equal(savedClusterMatches(items, [{ kind: "RuleSource", name: "block-attack", spec: { rules: "SecRule ARGS \"@rx y\" \"id:1,phase:1,deny\"" } }]), false);
  assert.equal(savedClusterMatches([], [{ kind: "RuleSource", name: "block-attack", deleted: true }]), true);
  assert.equal(savedClusterMatches(
    [{ kind: "RuleData", metadata: { name: "phrases" }, spec: { files: { "demo.data": "one\n" } } }],
    [{ kind: "RuleData", name: "phrases", spec: { files: { "demo.data": "one" } } }],
  ), true);
});

test("resource readiness reads status.ready and keeps each CR failure separate", () => {
  assert.deepEqual(resourceReadiness({ ready: true }), { ready: true, message: "" });
  assert.deepEqual(resourceReadiness({ ready: false, message: "rule broke" }), { ready: false, message: "rule broke" });
  assert.equal(resourceReadiness({
    conditions: [{ type: "Ready", status: "True", message: "Rules validated successfully" }],
  }).ready, true);
  const failed = resourceReadiness({
    conditions: [
      { type: "Ready", status: "False", reason: "InvalidRules", message: "sec rule failed" },
      { type: "Degraded", status: "True", reason: "InvalidRules", message: "sec rule failed" },
    ],
  });
  assert.equal(failed.ready, false);
  assert.equal(failed.message, "sec rule failed");
  const detailed = resourceReadiness({
    conditions: [
      { type: "Ready", status: "False", message: "source rejected" },
      { type: "Degraded", status: "True", message: "line 3: unknown operator" },
    ],
  });
  assert.equal(detailed.message, "source rejected\nline 3: unknown operator");
  assert.equal(resourceReadiness(undefined), null);
  assert.equal(resourceReadiness({
    conditions: [
      { type: "Ready", status: "False", message: "waiting" },
      { type: "Progressing", status: "True", message: "waiting" },
    ],
  }), null);
  const map = readinessMap([
    { kind: "RuleSource", metadata: { name: "block" }, status: { conditions: [{ type: "Ready", status: "True", message: "Rules validated successfully" }] } },
    { kind: "RuleSource", metadata: { name: "bad" }, status: { conditions: [{ type: "Ready", status: "False", message: "bad source" }, { type: "Degraded", status: "True", message: "bad source" }] } },
    { kind: "RuleSet", metadata: { name: "default" }, status: { conditions: [{ type: "Ready", status: "False", message: "compile failed" }] } },
    { kind: "RuleSource", metadata: { name: "pending" }, status: { conditions: [{ type: "Progressing", status: "True", message: "working" }, { type: "Ready", status: "False", message: "working" }] } },
    { kind: "RuleData", metadata: { name: "phrases" } },
    { kind: "Engine", metadata: { name: "waf" }, status: { ready: false, message: "ignored" } },
  ]);
  assert.equal(map["RuleSource/block"].ready, true);
  assert.equal(map["RuleSource/bad"].message, "bad source");
  assert.equal(map["RuleSet/default"].message, "compile failed");
  assert.equal(map["RuleSource/pending"], undefined);
  assert.equal(map["RuleData/phrases"], undefined);
  assert.equal(map["Engine/waf"], undefined);
});

test("open files merge into one rule set and keep source order", () => {
  const first = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    # keep me
    SecRule ARGS "@rx \\.php" \\
        "id:9,phase:2,deny,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: custom-ruleset
spec:
  sources:
    - name: base-rules
    - name: later
`;
  const second = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
spec:
  rules: |
    SecRule REQUEST_HEADERS:User-Agent "@streq curl" \\
        "id:1001,phase:1,deny,t:none,tag:'custom',ver:'custom/xxx'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    # other
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleData
metadata:
  name: phrases
spec:
  files:
    demo.data: |
      one
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: default-ruleset
  namespace: waf-testing
spec:
  sources:
    - name: custom-rules
  data:
    - name: phrases
`;
  const merged = mergeFileYaml([
    { name: "first.yaml", yaml: first },
    { name: "second.yaml", yaml: second, prefer: true },
  ]);
  assert.equal(merged.rulesetName, "default-ruleset");
  assert.deepEqual(merged.sources, ["base-rules", "custom-rules"]);
  assert.deepEqual(merged.data, ["phrases"]);
  assert.equal(merged.skipped.length, 1);
  assert.equal(merged.skipped[0].name, "base-rules");
  assert.match(merged.yaml, /# keep me/);
  assert.equal(merged.yaml.includes("# other"), false);
  assert.match(merged.yaml, /@rx \\.php/);
  assert.equal(/@rx \\\\.php/.test(merged.yaml), false);
  const ws = parseWorkspace(merged.yaml);
  assert.deepEqual(ws.docs.map((doc) => doc.kind), ["RuleSource", "RuleSource", "RuleData", "RuleSet"]);
  assert.equal(ws.docs.filter((doc) => doc.kind === "RuleSet").length, 1);
  assert.deepEqual(ws.docs.at(-1).sources.map((item) => item.name), ["base-rules", "custom-rules"]);
  assert.equal(ws.docs.at(-1).namespace, "waf-testing");
  assert.equal(ws.docs[1].pieces[0].links[0].actions.ver, "custom/xxx");
  assert.equal(ws.docs[1].pieces[0].links[0].actions.tags[0], "custom");
  const flipped = mergeFileYaml([
    { name: "second.yaml", yaml: second },
    { name: "first.yaml", yaml: first },
  ]);
  assert.deepEqual(flipped.sources, ["custom-rules", "base-rules"]);
});
