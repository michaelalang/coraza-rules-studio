import assert from "node:assert/strict";
import test from "node:test";
import { accessSummary, clusterContextAction, describeHostContext, engineActionText, engineBindings, readinessMap, resourceReadiness, savedClusterMatches, yamlFromClusterItems } from "../js/cluster.js";
import { mergeFileYaml, parseWorkspace, placeInRuleSet } from "../js/cr.js";
import { engineBarHtml, navHtml, viewHtml } from "../js/views.console.js";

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

test("engines bind each gateway to its own rule set", () => {
  const engines = engineBindings([
    { kind: "Engine", metadata: { name: "shop-waf" }, spec: { ruleSet: { name: "shop" }, target: { type: "Gateway", name: "shop-gw", provider: "Istio" } }, status: { conditions: [{ type: "Ready", status: "True" }] } },
    { kind: "Engine", metadata: { name: "admin-waf" }, spec: { ruleSet: { name: "admin" }, target: { type: "Gateway", name: "admin-gw" } }, status: { conditions: [{ type: "Ready", status: "False", message: "gateway missing" }, { type: "Degraded", status: "True", message: "gateway missing" }] } },
    { kind: "RuleSet", metadata: { name: "shop" }, spec: { sources: [{ name: "base-rules" }] } },
  ]);
  assert.deepEqual(engines.map((engine) => [engine.name, engine.ruleset, engine.targetType, engine.targetName, engine.ready]), [
    ["admin-waf", "admin", "Gateway", "admin-gw", undefined],
    ["shop-waf", "shop", "Gateway", "shop-gw", undefined],
  ]);
  assert.equal(engines[0].readiness.ready, false);
  assert.equal(engines[0].readiness.message, "gateway missing");
  assert.equal(engines[1].readiness.ready, true);
  assert.equal(engineActionText(engines[1], "shop"), "Apply shop to Gateway shop-gw");
  assert.equal(engineActionText(null, "shop"), "Apply to shop");
  assert.equal(engineBindings([]).length, 0);
});

test("rule order follows the selected engine and leaves the other rule set alone", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    SecRule ARGS "@rx a" "id:1,phase:1,deny,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: extra
spec:
  rules: |
    SecRule ARGS "@rx b" "id:2,phase:1,deny,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: base-rules
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: admin
spec:
  sources:
    - name: base-rules
`);
  const placed = placeInRuleSet(ws, "extra", { ruleset: "admin" });
  assert.equal(placed.name, "admin");
  assert.deepEqual(placed.sources.map((item) => item.name), ["base-rules", "extra"]);
  assert.deepEqual(ws.docs.find((doc) => doc.name === "shop").sources.map((item) => item.name), ["base-rules"]);
  assert.equal(placeInRuleSet(ws, "extra", { ruleset: "missing" }), null);
  const ordered = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    SecRuleEngine On
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-901-initialization
spec:
  rules: |
    SecAction "id:901001,phase:1,pass,nolog"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-920-protocol-enforcement
spec:
  rules: |
    SecRule ARGS "@rx a" "id:920100,phase:1,pass,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: base-rules
    - name: request-901-initialization
    - name: request-920-protocol-enforcement
`);
  const custom = placeInRuleSet(ordered, "block-curl", { ruleset: "shop" });
  assert.deepEqual(custom.sources.map((item) => item.name), ["base-rules", "request-901-initialization", "block-curl", "request-920-protocol-enforcement"]);

  const shop = { name: "shop-waf", ruleset: "shop", targetType: "Gateway", targetName: "shop-gw", readiness: { ready: true, message: "" } };
  const admin = { name: "admin-waf", ruleset: "admin", targetType: "Gateway", targetName: "admin-gw", readiness: { ready: false, message: "gateway missing" } };
  const state = {
    ws,
    view: { name: "order" },
    query: "",
    clusterNamespace: "payments",
    clusterWritable: true,
    clusterEngines: [admin, shop],
    clusterEngine: shop,
    clusterReadiness: { "RuleSet/admin": { ready: false, message: "admin compile failed" } },
  };
  const bar = engineBarHtml(state);
  assert.match(bar, /Working on shop-waf/);
  assert.match(bar, /<select data-action="select-engine"/);
  assert.match(bar, /value="shop-waf" selected/);
  assert.match(bar, /Gateway shop-gw/);
  assert.match(bar, /shop-waf · Gateway shop-gw · shop/);
  assert.match(bar, /value="admin-waf"/);
  assert.match(bar, /admin-waf · Gateway admin-gw · admin · gateway missing admin compile failed/);
  assert.match(bar, /title="gateway missing admin compile failed"/);
  const nav = navHtml(state);
  assert.equal(nav.includes("Working on"), false);
  assert.match(nav, /Rule set shop/);
  const page = viewHtml(state);
  assert.match(page, /shop-waf · Gateway shop-gw/);
  assert.match(page, /Engine shop-waf runs rule set shop on Gateway shop-gw/);
  assert.match(page, /Apply shop to Gateway shop-gw/);
  assert.equal(page.includes(">extra<"), false);
  assert.match(page, /admin-waf on Gateway admin-gw/);
  assert.match(page, /Use this engine/);
  const adminPage = viewHtml({ ...state, clusterEngine: admin });
  assert.match(adminPage, /Engine admin-waf runs rule set admin on Gateway admin-gw/);
  assert.match(adminPage, /Apply admin to Gateway admin-gw/);
  assert.match(adminPage, />extra</);
  const quiet = navHtml({ ...state, clusterEngines: [], clusterEngine: null, view: { name: "overview" } });
  assert.equal(engineBarHtml({ ...state, clusterEngines: [], clusterEngine: null }), "");
  assert.match(quiet, /Rule set order/);
  assert.match(quiet, /data-fold="nav:Engine configuration" open/);
  assert.equal(quiet.includes("Working on"), false);
});

test("rules group by engine and purpose and collapse the ones you are not working on", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-942-application-attack-sqli
spec:
  rules: |
    SecRule ARGS "@detectSQLi" "id:942100,phase:2,block,msg:'SQL'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
spec:
  rules: |
    SecRule ARGS "@rx evil" "id:1000001,phase:1,deny,msg:'custom'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: request-942-application-attack-sqli
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: other
spec:
  sources:
    - name: custom-rules
`);
  const state = {
    ws,
    view: { name: "overview" },
    query: "",
    folded: {},
    clusterNamespace: "payments",
    clusterWritable: true,
    clusterEngines: [
      { name: "shop", ruleset: "shop", targetType: "Gateway", targetName: "shop-gw", readiness: { ready: true, message: "" } },
      { name: "other", ruleset: "other", targetType: "Gateway", targetName: "other-gw", readiness: { ready: false, message: "gateway missing" } },
    ],
    clusterEngine: { name: "shop", ruleset: "shop", targetType: "Gateway", targetName: "shop-gw" },
    clusterReadiness: {},
  };
  const html = `${navHtml(state)}\n${viewHtml(state)}`;
  assert.match(html, /data-fold="engine:shop" open/);
  assert.match(html, /data-fold="engine:other"/);
  assert.doesNotMatch(html, /data-fold="engine:other" open/);
  assert.match(html, /data-fold="nav-engine:shop" open/);
  assert.equal(navHtml(state).includes("nav-engine:other"), false);
  assert.match(navHtml(state), /aria-label="Applied"/);
  assert.match(navHtml(state), /aria-label="Rule set order"/);
  assert.match(html, /data-fold="purpose:shop:Attacks"/);
  assert.doesNotMatch(html, /data-fold="purpose:shop:Attacks" open/);
  assert.match(html, /data-fold="purpose:other:Your rules" open/);
  assert.match(html, /Gateway shop-gw/);
  assert.match(html, /gateway missing/);
  assert.equal(navHtml(state).includes("Working on"), false);
  const order = viewHtml({ ...state, view: { name: "order" } });
  assert.match(order, /Engine shop runs rule set shop on Gateway shop-gw/);
  assert.match(order, /Apply shop to Gateway shop-gw/);
  assert.match(order, /Use this engine/);
});

test("engine configuration stays on top and the engine mode has an icon", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
spec:
  rules: |
    SecRule ARGS "@rx evil" "id:1000001,phase:1,deny,msg:'Block curl'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-942-application-attack-sqli
spec:
  rules: |
    SecRule ARGS "@detectSQLi" "id:942100,phase:2,block,msg:'SQL'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    SecRuleEngine DetectionOnly
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-901-initialization
spec:
  rules: |
    SecAction "id:901001,phase:1,pass,nolog"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: custom-rules
    - name: base-rules
    - name: request-901-initialization
    - name: request-942-application-attack-sqli
`);
  const state = {
    ws,
    view: { name: "overview" },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [],
    clusterEngine: null,
    clusterReadiness: {},
  };
  const html = `${navHtml(state)}\n${viewHtml(state)}`;
  const configAt = html.indexOf('data-fold="purpose:Engine configuration"');
  const attacksAt = html.indexOf('data-fold="purpose:Attacks"');
  const yoursAt = html.indexOf('data-fold="purpose:Your rules"');
  assert.ok(configAt >= 0 && attacksAt > configAt && yoursAt > configAt);
  assert.match(html, /data-fold="nav:Engine configuration" open/);
  assert.match(html, /data-fold="purpose:Engine configuration" open/);
  assert.match(html, /aria-label="Detection only"/);
  const base = ws.docs.find((doc) => doc.name === "base-rules");
  const source = viewHtml({ ...state, view: { name: "source", docId: base.id } });
  assert.match(source, /Engine settings/);
  assert.equal(source.includes(">Rule engine<"), false);
  const settings = viewHtml({ ...state, view: { name: "settings" } });
  assert.match(settings, /Rule engine/);
  assert.match(settings, /Not configured/);
  assert.match(source, /aria-label="Detection only"/);
  const builder = viewHtml({
    ...state,
    view: { name: "builder" },
    builder: {
      isNew: true,
      message: "",
      outcome: "deny",
      status: "403",
      version: "custom/1",
      rows: [{ place: "header", scope: "named", name: "", names: [""], compare: "equals", value: "" }],
      tags: ["custom"],
      docId: "",
      uid: null,
    },
  });
  assert.match(builder, /Name this rule/);
  assert.equal(builder.includes("Custom rules"), false);
});

test("custom engine defaults are listed with the engine configuration", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules-learning
spec:
  rules: |
    SecRuleEngine Off
    SecRequestBodyAccess On
    SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,msg:'Failed to parse request body.'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: block-attack
spec:
  rules: |
    SecRule ARGS "@rx evil" "id:1000001,phase:1,deny,msg:'Block attack'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-901-initialization
spec:
  rules: |
    SecAction "id:901001,phase:1,pass,nolog"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-905-common-exceptions
spec:
  rules: |
    SecRule ARGS "@unconditionalMatch" "id:905100,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:id"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: learning-ruleset
spec:
  sources:
    - name: base-rules-learning
    - name: block-attack
    - name: request-901-initialization
    - name: request-905-common-exceptions
`);
  const state = {
    ws,
    view: { name: "overview" },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [{ name: "learning-mode", ruleset: "learning-ruleset", targetType: "Gateway", targetName: "application-gateway", readiness: { ready: true, message: "" } }],
    clusterEngine: { name: "learning-mode", ruleset: "learning-ruleset", targetType: "Gateway", targetName: "application-gateway" },
    clusterReadiness: {},
  };
  const html = `${navHtml(state)}\n${viewHtml(state)}`;
  assert.match(html, /Base Rules Learning[\s\S]*Defaults[\s\S]*Early exceptions[\s\S]*Your rules[\s\S]*Block Attack/);
  const config = html.slice(html.indexOf('data-fold="purpose:learning-mode:Engine configuration"'), html.indexOf('data-fold="purpose:learning-mode:Your rules"'));
  assert.match(config, /Base Rules Learning/);
  assert.match(config, /aria-label="Off"/);
  assert.equal(config.includes("Block Attack"), false);
  const placed = placeInRuleSet(ws, "another-block", { ruleset: "learning-ruleset" });
  assert.deepEqual(placed.sources.map((item) => item.name), [
    "base-rules-learning",
    "block-attack",
    "request-901-initialization",
    "request-905-common-exceptions",
    "another-block",
  ]);
});

test("the rule form keeps skip, a redirect target, and a pending score", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
spec:
  rules: |
    SecRule ARGS "@rx evil" \\
        "id:1,phase:2,redirect:'https://old.example',skip:1,setvar:tx.custom=1,msg:'hi'"
`);
  const doc = ws.docs[0];
  const piece = doc.pieces.find((item) => item.type === "rule");
  const html = viewHtml({
    ws,
    view: { name: "editor" },
    query: "",
    folded: {},
    editor: {
      docId: doc.id,
      uid: piece.uid,
      links: piece.links,
      isNew: false,
      seclang: false,
      pendingTag: "draft-tag",
      pendingScores: { "0": "tx.pending=1" },
      folded: {},
    },
    replay: { method: "GET", path: "/", query: "", client: "", body: "", headers: [{ name: "", value: "" }], result: null },
  });
  assert.match(html, /data-bind="skip"[^>]*value="1"/);
  assert.match(html, /data-bind="disruptiveValue"[^>]*value="https:\/\/old.example"/);
  assert.match(html, /value="draft-tag"/);
  assert.match(html, /tx.pending=1/);
  assert.match(html, /data-setvar="0"/);
  assert.match(html, /data-link="0"/);
});
