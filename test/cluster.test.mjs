import assert from "node:assert/strict";
import test from "node:test";
import { clusterNames, engineBindings, yamlFromClusterItems } from "../js/cluster.js";
import { parseWorkspace, placeInRuleSet } from "../js/cr.js";
import { parseStatement, serializeLink } from "../js/seclang.js";
import { navHtml, viewHtml } from "../js/views.js";

const yaml = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-942-application-attack-sqli
  namespace: shop
spec:
  rules: |
    SecRule ARGS "@detectSQLi" "id:942100,phase:2,block,msg:'SQL'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: custom-rules
  namespace: shop
spec:
  rules: |
    SecRule ARGS "@rx evil" "id:1000001,phase:1,deny,msg:'custom'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop-set
  namespace: shop
spec:
  sources:
    - name: request-942-application-attack-sqli
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: other-set
  namespace: shop
spec:
  sources:
    - name: custom-rules
`;

test("cluster yaml keeps the namespace and leaves engines out of the rule file", () => {
  const items = [
    { kind: "RuleSource", metadata: { name: "custom-rules", namespace: "shop" }, spec: { rules: "SecAction \"id:1\"" } },
    { kind: "RuleSource", metadata: { name: "other", namespace: "elsewhere" }, spec: { rules: "SecAction \"id:2\"" } },
    { kind: "Engine", metadata: { name: "shop", namespace: "shop" }, spec: { ruleSet: { name: "shop-set" }, target: { type: "Gateway", name: "shop-gw" } }, status: { ready: true } },
  ];
  const text = yamlFromClusterItems(items, "shop");
  assert.match(text, /namespace: shop/);
  assert.doesNotMatch(text, /elsewhere/);
  assert.doesNotMatch(text, /kind: Engine/);
  const engines = engineBindings(items);
  assert.equal(engines[0].name, "shop");
  assert.equal(engines[0].ruleset, "shop-set");
  assert.equal(engines[0].targetName, "shop-gw");
  assert.deepEqual(clusterNames(items, "shop"), [{ kind: "RuleSource", name: "custom-rules" }]);
});

test("rules group by engine and purpose and collapse the ones you are not working on", () => {
  const state = {
    ws: parseWorkspace(yaml),
    view: { name: "overview" },
    query: "",
    rulesetName: "shop-set",
    folded: {},
    clusterConnected: true,
    clusterNamespace: "shop",
    clusterServer: "https://api.lab:6443",
    clusterEngines: [
      { name: "shop", ruleset: "shop-set", targetType: "Gateway", targetName: "shop-gw", readiness: { ready: true, message: "" } },
      { name: "other", ruleset: "other-set", targetType: "Gateway", targetName: "other-gw", readiness: { ready: true, message: "" } },
    ],
    clusterEngine: { name: "shop", ruleset: "shop-set", targetType: "Gateway", targetName: "shop-gw" },
  };
  const html = `${navHtml(state)}\n${viewHtml(state)}`;
  assert.match(html, /data-fold="engine:shop" open/);
  assert.match(html, /data-fold="engine:other"/);
  assert.doesNotMatch(html, /data-fold="engine:other" open/);
  assert.match(html, /data-fold="nav-engine:shop" open/);
  assert.equal(navHtml(state).includes("nav-engine:other"), false);
  assert.match(navHtml(state), /aria-label="Applied"/);
  assert.match(navHtml(state), /studio-nav-block--tool/);
  assert.match(viewHtml(state), /data-action="select-engine"/);
  assert.match(html, /data-fold="purpose:shop:Attacks"/);
  assert.doesNotMatch(html, /data-fold="purpose:shop:Attacks" open/);
  assert.match(html, /data-fold="purpose:other:Your rules" open/);
});

test("engine configuration stays on top and a new rule is attached below it", () => {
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
    - name: custom-rules
    - name: base-rules
    - name: request-901-initialization
    - name: request-920-protocol-enforcement
    - name: request-942-application-attack-sqli
`);
  const placed = placeInRuleSet(ws, "block-curl", { ruleset: "shop" });
  assert.deepEqual(placed.sources.map((item) => item.name), [
    "custom-rules",
    "base-rules",
    "request-901-initialization",
    "block-curl",
    "request-920-protocol-enforcement",
    "request-942-application-attack-sqli",
  ]);
  const state = {
    ws,
    view: { name: "overview" },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [],
    clusterEngine: null,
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

test("skip and redirect targets survive a form-sized edit", () => {
  const link = parseStatement(`SecRule ARGS "@rx evil" "id:1,phase:2,redirect:'https://old.example',skip:1,msg:'hi'"`);
  assert.equal(link.kind, "rule");
  link.actions.skip = "4";
  link.actions.disruptiveValue = "https://new.example/go";
  const again = parseStatement(serializeLink(link, 0, false));
  assert.equal(again.actions.skip, "4");
  assert.equal(again.actions.disruptiveValue, "https://new.example/go");
  assert.equal(again.actions.disruptive, "redirect");
});
