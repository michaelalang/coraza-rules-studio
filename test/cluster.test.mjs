import assert from "node:assert/strict";
import test from "node:test";
import { clusterNames, engineBindings, yamlFromClusterItems } from "../js/cluster.js";
import { parseWorkspace } from "../js/cr.js";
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
  assert.doesNotMatch(html, /data-fold="nav-engine:other" open/);
  assert.match(html, /data-fold="purpose:shop:Attacks"/);
  assert.doesNotMatch(html, /data-fold="purpose:shop:Attacks" open/);
  assert.match(html, /data-fold="purpose:other:Your rules" open/);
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
