import assert from "node:assert/strict";
import test from "node:test";
import { parseWorkspace, serializeWorkspace } from "../js/cr.js";
import { addEngineSetting, settingsContext } from "../js/settings.js";
import { navHtml, viewHtml } from "../js/views.js";
import { navHtml as consoleNav, viewHtml as consoleView } from "../js/views.console.js";

const sample = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
  namespace: shop
spec:
  rules: |
    SecRuleEngine On
    SecRequestBodyAccess On
    SecDefaultAction "phase:1,log,auditlog,pass"
    SecDefaultAction "phase:2,log,auditlog,pass"
    SecRule ARGS "@rx attack" \\
        "id:200010,phase:2,deny,status:403,msg:'Attack'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
  namespace: shop
spec:
  sources:
    - name: base-rules
`;

test("the engine page lists configured settings and offers the rest", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const context = settingsContext(ws, ruleset);
  assert.ok(context.rows.some((row) => row.directive === "SecRuleEngine" && row.argsRaw === "On"));
  assert.ok(context.rows.some((row) => row.key === "SecDefaultAction:1"));
  assert.equal(context.missing.some((item) => item.key === "SecDefaultAction:1"), false);
  assert.ok(context.missing.some((item) => item.key === "SecDefaultAction:5"));
  assert.ok(context.missing.some((item) => item.directive === "SecDebugLogLevel"));
  const state = { ws, view: { name: "settings" }, query: "", folded: {}, filters: {}, clusterEngines: [], clusterEngine: null };
  for (const [nav, page] of [[navHtml, viewHtml], [consoleNav, consoleView]]) {
    assert.match(nav(state), /data-nav="settings"/);
    const html = page(state);
    assert.match(html, /Configured/);
    assert.match(html, /Rule engine/);
    assert.match(html, /data-action="add-setting"/);
    assert.match(html, /data-directive="SecDebugLogLevel"/);
    assert.match(html, /Default action, phase 5/);
  }
  const engine = { name: "shop-waf", ruleset: "shop", targetType: "Gateway", targetName: "app" };
  const withEngine = viewHtml({ ...state, rulesetName: "shop", clusterEngines: [engine], clusterEngine: engine });
  assert.match(withEngine, /Rule engine/);
  assert.match(withEngine, /data-directive="SecDebugLogLevel"/);
  const consoleEngine = consoleView({ ...state, clusterEngines: [engine], clusterEngine: engine });
  assert.match(consoleEngine, /Rule engine/);
  assert.match(consoleEngine, /data-directive="SecDebugLogLevel"/);
  const source = viewHtml({ ...state, view: { name: "source", docId: ws.docs.find((doc) => doc.name === "base-rules").id } });
  assert.match(source, /Engine settings/);
  assert.equal(source.includes("Rule engine"), false);
  assert.match(source, /Attack/);
});

test("adding a missing setting writes it into the engine configuration source", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const added = addEngineSetting(ws, ruleset, { directive: "SecDebugLogLevel", value: "0" });
  assert.equal(added.doc.name, "base-rules");
  const rules = added.doc.pieces.filter((piece) => piece.type === "rule");
  const ruleAt = rules.findIndex((piece) => piece.links[0].kind === "rule");
  assert.equal(rules[ruleAt - 1].links[0].directive, "SecDebugLogLevel");
  assert.match(serializeWorkspace(ws), /SecDebugLogLevel 0/);
  assert.equal(addEngineSetting(ws, ruleset, { directive: "SecDebugLogLevel", value: "0" }), null);
});
