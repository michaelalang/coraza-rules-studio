import assert from "node:assert/strict";
import test from "node:test";
import { parseWorkspace, serializeWorkspace } from "../js/cr.js";
import { cloneAppliedRules, engineEnforcement, setEngineLearning } from "../js/learning.js";

const sample = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
  namespace: shop
spec:
  rules: |
    SecRuleEngine On
    SecRule ARGS "@rx evil" \\
        "id:1,phase:1,deny,status:403,drop,t:none"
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

function denyText(ws, sourceName) {
  const doc = ws.docs.find((item) => item.kind === "RuleSource" && item.name === sourceName);
  return (doc?.pieces || []).filter((piece) => piece.type === "rule").map((piece) => piece.text).join("\n");
}

test("learning logs only and set sharp restores the stored engine mode", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const original = denyText(ws, "base-rules");
  assert.match(original, /deny/);
  assert.match(original, /drop/);
  assert.equal(engineEnforcement(ws, ruleset).learning, false);

  setEngineLearning(ws, ruleset, true);
  const learning = engineEnforcement(ws, ruleset);
  assert.equal(learning.learning, true);
  assert.equal(learning.mode, "DetectionOnly");
  assert.equal(learning.stored, "On");
  assert.equal(denyText(ws, "base-rules"), original);
  assert.match(ruleset.sources.at(-1).name, /^studio-learning-/);
  const saved = serializeWorkspace(ws);
  assert.match(saved, /SecRuleEngine DetectionOnly/);
  assert.match(saved, /rule-studio-enforcement: On/);
  assert.match(saved, /deny,status:403,drop/);

  const again = parseWorkspace(saved);
  const againSet = again.docs.find((doc) => doc.kind === "RuleSet");
  assert.equal(engineEnforcement(again, againSet).learning, true);
  setEngineLearning(again, againSet, false);
  const sharp = engineEnforcement(again, againSet);
  assert.equal(sharp.learning, false);
  assert.equal(sharp.mode, "On");
  assert.equal(again.docs.some((doc) => doc.name.startsWith("studio-learning-")), false);
  assert.match(denyText(again, "base-rules"), /deny,status:403,drop/);
  assert.match(serializeWorkspace(again), /SecRuleEngine On/);
  assert.equal(serializeWorkspace(again).includes("SecRuleEngine DetectionOnly"), false);
});

test("a cloned rule set keeps its own rules and learning mode", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const copy = cloneAppliedRules(ws, ruleset, "shop-copy");
  assert.equal(copy.ruleset.name, "shop-copy");
  assert.notEqual(copy.ruleset.sources[0].name, "base-rules");
  setEngineLearning(ws, copy.ruleset, true);
  assert.equal(engineEnforcement(ws, copy.ruleset).learning, true);
  assert.equal(engineEnforcement(ws, ruleset).learning, false);
  const copied = ws.docs.find((doc) => doc.name === copy.ruleset.sources[0].name);
  const rule = copied.pieces.find((piece) => piece.links?.[0]?.kind === "rule");
  rule.text = rule.text.replace("deny", "log");
  rule.dirty = true;
  rule.generated = rule.text;
  copied.dirty = true;
  assert.match(denyText(ws, "base-rules"), /deny/);
  assert.equal(denyText(ws, copied.name).includes("deny"), false);
});
