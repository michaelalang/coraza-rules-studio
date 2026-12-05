import assert from "node:assert/strict";
import test from "node:test";
import { mergeFileYaml, parseWorkspace } from "../js/cr.js";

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
