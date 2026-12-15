import assert from "node:assert/strict";
import test from "node:test";
import { parseWorkspace, serializeWorkspace } from "../js/cr.js";
import { engineEnforcement, setEngineLearning, setEngineMode } from "../js/learning.js";
import { paranoiaLevel, setParanoiaLevel } from "../js/paranoia.js";
import { viewHtml } from "../js/views.js";
import { viewHtml as consoleView } from "../js/views.console.js";

const sample = `apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-901-initialization
spec:
  rules: |
    SecRule &TX:inbound_anomaly_score_threshold "@eq 0" \\
        "id:901100,\\
        phase:1,\\
        pass,\\
        nolog,\\
        setvar:'tx.inbound_anomaly_score_threshold=5'"
    SecRule &TX:blocking_paranoia_level "@eq 0" \\
        "id:901120,\\
        phase:1,\\
        pass,\\
        nolog,\\
        tag:'OWASP_CRS',\\
        ver:'OWASP_CRS/4.28.0',\\
        setvar:'tx.blocking_paranoia_level=1'"
    SecRule &TX:detection_paranoia_level "@eq 0" \\
        "id:901125,\\
        phase:1,\\
        pass,\\
        nolog,\\
        setvar:'tx.detection_paranoia_level=%{TX.blocking_paranoia_level}'"
    SecRule ARGS "@rx evil" "id:901200,phase:2,pass,t:none,setvar:'tx.blocking_paranoia_level=1'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: other-engine
spec:
  rules: |
    SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1,setvar:tx.detection_paranoia_level=2"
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
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: base-rules
    - name: request-901-initialization
`;

function source(ws, name) {
  return ws.docs.find((doc) => doc.kind === "RuleSource" && doc.name === name);
}

function ruleText(doc, id) {
  return doc.pieces.find((piece) => piece.links?.[0]?.actions?.id === id)?.text || "";
}

test("paranoia level follows an explicit value ahead of the CRS default", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: crs-setup
spec:
  rules: |
    SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=3"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-901-initialization
spec:
  rules: |
    SecRule &TX:blocking_paranoia_level "@eq 0" "id:901120,phase:1,pass,nolog,setvar:'tx.blocking_paranoia_level=1'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: crs-setup
    - name: request-901-initialization
`);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  assert.equal(paranoiaLevel(ws, ruleset), 3);
});

test("setting paranoia patches every numeric assignment and keeps the detection copy", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const init = source(ws, "request-901-initialization");
  const other = source(ws, "other-engine");
  const threshold = init.pieces.find((piece) => piece.links?.[0]?.actions?.id === "901100");
  assert.equal(paranoiaLevel(ws, ruleset), 1);
  const changed = setParanoiaLevel(ws, ruleset, 4);
  assert.deepEqual(changed.map((doc) => doc.name), ["request-901-initialization"]);
  assert.match(ruleText(init, "901120"), /tx\.blocking_paranoia_level=4/);
  assert.match(ruleText(init, "901120"), /tag:'OWASP_CRS'/);
  assert.match(ruleText(init, "901120"), /ver:'OWASP_CRS\/4\.28\.0'/);
  assert.match(ruleText(init, "901125"), /%\{TX\.blocking_paranoia_level\}/);
  assert.equal(ruleText(init, "901125").includes("detection_paranoia_level=4"), false);
  assert.match(ruleText(init, "901200"), /tx\.blocking_paranoia_level=4/);
  assert.equal(threshold.dirty, false);
  assert.match(threshold.text, /inbound_anomaly_score_threshold=5/);
  assert.equal(other.dirty, false);
  assert.match(other.pieces[0].text, /blocking_paranoia_level=1/);
  assert.match(other.pieces[0].text, /detection_paranoia_level=2/);
  assert.equal(paranoiaLevel(ws, ruleset), 4);
  const saved = serializeWorkspace(ws);
  assert.match(saved, /tx\.blocking_paranoia_level=4/);
  assert.match(saved, /%\{TX\.blocking_paranoia_level\}/);
});

test("an explicit detection number is raised with the blocking level", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  ruleset.sources.push({ name: "other-engine" });
  const changed = setParanoiaLevel(ws, ruleset, 4);
  assert.ok(changed.some((doc) => doc.name === "other-engine"));
  const text = source(ws, "other-engine").pieces[0].text;
  assert.match(text, /tx\.blocking_paranoia_level=4/);
  assert.match(text, /tx\.detection_paranoia_level=4/);
});

test("a rule set without a paranoia assignment gets a leading SecAction", () => {
  const ws = parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: base-rules
spec:
  rules: |
    SecRuleEngine On
    SecRule ARGS "@rx evil" "id:10,phase:1,deny,status:403,t:none"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: shop
spec:
  sources:
    - name: base-rules
`);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  const host = source(ws, "base-rules");
  const before = host.pieces.length;
  const changed = setParanoiaLevel(ws, ruleset, 2);
  assert.equal(changed[0].name, "base-rules");
  assert.equal(host.pieces.length, before + 1);
  assert.match(host.pieces[0].text, /SecAction/);
  assert.match(host.pieces[0].text, /tx\.blocking_paranoia_level=2/);
  assert.match(host.pieces[0].text, /tx\.detection_paranoia_level=2/);
  assert.match(host.pieces[1].text, /SecRuleEngine On/);
  assert.equal(paranoiaLevel(ws, ruleset), 2);
});

test("WAF mode writes SecRuleEngine and turns learning off", () => {
  const ws = parseWorkspace(sample);
  const ruleset = ws.docs.find((doc) => doc.kind === "RuleSet");
  assert.equal(engineEnforcement(ws, ruleset).mode, "DetectionOnly");
  const watch = setEngineMode(ws, ruleset, "On");
  assert.equal(engineEnforcement(ws, ruleset).mode, "On");
  assert.match(serializeWorkspace(ws), /SecRuleEngine On/);
  assert.ok(watch.updated.some((doc) => doc.name === "base-rules"));

  setEngineLearning(ws, ruleset, true);
  assert.equal(engineEnforcement(ws, ruleset).learning, true);
  const off = setEngineMode(ws, ruleset, "Off");
  assert.equal(engineEnforcement(ws, ruleset).learning, false);
  assert.equal(engineEnforcement(ws, ruleset).mode, "Off");
  assert.equal(ws.docs.some((doc) => String(doc.name).startsWith("studio-learning-")), false);
  assert.ok(off.deleted.some((doc) => String(doc.name).startsWith("studio-learning-")));
  assert.match(serializeWorkspace(ws), /SecRuleEngine Off/);
});

test("overview shows the paranoia slider and the WAF mode buttons", () => {
  const ws = parseWorkspace(sample);
  const state = {
    ws,
    view: { name: "overview" },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [],
    clusterEngine: null,
  };
  for (const render of [viewHtml, consoleView]) {
    const html = render(state);
    assert.match(html, /data-paranoia="level"/);
    assert.match(html, /aria-valuemax="4"/);
    assert.match(html, /data-action="waf-mode" data-value="On"/);
    assert.match(html, /data-action="waf-mode" data-value="DetectionOnly"/);
    assert.match(html, /data-action="waf-mode" data-value="Off"/);
    assert.match(html, />\s*Enforce</);
    assert.match(html, />\s*Watch</);
    assert.match(html, />\s*Off</);
    assert.match(html, /data-action="paranoia-set" data-level="4"/);
  }
});
