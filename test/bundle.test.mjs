import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { bundleMode, setBundleMode } from "../js/bundle.js";
import {
  addDataFile,
  attachData,
  blankRuleData,
  detachData,
  mergeResourceSpec,
  parseWorkspace,
  phraseBody,
  phraseFileName,
  specForDoc,
  uniqueSourceName,
} from "../js/cr.js";
import { splitRules } from "../js/seclang.js";
import { navHtml, viewHtml } from "../js/views.js";
import { navHtml as consoleNav, viewHtml as consoleView } from "../js/views.console.js";

const SCORE = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'";

function workspace() {
  return parseWorkspace(`apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSource
metadata:
  name: request-932-application-attack-rce
spec:
  rules: |
    SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:932011,phase:1,pass,nolog,skipAfter:END-REQUEST-932-APPLICATION-ATTACK-RCE"
    SecRule ARGS "@rx evil" "id:932230,phase:2,block,t:none,msg:'Remote Command Execution',severity:'CRITICAL',${SCORE}"
    SecRule ARGS "@rx other" "id:932180,phase:2,block,t:none,msg:'Restricted File Upload Attempt',severity:'CRITICAL'"
---
apiVersion: waf.k8s.coraza.io/v1alpha1
kind: RuleSet
metadata:
  name: learning-ruleset
spec:
  sources:
    - name: request-932-application-attack-rce
`);
}

test("a scoring bundle can switch to blocking and back", () => {
  const ws = workspace();
  const doc = ws.docs.find((item) => item.kind === "RuleSource");
  const scaffold = doc.pieces.find((piece) => piece.links?.[0]?.actions?.id === "932011");
  const upload = doc.pieces.find((piece) => piece.links?.[0]?.actions?.id === "932180");
  const before = bundleMode(doc);
  assert.equal(before.scoring, 2);
  assert.equal(before.blocking, 0);
  assert.equal(setBundleMode(doc, "block"), 2);
  const after = bundleMode(doc);
  assert.equal(after.scoring, 0);
  assert.equal(after.blocking, 2);
  assert.ok(!scaffold.dirty);
  assert.match(scaffold.text, /pass/);
  assert.equal(upload.links[0].actions.disruptive, "deny");
  assert.ok(upload.links[0].actions.tags.includes("studio/was-block"));
  const uploadParsed = splitRules(`${upload.text}\n`).find((piece) => piece.type === "rule");
  assert.ok(uploadParsed.links[0].actions.tags.includes("studio/was-block"));
  const rule = doc.pieces.find((piece) => piece.links?.[0]?.actions?.id === "932230");
  assert.equal(rule.links[0].actions.disruptive, "deny");
  assert.equal(rule.links[0].actions.status, "403");
  assert.match(rule.links[0].actions.setvars[0], /inbound_anomaly_score/);
  const parsed = splitRules(`${rule.text}\n`).find((piece) => piece.type === "rule");
  assert.equal(parsed.links[0].actions.disruptive, "deny");
  assert.equal(parsed.links[0].actions.status, "403");
  assert.equal(parsed.links[0].operator.arg, "evil");
  assert.equal(setBundleMode(doc, "score"), 2);
  assert.equal(bundleMode(doc).scoring, 2);
  assert.equal(bundleMode(doc).blocking, 0);
  assert.equal(rule.links[0].actions.disruptive, "block");
  assert.equal(rule.links[0].actions.status, "");
  assert.equal(upload.links[0].actions.disruptive, "block");
  assert.equal(upload.links[0].actions.tags.includes("studio/was-block"), false);
});

test("command injection keeps detection text when the source switches to blocking", () => {
  const yaml = readFileSync("developer-onboarding/rules/request-932-application-attack-rce.yml", "utf8");
  const doc = parseWorkspace(yaml).docs[0];
  const before = bundleMode(doc);
  assert.ok(before.scoring >= 30);
  assert.equal(before.blocking, 0);
  const keep = doc.pieces.filter((piece) => piece.type === "rule" && !piece.links.some((link) => link.actions?.disruptive === "block"));
  const snapshots = keep.map((piece) => piece.text);
  const attack = doc.pieces.find((piece) => piece.links?.[0]?.actions?.id === "932230");
  const arg = attack.links[0].operator.arg;
  const variables = attack.links[0].variablesRaw;
  assert.equal(setBundleMode(doc, "block"), before.scoring);
  keep.forEach((piece, index) => {
    assert.equal(piece.text, snapshots[index]);
    assert.ok(!piece.dirty);
  });
  assert.equal(attack.links[0].actions.disruptive, "deny");
  assert.equal(attack.links[0].actions.status, "403");
  const parsed = splitRules(`${attack.text}\n`).find((piece) => piece.type === "rule");
  assert.equal(parsed.links[0].operator.arg, arg);
  assert.equal(parsed.links[0].variablesRaw, variables);
  assert.equal(setBundleMode(doc, "score"), before.scoring);
  assert.equal(attack.links[0].actions.disruptive, "block");
  assert.equal(bundleMode(doc).blocking, 0);
});

test("a new phrase list is added to the rule set and can be removed", () => {
  const ws = workspace();
  const ruleset = ws.docs.find((item) => item.kind === "RuleSet");
  const name = uniqueSourceName(ws, "Blocked words");
  assert.equal(name, "blocked-words");
  const doc = blankRuleData(ws, name);
  doc.namespace = "developer";
  const fileName = phraseFileName("blocked-words.data");
  const body = phraseBody("C:\\\\Windows\n.cursor/\n");
  addDataFile(ws, doc, fileName, body);
  assert.equal(attachData(ruleset, name), true);
  assert.equal(attachData(ruleset, name), false);
  const spec = specForDoc(doc);
  assert.equal(spec.files["blocked-words.data"], "C:\\\\Windows\n.cursor/\n");
  const listed = specForDoc(ruleset);
  assert.deepEqual(listed.data, [{ name: "blocked-words" }]);
  assert.equal(detachData(ruleset, name), true);
  const cleared = specForDoc(ruleset);
  assert.equal(Object.hasOwn(cleared, "data"), false);
  assert.deepEqual(cleared.sources, [{ name: "request-932-application-attack-rce" }]);
  const merged = mergeResourceSpec("RuleSet", { sources: listed.sources, data: listed.data, emptyRulesPolicy: "Reject" }, cleared);
  assert.equal(merged.emptyRulesPolicy, "Reject");
  assert.equal(Object.hasOwn(merged, "data"), false);
  assert.equal(phraseFileName("bad name"), "");
  assert.equal(phraseBody("  \n"), "");
});

test("both pages offer phrase lists and a bundle-wide block switch", () => {
  const ws = workspace();
  const doc = ws.docs.find((item) => item.kind === "RuleSource");
  const state = {
    ws,
    view: { name: "source", docId: doc.id },
    query: "",
    folded: {},
    filters: {},
    clusterEngines: [],
    clusterEngine: null,
    rulesetName: "learning-ruleset",
  };
  for (const render of [viewHtml, consoleView]) {
    const page = render(state);
    assert.match(page, /are bundled in request-932-application-attack-rce/);
    assert.match(page, /data-action="bundle-mode"/);
    assert.match(page, /data-mode="block"/);
    assert.match(page, /Block on match/);
    assert.doesNotMatch(page, /data-mode="score"/);
  }
  setBundleMode(doc, "block");
  for (const render of [viewHtml, consoleView]) {
    const page = render(state);
    assert.match(page, /data-mode="score"/);
    assert.match(page, /Score on match/);
    assert.doesNotMatch(page, /data-mode="block"/);
  }
  const order = { ...state, view: { name: "order" } };
  for (const render of [viewHtml, consoleView]) {
    const page = render(order);
    assert.match(page, /Add phrase list/);
    assert.match(page, /Phrase lists/);
  }
  for (const render of [navHtml, consoleNav]) {
    const nav = render({ ...state, view: { name: "overview" } });
    assert.match(nav, /aria-label="Reference data"/);
    assert.match(nav, /data-action="create-data"/);
  }
  const form = viewHtml({ ...state, view: { name: "data-create" } });
  assert.match(form, /id="data-name"/);
  assert.match(form, /id="data-file"/);
  assert.match(form, /id="data-phrases"/);
  assert.match(form, /learning-ruleset/);
});
