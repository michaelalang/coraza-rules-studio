import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { isStudioRule } from "../js/catalog.js";
import { blankSource, classifyClusterEdits, ensureRuleSet, extractPiece, injectYaml, movePiece, parseWorkspace, removeSource, serializeWorkspace, singleRuleSource, sourceRulesBlank } from "../js/cr.js";
import { buildVirtualPatch } from "../js/incident.js";
import { headingFromGap, sentenceFor } from "../js/summary.js";
import {
  parseStatement,
  roleOf,
  rulesTextFromPieces,
  serializeLinks,
  splitRules,
  splitVarTokens,
} from "../js/seclang.js";

const rulesPath = new URL("../../tmp/rules/rules.yaml", import.meta.url);
const headersPath = new URL("../../tmp/rules/headers.yml", import.meta.url);
const rulesYaml = readFileSync(rulesPath, "utf8");
const headersYaml = readFileSync(headersPath, "utf8");

test("workspace round-trips the CRS file when nothing is edited", () => {
  const ws = parseWorkspace(rulesYaml);
  assert.equal(serializeWorkspace(ws), rulesYaml);
  assert.equal(ws.docs.length, 30);
  assert.equal(ws.docs.filter((doc) => doc.kind === "RuleSource").length, 28);
  assert.equal(ws.docs.find((doc) => doc.kind === "RuleData").files.length, 21);
  assert.equal(ws.docs.find((doc) => doc.kind === "RuleSet").sources.length, 28);
});

test("every rule source splits back to the same SecLang", () => {
  const ws = parseWorkspace(rulesYaml);
  let secRules = 0;
  let unknowns = 0;
  for (const doc of ws.docs) {
    if (doc.kind !== "RuleSource") continue;
    const extracted = rulesTextFromPieces(doc.pieces);
    const again = rulesTextFromPieces(splitRules(extracted));
    assert.equal(again, extracted, doc.name);
    for (const piece of doc.pieces) {
      if (piece.type !== "rule") continue;
      for (const link of piece.links) {
        if (link.directive === "SecRule") secRules++;
        if (link.kind === "unknown") unknowns++;
      }
    }
  }
  assert.equal(unknowns, 0);
  assert.equal(secRules, 662);
});

test("header limits parse into two blocking rules", () => {
  const ws = parseWorkspace(headersYaml);
  assert.equal(serializeWorkspace(ws), headersYaml);
  const pieces = ws.docs[0].pieces.filter((piece) => piece.type === "rule");
  assert.equal(pieces.length, 2);
  const first = pieces[0].links[0];
  assert.equal(first.actions.id, "10001");
  assert.equal(first.operator.name, "gt");
  assert.equal(first.operator.arg, "50");
  assert.equal(first.variablesRaw, "&REQUEST_HEADERS");
  assert.match(sentenceFor(first), /number of request headers/);
  const second = pieces[1].links[0];
  assert.deepEqual(second.actions.transforms, ["none", "length"]);
  assert.match(sentenceFor(second), /longer than 8192/);
});

test("SQL injection rule 942100 keeps its operator, tags, and score", () => {
  const ws = parseWorkspace(rulesYaml);
  const doc = ws.docs.find((item) => item.name === "request-942-application-attack-sqli");
  const piece = doc.pieces.find((item) => item.links?.[0]?.actions?.id === "942100");
  const link = piece.links[0];
  assert.equal(link.operator.name, "detectSQLi");
  assert.equal(link.actions.phase, "2");
  assert.equal(link.actions.disruptive, "block");
  assert.equal(link.actions.severity, "CRITICAL");
  assert.ok(link.actions.tags.includes("attack-sqli"));
  assert.equal(link.actions.multiMatch, true);
  assert.equal(roleOf(link), "signal");
  assert.match(sentenceFor(link, piece.links), /SQL injection/);
});

test("messages with escaped quotes decode for display", () => {
  const ws = parseWorkspace(rulesYaml);
  const sqli = ws.docs.find((item) => item.name === "request-942-application-attack-sqli");
  const magic = sqli.pieces.find((item) => item.links?.[0]?.actions?.id === "942220");
  assert.match(magic.links[0].actions.msg, /"magic number"/);
  assert.doesNotMatch(magic.links[0].actions.msg, /\\"/);
  const shells = ws.docs.find((item) => item.name === "response-955-web-shells");
  const lama = shells.pieces.find((item) => /lama/i.test(item.links?.[0]?.actions?.msg || ""));
  assert.ok(lama, "expected the lama shell rule");
  assert.match(lama.links[0].actions.msg, /lama's'hell/);
});

test("collection initialization is one chain of three", () => {
  const ws = parseWorkspace(rulesYaml);
  const doc = ws.docs.find((item) => item.name === "request-901-initialization");
  const piece = doc.pieces.find((item) => item.links?.[0]?.actions?.id === "901320");
  assert.equal(piece.links.length, 3);
  assert.equal(piece.links[1].actions.chain, true);
  assert.equal(piece.links[2].operator.name, "unconditionalMatch");
  assert.equal(piece.links[2].actions.other.some((item) => item.key === "initcol"), true);
  assert.equal(roleOf(piece.links[0]), "setup");
});

test("paranoia scaffolding is recognized and headings parse", () => {
  const ws = parseWorkspace(rulesYaml);
  const doc = ws.docs.find((item) => item.name === "request-942-application-attack-sqli");
  const gate = doc.pieces.find((item) => item.links?.[0]?.actions?.id === "942011");
  assert.equal(roleOf(gate.links[0]), "scaffold");
  const heading = headingFromGap("# -=[ SQL Function Names ]=-\n");
  assert.equal(heading.title, "SQL Function Names");
  const level = headingFromGap(
    "# -= Paranoia Level 1 (default) =- (apply only when tx.detection_paranoia_level is sufficiently high: 1 or higher)\n",
  );
  assert.equal(level.title, "Paranoia Level 1 (default)");
});

test("variable lists with exclusions and XML round-trip as tokens", () => {
  const raw = "REQUEST_URI_RAW|ARGS|REQUEST_HEADERS|!REQUEST_HEADERS:Referer|FILES|XML:/*|XML://@*";
  assert.equal(splitVarTokens(raw).join("|"), raw);
  const regex = "REQUEST_COOKIES:/^_ga(?:_\\w+)?$/|ARGS";
  assert.equal(splitVarTokens(regex).join("|"), regex);
});

test("editing a version of custom/xxx replaces the loaded rule text", () => {
  const yaml = [
    "apiVersion: waf.k8s.coraza.io/v1alpha1",
    "kind: RuleSource",
    "metadata:",
    "  name: custom-rules",
    "spec:",
    "  rules: |",
    "    SecRule REQUEST_HEADERS:User-Agent \"@streq curl\" \\",
    "        \"id:1000001,\\",
    "        phase:1,\\",
    "        deny,\\",
    "        status:403,\\",
    "        t:none,\\",
    "        msg:'blocked',\\",
    "        ver:'custom/1'\"",
    "",
  ].join("\n");
  const ws = parseWorkspace(yaml);
  const piece = ws.docs[0].pieces.find((item) => item.links?.[0]?.actions?.id === "1000001");
  assert.equal(piece.links[0].actions.ver, "custom/1");
  piece.links[0].actions.ver = "custom/xxx";
  const text = serializeLinks(piece.links);
  piece.text = text;
  piece.generated = text;
  piece.dirty = true;
  const out = serializeWorkspace(ws);
  assert.match(out, /ver:'custom\/xxx'/);
  assert.doesNotMatch(out, /ver:'custom\/1'/);
  const again = parseWorkspace(out);
  assert.equal(again.docs[0].pieces.find((item) => item.links?.[0]?.actions?.id === "1000001").links[0].actions.ver, "custom/xxx");
});

test("an edited rule serializes, reparses, and leaves the rest of the file intact", () => {
  const ws = parseWorkspace(headersYaml);
  const piece = ws.docs[0].pieces.find((item) => item.links?.[0]?.actions?.id === "10001");
  piece.links[0].actions.msg = "Too many headers";
  piece.generated = serializeLinks(piece.links);
  piece.dirty = true;
  ws.docs[0].dirty = true;
  const yaml = serializeWorkspace(ws);
  assert.match(yaml, /Too many headers/);
  assert.doesNotMatch(yaml, /Too many HTTP headers in request/);
  const again = parseWorkspace(yaml);
  const edited = again.docs[0].pieces.find((item) => item.links?.[0]?.actions?.id === "10001");
  assert.equal(edited.links[0].actions.msg, "Too many headers");
  assert.equal(edited.links[0].actions.status, "431");
  const other = again.docs[0].pieces.find((item) => item.links?.[0]?.actions?.id === "10002");
  assert.equal(other.links[0].actions.msg, "HTTP header size exceeds limit");
});

test("a virtual patch for a CVE is valid SecLang", () => {
  const built = buildVirtualPatch(
    {
      identifier: "CVE-2025-12345",
      summary: "template injection in the name field",
      places: ["args"],
      mode: "phrases",
      phrases: ["{{7*7}}", "${jndi:ldap"],
      pathPrefix: "/greet",
      outcome: "deny",
    },
    "1000001",
  );
  assert.equal(built.sourceName, "virtual-patch-cve-2025-12345");
  assert.equal(built.links.length, 2);
  const text = serializeLinks(built.links);
  const pieces = splitRules(`${text}\n`).filter((piece) => piece.type === "rule");
  assert.equal(pieces.length, 1);
  assert.equal(pieces[0].links.length, 2);
  assert.equal(pieces[0].links[0].actions.id, "1000001");
  assert.equal(pieces[0].links[0].actions.disruptive, "deny");
  assert.equal(pieces[0].links[1].operator.name, "rx");
  assert.match(pieces[0].links[1].operator.arg, /7\\\*7/);
  assert.equal(pieces[0].links.every((link) => link.kind !== "unknown"), true);
  const single = parseStatement(text.split("\n")[0] + ' "id:1"');
  assert.ok(single);
});

test("a virtual patch can name several headers", () => {
  const built = buildVirtualPatch(
    {
      identifier: "encoding",
      summary: "unexpected encoding",
      places: [],
      fields: [
        { kind: "header", name: "Content-Encoding" },
        { kind: "header", name: "Accept-Encoding" },
      ],
      mode: "phrases",
      phrases: ["gzip"],
      outcome: "deny",
    },
    "1000002",
  );
  assert.equal(built.phase, "1");
  assert.equal(built.links.length, 1);
  assert.equal(built.links[0].variablesRaw, "REQUEST_HEADERS:Content-Encoding|REQUEST_HEADERS:Accept-Encoding");
  assert.match(built.links[0].operator.arg, /gzip/);
});

test("brotli is a header value, not a payload snippet", () => {
  const built = buildVirtualPatch(
    {
      identifier: "CVE-2025-99999",
      summary: "brotli encoding is abused",
      approach: "value",
      places: [],
      fields: [
        { kind: "header", name: "Accept-Encoding", compare: "equals", value: "br" },
        { kind: "header", name: "Content-Encoding", compare: "equals", value: "br" },
      ],
      outcome: "deny",
    },
    "1000003",
  );
  assert.equal(built.phase, "1");
  assert.equal(built.links.length, 1);
  assert.equal(built.links[0].variablesRaw, "REQUEST_HEADERS:Accept-Encoding|REQUEST_HEADERS:Content-Encoding");
  assert.equal(built.links[0].operator.name, "streq");
  assert.equal(built.links[0].operator.arg, "br");
  assert.equal(built.links[0].actions.disruptive, "deny");
});

test("only custom rules and virtual patches are yours to delete", () => {
  assert.equal(isStudioRule("custom-rules"), true);
  assert.equal(isStudioRule("virtual-patch-brotli"), true);
  assert.equal(isStudioRule("header-limits"), true);
  assert.equal(isStudioRule("request-942-application-attack-sqli"), false);
  assert.equal(isStudioRule("request-942-application-attack-sqli", ["attack-sqli"]), false);
  assert.equal(isStudioRule("request-942-application-attack-sqli", ["virtual-patch"]), true);
  assert.equal(isStudioRule("request-920-protocol-enforcement", ["custom"]), true);
});

test("one rule downloads as its own RuleSource", () => {
  const yaml = singleRuleSource("rule-1000001", 'SecRule REQUEST_URI "@streq /alpha" "id:1000001,phase:1,deny"');
  assert.match(yaml, /kind: RuleSource/);
  assert.match(yaml, /name: rule-1000001/);
  assert.match(yaml, /SecRule REQUEST_URI "@streq \/alpha"/);
  const parsed = parseWorkspace(yaml);
  assert.equal(parsed.docs.length, 1);
  assert.equal(parsed.docs[0].kind, "RuleSource");
  assert.equal(parsed.docs[0].name, "rule-1000001");
  assert.equal(parsed.docs[0].pieces.filter((piece) => piece.type === "rule").length, 1);
});

test("a downloaded rule includes the loaded RuleSet", () => {
  const yaml = injectYaml({
    name: "rule-1000002",
    rules: 'SecRule REQUEST_HEADERS:Accept-Encoding "@streq br" "id:1000002,phase:1,deny"',
    ruleset: {
      apiVersion: "waf.k8s.coraza.io/v1alpha1",
      name: "default-ruleset",
      namespace: "",
      annotations: {},
      sources: [{ name: "base-rules" }, { name: "request-942-application-attack-sqli" }],
      data: [{ name: "coreruleset-data" }],
    },
  });
  const parsed = parseWorkspace(yaml.replace(/^#.*\n/, ""));
  assert.equal(parsed.docs.map((doc) => doc.kind).join(","), "RuleSource,RuleSet");
  assert.equal(parsed.docs[0].name, "rule-1000002");
  assert.equal(parsed.docs[1].name, "default-ruleset");
  assert.deepEqual(parsed.docs[1].sources.map((item) => item.name), [
    "base-rules",
    "rule-1000002",
    "request-942-application-attack-sqli",
  ]);
  assert.deepEqual(parsed.docs[1].data.map((item) => item.name), ["coreruleset-data"]);
  const again = injectYaml({
    name: "base-rules",
    rules: "SecAction \"id:1,phase:1,pass\"",
    ruleset: parsed.docs[1],
  });
  const second = parseWorkspace(again.replace(/^#.*\n/, ""));
  assert.equal(second.docs[1].sources.filter((item) => item.name === "base-rules").length, 1);
});

test("deleting the last rule deletes the RuleSource instead of writing an empty spec", () => {
  const yaml = [
    "apiVersion: waf.k8s.coraza.io/v1alpha1",
    "kind: RuleSource",
    "metadata:",
    "  name: block-attack",
    "spec:",
    "  rules: |",
    "    SecRule ARGS \"@contains attack\" \"id:1001,phase:2,deny,status:403,msg:'Blocked'\"",
    "---",
    "apiVersion: waf.k8s.coraza.io/v1alpha1",
    "kind: RuleSet",
    "metadata:",
    "  name: learning-ruleset",
    "spec:",
    "  sources:",
    "    - name: base-rules",
    "    - name: block-attack",
    "",
  ].join("\n");
  const ws = parseWorkspace(yaml);
  const doc = ws.docs.find((item) => item.name === "block-attack");
  const piece = doc.pieces.find((item) => item.type === "rule");
  doc.pieces = doc.pieces.filter((item) => item.uid !== piece.uid);
  doc.dirty = true;
  assert.equal(sourceRulesBlank(doc), true);
  removeSource(ws, doc);
  const ruleset = ws.docs.find((item) => item.kind === "RuleSet");
  const edits = classifyClusterEdits([ruleset], [doc]);
  assert.deepEqual(edits.deleted.map((item) => `${item.kind}/${item.name}`), ["RuleSource/block-attack"]);
  assert.equal(edits.updated.length, 1);
  assert.equal(edits.updated[0].kind, "RuleSet");
  assert.deepEqual(edits.updated[0].spec.sources, [{ name: "base-rules" }]);
});

test("an empty rule spec is a delete, and one remaining rule is an update", () => {
  const empty = classifyClusterEdits([{ kind: "RuleSource", name: "block-attack", pieces: [{ type: "gap", text: "" }] }], []);
  assert.equal(empty.updated.length, 0);
  assert.equal(empty.deleted[0].deleted, true);
  const ruleset = classifyClusterEdits([{ kind: "RuleSet", name: "learning-ruleset", sources: [] }], []);
  assert.equal(ruleset.updated.length, 0);
  assert.equal(ruleset.deleted[0].name, "learning-ruleset");
  const yaml = [
    "apiVersion: waf.k8s.coraza.io/v1alpha1",
    "kind: RuleSource",
    "metadata:",
    "  name: header-limits",
    "spec:",
    "  rules: |",
    "    SecRule &REQUEST_HEADERS \"@gt 50\" \"id:10001,phase:1,deny,msg:'too many'\"",
    "",
    "    SecRule REQUEST_HEADERS:User-Agent \"@streq curl\" \"id:10002,phase:1,deny,msg:'curl'\"",
    "",
  ].join("\n");
  const ws = parseWorkspace(yaml);
  const doc = ws.docs[0];
  const gone = doc.pieces.find((item) => item.links?.[0]?.actions?.id === "10002");
  doc.pieces = doc.pieces.filter((item) => item.uid !== gone.uid);
  const edits = classifyClusterEdits([doc], []);
  assert.equal(edits.deleted.length, 0);
  assert.match(edits.updated[0].spec.rules, /id:10001/);
  assert.doesNotMatch(edits.updated[0].spec.rules, /id:10002/);
});

test("deleting a virtual patch source removes it from the rule set", () => {
  const patch = { id: "d1", kind: "RuleSource", name: "virtual-patch-brotli" };
  const ruleset = {
    id: "d3",
    kind: "RuleSet",
    name: "custom-ruleset",
    sources: [{ name: "virtual-patch-brotli" }, { name: "custom-rules" }],
    dirty: false,
  };
  const ws = { docs: [patch, { id: "d2", kind: "RuleSource", name: "custom-rules" }, ruleset] };
  removeSource(ws, patch);
  assert.equal(ws.docs.some((doc) => doc.name === "virtual-patch-brotli"), false);
  assert.deepEqual(ruleset.sources, [{ name: "custom-rules" }]);
  assert.equal(ruleset.dirty, true);
});

test("a bundled rule can become its own source or move into another", () => {
  const ws = parseWorkspace(headersYaml);
  const from = ws.docs.find((doc) => doc.name === "header-limits");
  const ruleset = ensureRuleSet(ws);
  const rule = from.pieces.find((piece) => piece.links?.[0]?.actions?.id === "10002");
  const created = extractPiece(ws, from, rule);
  assert.equal(created.name, "header-limits-10002");
  assert.equal(from.pieces.some((piece) => piece.links?.[0]?.actions?.id === "10001"), true);
  assert.equal(from.pieces.some((piece) => piece.links?.[0]?.actions?.id === "10002"), false);
  assert.equal(created.pieces.some((piece) => piece.links?.[0]?.actions?.id === "10002"), true);
  assert.deepEqual(ruleset.sources.map((item) => item.name), ["header-limits", "header-limits-10002"]);
  const again = parseWorkspace(serializeWorkspace(ws));
  const kept = again.docs.find((doc) => doc.name === "header-limits");
  const split = again.docs.find((doc) => doc.name === "header-limits-10002");
  assert.equal(kept.pieces.filter((piece) => piece.type === "rule").length, 1);
  assert.equal(split.pieces.find((piece) => piece.type === "rule").links[0].actions.id, "10002");

  const ws2 = parseWorkspace(headersYaml);
  const origin = ws2.docs.find((doc) => doc.name === "header-limits");
  const other = blankSource(ws2, "custom-rules");
  const first = origin.pieces.find((piece) => piece.links?.[0]?.actions?.id === "10001");
  movePiece(ws2, origin, first, other);
  assert.equal(other.pieces.some((piece) => piece.links?.[0]?.actions?.id === "10001"), true);
  assert.equal(origin.pieces.some((piece) => piece.links?.[0]?.actions?.id === "10002"), true);
  const second = origin.pieces.find((piece) => piece.links?.[0]?.actions?.id === "10002");
  movePiece(ws2, origin, second, other);
  assert.equal(ws2.docs.some((doc) => doc.name === "header-limits"), false);
  assert.equal(other.pieces.filter((piece) => piece.type === "rule").length, 2);
});

test("a Kubernetes List of quoted rules loads as sources", () => {
  const yaml = `apiVersion: v1
items:
  - apiVersion: waf.k8s.coraza.io/v1alpha1
    kind: RuleSource
    metadata:
      name: header-limits
    spec:
      rules: "SecRule &REQUEST_HEADERS \\"@gt 50\\" \\\\\\n    \\"id:10001,\\\\\\n    phase:1,\\\\\\n    deny\\"\\n"
  - apiVersion: waf.k8s.coraza.io/v1alpha1
    kind: RuleData
    metadata:
      name: phrases
    spec:
      files:
        demo.data: '# one

          two

          '
  - apiVersion: waf.k8s.coraza.io/v1alpha1
    kind: RuleSet
    metadata:
      name: default-ruleset
    spec:
      sources:
        - name: header-limits
      data:
        - name: phrases
kind: List
`;
  const ws = parseWorkspace(yaml);
  assert.deepEqual(ws.docs.map((doc) => doc.kind), ["RuleSource", "RuleData", "RuleSet"]);
  const rule = ws.docs[0].pieces.find((piece) => piece.type === "rule");
  assert.equal(rule.links[0].actions.id, "10001");
  assert.match(rule.text, /SecRule &REQUEST_HEADERS "@gt 50"/);
  assert.equal(ws.docs[1].files[0].name, "demo.data");
  assert.match(ws.docs[1].files[0].text, /# one\ntwo/);
  assert.deepEqual(ws.docs[2].sources.map((item) => item.name), ["header-limits"]);
  assert.equal(serializeWorkspace(ws), yaml);
});

test("a kubectl list with items at the left margin loads", () => {
  const yaml = `apiVersion: v1
items:
- apiVersion: waf.k8s.coraza.io/v1alpha1
  kind: RuleSource
  metadata:
    name: header-limits
  spec:
    rules: |
      SecRule &REQUEST_HEADERS "@gt 50" \\
          "id:10001,\\
          phase:1,\\
          deny"
- apiVersion: waf.k8s.coraza.io/v1alpha1
  kind: RuleSet
  metadata:
    name: default-ruleset
  spec:
    sources:
      - name: header-limits
kind: List
`;
  const ws = parseWorkspace(yaml);
  assert.deepEqual(ws.docs.map((doc) => `${doc.kind}:${doc.name}`), ["RuleSource:header-limits", "RuleSet:default-ruleset"]);
  const rule = ws.docs[0].pieces.find((piece) => piece.type === "rule");
  assert.equal(rule.links[0].actions.id, "10001");
  assert.match(rule.text, /@gt 50/);
  assert.deepEqual(ws.docs[1].sources.map((item) => item.name), ["header-limits"]);
});
