import assert from "node:assert/strict";
import test from "node:test";
import { alignRulePhase, blankRow, builderFromLinks, builderSentence, linksFromBuilder, phaseCopy, phasePlan, resolvePhase } from "../js/builder.js";
import { splitVarTokens } from "../js/seclang.js";

function form(rows, extra = {}) {
  return {
    message: "",
    outcome: "deny",
    status: "403",
    ruleId: "1000001",
    rows,
    ...extra,
  };
}

test("a named header equals a value", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), name: "User-Agent", value: "curl" }]), "1000001");
  assert.equal(built.ok, true);
  assert.equal(built.phase, "1");
  assert.equal(built.links.length, 1);
  const link = built.links[0];
  assert.equal(link.variablesRaw, "REQUEST_HEADERS:User-Agent");
  assert.equal(link.operator.name, "streq");
  assert.equal(link.operator.arg, "curl");
  assert.equal(link.actions.disruptive, "deny");
  assert.equal(link.actions.status, "403");
  assert.match(builderSentence(form([{ ...blankRow(), name: "User-Agent", value: "curl" }])), /User-Agent header equals curl/);
  const back = builderFromLinks(built.links);
  assert.equal(back.rows[0].place, "header");
  assert.equal(back.rows[0].scope, "named");
  assert.equal(back.rows[0].name, "User-Agent");
  assert.equal(back.rows[0].compare, "equals");
  assert.equal(back.rows[0].value, "curl");
  assert.equal(back.outcome, "deny");
});

test("several conditions become one chain and keep each place", () => {
  const built = linksFromBuilder(form([
    { place: "parameter", scope: "named", name: "id", compare: "contains", value: "1' OR '1" },
    { place: "path", scope: "named", name: "", compare: "starts", value: "/admin" },
    { place: "method", scope: "named", name: "", compare: "equals", value: "post" },
  ]), "1000002");
  assert.equal(built.ok, true);
  assert.equal(built.phase, "2");
  assert.equal(built.links.length, 3);
  assert.equal(built.links[0].variablesRaw, "ARGS:id");
  assert.equal(built.links[0].operator.name, "contains");
  assert.equal(built.links[0].operator.arg, "1' OR '1");
  assert.equal(built.links[0].actions.disruptive, "deny");
  assert.equal(built.links[1].variablesRaw, "REQUEST_FILENAME");
  assert.equal(built.links[1].operator.name, "beginsWith");
  assert.equal(built.links[1].actions.id, "");
  assert.equal(built.links[2].operator.arg, "POST");
  const back = builderFromLinks(built.links);
  assert.deepEqual(back.rows.map((row) => [row.place, row.name, row.compare, row.value]), [
    ["parameter", "id", "contains", "1' OR '1"],
    ["path", "", "starts", "/admin"],
    ["method", "", "equals", "POST"],
  ]);
});

test("any cookie, a client address, a missing header, and a long value", () => {
  const cookie = linksFromBuilder(form([{ place: "cookie", scope: "any", name: "", compare: "sqli", value: "" }]), "1000003");
  assert.equal(cookie.links[0].variablesRaw, "REQUEST_COOKIES");
  assert.equal(cookie.links[0].operator.name, "detectSQLi");
  assert.equal(builderFromLinks(cookie.links).rows[0].compare, "sqli");

  const client = linksFromBuilder(form([{ place: "client", scope: "named", name: "", compare: "equals", value: "203.0.113.10" }], { outcome: "log" }), "1000004");
  assert.equal(client.links[0].operator.name, "ipMatch");
  assert.equal(client.links[0].actions.disruptive, "pass");
  assert.equal(builderFromLinks(client.links).outcome, "log");

  const missing = linksFromBuilder(form([{ place: "header", scope: "named", name: "X-Request-Id", compare: "missing", value: "" }]), "1000005");
  assert.equal(missing.links[0].variablesRaw, "&REQUEST_HEADERS:X-Request-Id");
  assert.equal(missing.links[0].operator.name, "eq");
  assert.deepEqual(splitVarTokens(missing.links[0].variablesRaw), ["&REQUEST_HEADERS:X-Request-Id"]);
  assert.equal(builderFromLinks(missing.links).rows[0].compare, "missing");

  const longer = linksFromBuilder(form([{ place: "header", scope: "any", name: "", compare: "longer", value: "8192" }], { outcome: "score", status: "" }), "1000006");
  assert.equal(longer.phase, "1");
  assert.equal(longer.links[0].operator.name, "gt");
  assert.deepEqual(longer.links[0].actions.transforms, ["none", "length"]);
  assert.equal(longer.links[0].actions.disruptive, "block");
  assert.equal(builderFromLinks(longer.links).rows[0].compare, "longer");
});

test("several header names share one match", () => {
  const built = linksFromBuilder(form([{
    ...blankRow(),
    names: ["Content-Encoding", "Accept-Encoding"],
    compare: "equals",
    value: "gzip",
  }]), "1000008");
  assert.equal(built.ok, true);
  assert.equal(built.links.length, 1);
  assert.equal(built.links[0].variablesRaw, "REQUEST_HEADERS:Content-Encoding|REQUEST_HEADERS:Accept-Encoding");
  assert.equal(built.links[0].operator.name, "streq");
  assert.equal(built.links[0].operator.arg, "gzip");
  assert.match(builderSentence(form([{ ...blankRow(), names: ["Content-Encoding", "Accept-Encoding"], value: "gzip" }])), /Content-Encoding or Accept-Encoding header equals gzip/);
  const back = builderFromLinks(built.links);
  assert.deepEqual(back.rows[0].names, ["Content-Encoding", "Accept-Encoding"]);
  assert.equal(back.rows[0].name, "Content-Encoding");
  assert.equal(back.rows[0].value, "gzip");
});

test("a header name cannot include the value", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), name: "User Agent", value: "curl" }]), "1000007");
  assert.equal(built.ok, false);
  assert.match(built.error, /name/);
});

test("an added tag is kept and is not replaced by tag custom", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), name: "User-Agent", value: "curl" }], { tags: ["custom", "CVE"], version: "custom/xxx" }), "1000010");
  assert.equal(built.ok, true);
  assert.deepEqual(built.links[0].actions.tags, ["custom", "CVE"]);
  assert.equal(built.links[0].actions.ver, "custom/xxx");
  assert.match(built.text, /tag:'CVE'/);
  assert.match(built.text, /ver:'custom\/xxx'/);
  const back = builderFromLinks(built.links);
  assert.deepEqual(back.tags, ["custom", "CVE"]);
  assert.equal(back.version, "custom/xxx");
  const again = linksFromBuilder(back, back.ruleId);
  assert.deepEqual(again.links[0].actions.tags, ["custom", "CVE"]);
  back.tags = ["CVE"];
  const only = linksFromBuilder(back, back.ruleId);
  assert.deepEqual(only.links[0].actions.tags, ["CVE"]);
  assert.doesNotMatch(only.text, /tag:'custom'/);
  const pending = linksFromBuilder(form([{ ...blankRow(), name: "User-Agent", value: "curl" }], { pendingTag: "CVE" }), "1000011");
  assert.deepEqual(pending.links[0].actions.tags, ["custom", "CVE"]);
  assert.equal(pending.links[0].actions.ver, "custom/1");
});

test("a version of custom/xxx is kept through the full editor round trip", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), name: "User-Agent", value: "curl" }], { version: "custom/xxx" }), "1000009");
  assert.equal(built.ok, true);
  assert.equal(built.links[0].actions.ver, "custom/xxx");
  assert.match(built.text, /ver:'custom\/xxx'/);
  const back = builderFromLinks(built.links);
  assert.equal(back.version, "custom/xxx");
  const again = linksFromBuilder(back, back.ruleId);
  assert.equal(again.ok, true);
  assert.equal(again.links[0].actions.ver, "custom/xxx");
  back.version = "CVE-2026-111497";
  const cve = linksFromBuilder(back, back.ruleId);
  assert.equal(cve.links[0].actions.ver, "CVE-2026-111497");
});

test("a response body match runs in phase 4 and keeps the pattern", () => {
  const pattern = String.raw`\b(?:\d{4}[ -]?){3}\d{4}\b`;
  const built = linksFromBuilder(form([
    { place: "path", scope: "named", name: "", compare: "equals", value: "/account.html" },
    { place: "parameter", scope: "named", name: "view", compare: "equals", value: "virtual_card" },
    { place: "response-body", scope: "named", name: "", compare: "pattern", value: pattern },
  ]), "1000006");
  assert.equal(built.ok, true);
  assert.equal(built.phase, "4");
  assert.equal(built.links[0].actions.phase, "4");
  assert.equal(built.links[0].variablesRaw, "REQUEST_FILENAME");
  assert.equal(built.links[1].variablesRaw, "ARGS:view");
  assert.equal(built.links[1].operator.arg, "virtual_card");
  assert.equal(built.links[2].variablesRaw, "RESPONSE_BODY");
  assert.equal(built.links[2].operator.name, "rx");
  assert.equal(built.links[2].operator.arg, pattern);
  assert.deepEqual(built.links[2].actions.transforms, ["none", "urlDecodeUni"]);
  assert.match(built.text, /phase:4/);
  assert.doesNotMatch(built.text, /phase:2/);
  assert.match(phaseCopy(form([
    { place: "path", scope: "named", name: "", compare: "equals", value: "/account.html" },
    { place: "response-body", scope: "named", name: "", compare: "pattern", value: pattern },
  ]).rows), /response body/);
  const back = builderFromLinks(built.links);
  assert.equal(back.rows[2].place, "response-body");
  assert.equal(back.rows[2].compare, "pattern");
  assert.equal(back.rows[2].value, pattern);
  const again = linksFromBuilder(back, back.ruleId);
  assert.equal(again.links[2].operator.arg, pattern);
});

test("a response header match runs when the response headers are ready", () => {
  const built = linksFromBuilder(form([{ place: "response-header", scope: "named", name: "Content-Type", compare: "equals", value: "text/html" }]), "1000012");
  assert.equal(built.ok, true);
  assert.equal(built.phase, "3");
  assert.equal(built.links[0].variablesRaw, "RESPONSE_HEADERS:Content-Type");
  assert.equal(built.links[0].operator.arg, "text/html");
});

test("phase follows every target, and a later choice is kept only while it still fits", () => {
  const header = [{ variablesRaw: "REQUEST_HEADERS:Host", actions: { phase: "2" } }];
  assert.equal(alignRulePhase(header), "1");
  header[0].actions.phase = "3";
  assert.equal(alignRulePhase(header, { picked: true }), "3");

  const parameter = [{ variablesRaw: "ARGS:view", actions: { phase: "1" } }];
  assert.equal(alignRulePhase(parameter), "2");

  const responseHeader = phasePlan(["RESPONSE_HEADERS:Content-Type"]);
  assert.equal(responseHeader.required, "3");
  assert.deepEqual(responseHeader.applicable, ["3", "4"]);
  assert.equal(responseHeader.needsChoice, true);
  assert.match(responseHeader.options.find((option) => option.id === "1").note, /Response headers/);
  assert.match(responseHeader.options.find((option) => option.id === "3").detail, /response status and headers/);

  const mixed = phasePlan(["REQUEST_FILENAME", "ARGS:view"]);
  assert.equal(mixed.required, "2");
  assert.deepEqual(mixed.applicable, ["2", "3", "4"]);
  assert.equal(resolvePhase(["REQUEST_FILENAME", "ARGS:view"], "4", "2").phase, "4");
  assert.equal(resolvePhase(["REQUEST_FILENAME", "ARGS:view"], "4", "1").phase, "2");

  const body = phasePlan(["REQUEST_FILENAME", "RESPONSE_BODY"]);
  assert.deepEqual(body.applicable, ["4"]);
  assert.equal(body.needsChoice, false);
  assert.match(body.options.find((option) => option.id === "2").note, /response body/);
  const links = [
    { variablesRaw: "REQUEST_FILENAME", actions: { phase: "2" } },
    { variablesRaw: "RESPONSE_BODY", actions: { phase: "" } },
  ];
  assert.equal(alignRulePhase(links), "4");
  links[0].actions.phase = "5";
  assert.equal(alignRulePhase(links, { picked: true }), "4");
  links[0].actions.phase = "5";
  links[0].actions.disruptive = "pass";
  assert.equal(alignRulePhase(links, { picked: true, blocking: false }), "5");

  const chosen = linksFromBuilder(form([{ ...blankRow(), name: "Host", value: "example.com" }], { phase: "3", phaseFor: "1" }), "1000013");
  assert.equal(chosen.phase, "3");
  const back = builderFromLinks(chosen.links);
  assert.equal(back.phase, "3");
  assert.equal(back.phaseFor, "1");
  assert.equal(linksFromBuilder(back, back.ruleId).phase, "3");
  const moved = linksFromBuilder({ ...back, rows: [...back.rows, { place: "response-body", scope: "named", name: "", compare: "equals", value: "secret" }] }, back.ruleId);
  assert.equal(moved.phase, "4");
});
