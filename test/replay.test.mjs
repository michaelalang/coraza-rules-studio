import assert from "node:assert/strict";
import test from "node:test";
import { blankRow, linksFromBuilder } from "../js/builder.js";
import { compileSecLang, replayRequest, replaySummary } from "../js/replay.js";

function form(rows, extra = {}) {
  return { message: "", outcome: "deny", status: "403", ruleId: "1000001", version: "custom/xxx", rows, ...extra };
}

test("a compiled header rule matches the sample and ignores a different value", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), name: "User-Agent", value: "curl" }]), "1000001");
  const compiled = compileSecLang(built.text);
  assert.equal(compiled.ok, true);
  assert.equal(compiled.links[0].actions.ver, "custom/xxx");
  const hit = replaySummary(compiled, replayRequest(compiled.links, {
    method: "GET",
    path: "/",
    query: "",
    client: "",
    body: "",
    headers: [{ name: "User-Agent", value: "curl" }],
  }));
  assert.equal(hit.title, "Would block with HTTP 403");
  const miss = replaySummary(compiled, replayRequest(compiled.links, {
    method: "GET",
    path: "/",
    headers: [{ name: "User-Agent", value: "browser" }],
  }));
  assert.equal(miss.title, "Would not match");
});

test("SQL detection compiles but the sample check does not decide it", () => {
  const built = linksFromBuilder(form([{ ...blankRow(), place: "parameter", name: "id", compare: "sqli", value: "" }]), "1000002");
  const compiled = compileSecLang(built.text);
  assert.equal(compiled.ok, true);
  const result = replaySummary(compiled, replayRequest(compiled.links, {
    method: "POST",
    path: "/",
    query: "id=1",
    headers: [],
  }));
  assert.equal(result.title, "Compiled, match not decided");
  assert.match(result.detail, /detectSQLi/);
});
