import assert from "node:assert/strict";
import test from "node:test";
import { linksFromBuilder } from "../js/builder.js";
import { requestFromCurl } from "../js/curl.js";

const copied = `curl --url 'https://fleeca-bank.apps.south.example.com/account.html?view=virtual_card' \\
  -H 'accept: */*' \\
  -H 'accept-language: en' \\
  -H 'cache-control: no-cache' \\
  -b 'ajs_anonymous_id=6d317e0e-caa3-41e6-b0ad-3c40fff05a6e; ajs_user_id=5a5707dcf2018f5f343ba176456e03ee1654c467; analytics_session_id=1797007974111; analytics_session_id.last_access=1797007979072' \\
  -H 'pragma: no-cache' \\
  -H 'priority: u=1, i' \\
  -H 'referer: https://fleeca-bank.apps.south.example.com/account.html' \\
  -H 'sec-ch-ua: "Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"' \\
  -H 'sec-ch-ua-mobile: ?0' \\
  -H 'sec-ch-ua-platform: "Linux"' \\
  -H 'sec-fetch-dest: empty' \\
  -H 'sec-fetch-mode: cors' \\
  -H 'sec-fetch-site: same-origin' \\
  -H 'user-agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'`;

test("a copied browser request becomes a blocking rule for that call", () => {
  const parsed = requestFromCurl(copied);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.message, "Block GET /account.html");
  const places = parsed.rows.map((row) => [row.place, row.name, row.value]);
  assert.deepEqual(places[0], ["method", "", "GET"]);
  assert.deepEqual(places[1], ["path", "", "/account.html"]);
  assert.deepEqual(places[2], ["header", "Host", "fleeca-bank.apps.south.example.com"]);
  assert.deepEqual(places[3], ["query-parameter", "view", "virtual_card"]);
  assert.deepEqual(places[4], ["cookie", "ajs_anonymous_id", "6d317e0e-caa3-41e6-b0ad-3c40fff05a6e"]);
  assert.equal(places.some((row) => row[1] === "analytics_session_id.last_access" && row[2] === "1797007979072"), true);
  assert.deepEqual(places.find((row) => row[1] === "referer"), ["header", "referer", "https://fleeca-bank.apps.south.example.com/account.html"]);
  assert.equal(places.some((row) => row[1].toLowerCase() === "user-agent"), false);
  assert.equal(places.some((row) => row[1].toLowerCase() === "accept-language"), false);
  assert.equal(places.some((row) => String(row[2]).includes("Chrome")), false);
  const built = linksFromBuilder({
    message: parsed.message,
    outcome: "deny",
    status: "403",
    ruleId: "1000006",
    rows: parsed.rows,
  }, "1000006");
  assert.equal(built.ok, true);
  assert.equal(built.phase, "1");
  assert.equal(built.links[0].actions.phase, "1");
  assert.equal(built.links[0].actions.disruptive, "deny");
  assert.equal(built.links.find((link) => link.variablesRaw === "ARGS_GET:view").operator.arg, "virtual_card");
  assert.equal(built.links.find((link) => link.variablesRaw === "REQUEST_HEADERS:referer").operator.arg, "https://fleeca-bank.apps.south.example.com/account.html");
});

test("a custom header value is copied as written", () => {
  const parsed = requestFromCurl("curl 'https://example.com/pay' -H 'X-Request-Id: AbC' -X post --data 'name=Ada'");
  assert.equal(parsed.ok, true);
  assert.equal(parsed.rows.find((row) => row.place === "method").value, "POST");
  assert.equal(parsed.rows.find((row) => row.name === "X-Request-Id").value, "AbC");
  assert.deepEqual(parsed.rows.find((row) => row.place === "body-parameter"), {
    place: "body-parameter",
    scope: "named",
    name: "name",
    names: ["name"],
    compare: "equals",
    value: "Ada",
  });
  const built = linksFromBuilder({ message: parsed.message, outcome: "deny", status: "403", ruleId: "1000007", rows: parsed.rows }, "1000007");
  assert.equal(built.phase, "2");
});
