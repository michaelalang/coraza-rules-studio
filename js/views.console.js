import { bundleMode, bundleModeSummary } from "./bundle.js";
import { BUILDER_EXAMPLES, COMPARES, PLACES, builderPhasePlan, builderPreview, builderSentence, compareById, linksFromBuilder, phasePlan, placeById, valuePlaceholder } from "./builder.js";
import { CONFIG_TITLES, OPERATORS, OUTCOMES, RECIPES, SCORE_PRESETS, TARGETS, TRANSFORMS, isBaseConfiguration, isStudioRule, operatorChoices, phaseChoices, sourceMeta } from "./catalog.js";
import { engineActionText } from "./cluster.js";
import { fileSourceOrder, findDoc, findPiece, mergeFileYaml, parseWorkspace } from "./cr.js";
import { engineEnforcement } from "./learning.js";
import { FIELD_KINDS, VALUE_COMPARES, fieldJoiner, incidentPreview, incidentSentence, patchStyle } from "./incident.js";
import { wafControlsHtml } from "./overview.js";
import { paranoiaLevel } from "./paranoia.js";
import { serializeLinks, splitVarTokens } from "./seclang.js";
import { omitConfiguredSettings, settingsContext, settingsPageHtml, settingSpec, withoutSettings } from "./settings.js";
import {
  countLabel,
  countRoles,
  defaultFilter,
  navCount,
  describeScores,
  pillsFor,
  sectionsFor,
  sentenceFor,
  severityInfo,
  titleFor,
  workspaceInsights,
} from "./summary.js";

const TONE = { bad: "pf-m-red", warn: "pf-m-orange", ok: "pf-m-green", score: "pf-m-blue" };

export function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function resourceWorkability(state, doc) {
  const map = state?.clusterReadiness;
  if (!map || !doc?.kind || !doc?.name) return null;
  if (doc.kind !== "RuleSource" && doc.kind !== "RuleData" && doc.kind !== "RuleSet") return null;
  return map[`${doc.kind}/${doc.name}`] || null;
}

function failedKindIcon(state, kind) {
  const failed = (state.ws?.docs || []).filter((doc) => doc.kind === kind).flatMap((doc) => {
    const mark = resourceWorkability(state, doc);
    if (!mark || mark.ready) return [];
    return [`${doc.name}: ${mark.message}`];
  });
  if (!failed.length) return "";
  return statusIcon({ ready: false, message: failed.join("\n") });
}

function statusIcon(readiness) {
  if (!readiness) return "";
  if (readiness.ready) {
    return `<span class="studio-status studio-status--ready" title="Ready" role="img" aria-label="Ready"><i class="fas fa-check-circle" aria-hidden="true"></i></span>`;
  }
  const message = readiness.message || "The operator has not marked this resource ready.";
  return `<span class="studio-status studio-status--failed" title="${esc(message)}" role="img" aria-label="${esc(message)}"><i class="fas fa-times-circle" aria-hidden="true"></i></span>`;
}

function statusIconFor(state, doc) {
  return statusIcon(resourceWorkability(state, doc));
}

function button(mod, attrs, text) {
  return `<button class="pf-v6-c-button ${mod}" type="button" ${attrs}>${text}</button>`;
}

function formControl(inner, modifier = "") {
  return `<span class="pf-v6-c-form-control${modifier ? ` ${modifier}` : ""}">${inner}</span>`;
}

function input(attrs, modifier = "") {
  return formControl(`<input ${attrs} />`, modifier);
}

function select(attrs, options) {
  return formControl(`<select ${attrs}>${options}</select>`);
}

function area(attrs, value) {
  return formControl(`<textarea ${attrs}>${value}</textarea>`, "pf-m-textarea");
}

function formGroup(label, control, extra = "") {
  return `<div class="pf-v6-c-form__group ${extra}"><div class="pf-v6-c-form__group-label"><label class="pf-v6-c-form__label"><span class="pf-v6-c-form__label-text">${label}</span></label></div><div class="pf-v6-c-form__group-control">${control}</div></div>`;
}

function check(attrs, label) {
  return `<label class="pf-v6-c-check"><input class="pf-v6-c-check__input" type="checkbox" ${attrs} /><span class="pf-v6-c-check__label">${label}</span></label>`;
}

function hint(html) {
  return `<div class="pf-v6-c-helper-text"><div class="pf-v6-c-helper-text__item"><span class="pf-v6-c-helper-text__item-text">${html}</span></div></div>`;
}

function errorLine(id, message) {
  return `<p class="pf-v6-c-helper-text pf-m-error" id="${id}" ${message ? "" : "hidden"}>${esc(message || "")}</p>`;
}

function block(title, body) {
  return `<section class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-title pf-m-lg">${title}</h2></div><div class="pf-v6-c-card__body studio-stack">${body}</div></section>`;
}

function pageHead(kicker, title, lede = "", extra = "") {
  return `<header class="studio-stack">${kicker ? `<p class="studio-kicker">${kicker}</p>` : ""}<h1 class="pf-v6-c-title pf-m-2xl">${title}</h1>${lede ? `<p class="studio-lede">${lede}</p>` : ""}${extra}</header>`;
}

function chip(text, tone = "") {
  return `<span class="pf-v6-c-label pf-m-outline pf-m-compact ${TONE[tone] || "pf-m-grey"}"><span class="pf-v6-c-label__content"><span class="pf-v6-c-label__text">${esc(text)}</span></span></span>`;
}

function chipButton(attrs, text) {
  return `<button class="pf-v6-c-label pf-m-outline pf-m-compact pf-m-grey" type="button" ${attrs}><span class="pf-v6-c-label__content"><span class="pf-v6-c-label__text">${esc(text)}</span></span></button>`;
}

function tagEditor(tags, inputId, removeAction, addAction, draft = "") {
  const chips = (tags || []).map((tag, index) => chipButton(`data-action="${removeAction}" data-index="${index}"`, `${tag} ×`)).join("");
  return `${chips ? `<div class="pf-v6-l-flex pf-m-space-items-sm">${chips}</div>` : ""}${formGroup("Add a tag", `<div class="studio-name-line">${input(`id="${inputId}" value="${esc(draft)}" placeholder="CVE-2026-111497" autocomplete="off" spellcheck="false"`)}${button("pf-m-secondary", `data-action="${addAction}"`, "Add")}</div>`)}`;
}

function builderTags(form) {
  if (Array.isArray(form.tags)) return form.tags;
  const built = linksFromBuilder({ ...form, pendingTag: "" }, form.ruleId || "1000001");
  if (built.ok) return built.links[0].actions.tags || [];
  return ["custom"];
}

function choiceGrid(items) {
  return `<div class="pf-v6-l-grid pf-m-gutter pf-m-all-12-col-on-sm pf-m-all-6-col-on-md pf-m-all-4-col-on-lg">${items.join("")}</div>`;
}

function choice(on, attrs, label, detail) {
  return `<div class="pf-v6-l-grid__item"><button class="pf-v6-c-card pf-m-selectable studio-card${on ? " pf-m-selected" : ""}" type="button" ${attrs}><div class="pf-v6-c-card__body"><strong>${label}</strong><p>${detail}</p></div></button></div>`;
}

function codeBlock(title, actions, body) {
  return `<div class="pf-v6-c-code-block studio-preview-wrap"><div class="pf-v6-c-code-block__header"><span>${title}</span>${actions ? `<div class="pf-v6-c-code-block__actions">${actions}</div>` : ""}</div><div class="pf-v6-c-code-block__content">${body}</div></div>`;
}

function navButton(current, attrs, title, count, dirty, off = false, tip = "") {
  const mark = off ? `<span class="pf-v6-c-label pf-m-orange pf-m-compact" title="Not in the rule set"><span class="pf-v6-c-label__content"><span class="pf-v6-c-label__text">Off</span></span></span>` : "";
  return `<li class="pf-v6-c-nav__item${off ? " studio-out" : ""}"><button class="pf-v6-c-nav__link${current ? " pf-m-current" : ""}" type="button" ${attrs}${tip ? ` title="${esc(tip)}"` : ""}${current ? ` aria-current="page"` : ""}><span class="pf-v6-c-nav__link-text">${title}${dirty ? `<i class="studio-dirty"></i>` : ""}</span>${mark}${count == null ? "" : `<span class="pf-v6-c-badge pf-m-read">${count}</span>`}</button></li>`;
}

function ruleSetDoc(state) {
  const docs = state?.ws?.docs || [];
  const wanted = state?.clusterEngine?.ruleset || "";
  if (wanted) return docs.find((doc) => doc.kind === "RuleSet" && doc.name === wanted) || null;
  if (state?.clusterEngines?.length) return null;
  return docs.find((doc) => doc.kind === "RuleSet") || null;
}

function ruleSetNames(state) {
  const ruleset = ruleSetDoc(state);
  if (!ruleset) return null;
  return new Set((ruleset.sources || []).map((item) => item.name));
}

function engineMark(state, engine) {
  const ruleset = (state.ws?.docs || []).find((doc) => doc.kind === "RuleSet" && doc.name === engine.ruleset);
  const rulesetMark = ruleset ? resourceWorkability(state, ruleset) : null;
  const failed = [];
  if (engine.readiness && !engine.readiness.ready) failed.push(engine.readiness.message || "This engine is not ready.");
  if (rulesetMark && !rulesetMark.ready) failed.push(rulesetMark.message || "This rule set is not ready.");
  if (failed.length) return statusIcon({ ready: false, message: failed.join("\n") });
  if ((engine.readiness && engine.readiness.ready) || (rulesetMark && rulesetMark.ready)) return statusIcon({ ready: true, message: "" });
  return "";
}

function enginePlace(engine) {
  const gateway = engine.targetName ? `${engine.targetType || "Gateway"} ${engine.targetName}` : "No gateway";
  const ruleset = engine.ruleset || "No rule set";
  return { gateway, ruleset };
}

function groupOpen(state, key, fallback) {
  const map = state?.folded;
  if (map && Object.prototype.hasOwnProperty.call(map, key)) return map[key] !== true;
  return fallback;
}

function folder(state, key, fallback, summary, body, extra = "") {
  const open = groupOpen(state, key, fallback);
  return `<details class="studio-fold${extra ? ` ${extra}` : ""}" data-fold="${esc(key)}"${open ? " open" : ""}><summary>${summary}</summary><div class="studio-fold__body">${body}</div></details>`;
}

function navBlock(label, body, tone = "") {
  return `<section class="studio-nav-block${tone ? ` studio-nav-block--${tone}` : ""}" aria-label="${esc(label)}"><p class="studio-nav-block__label">${esc(label)}</p>${body}</section>`;
}

function referenceNav(state) {
  const dataDocs = (state.ws?.docs || []).filter((doc) => doc.kind === "RuleData");
  const currentId = state.view.name === "data" ? (state.view.docId || dataDocs[0]?.id || "") : "";
  const items = dataDocs.map((doc) => navButton(currentId === doc.id, `data-nav="data" data-id="${esc(doc.id)}"`, `${dataDocs.length > 1 ? esc(doc.name) : "Phrase lists"}${statusIconFor(state, doc)}`, doc.files.length, doc.dirty)).join("");
  const adding = state.view.name === "data-create";
  const add = `<li class="pf-v6-c-nav__item"><button class="pf-v6-c-nav__link${adding ? " pf-m-current" : ""}" type="button" data-action="create-data"${adding ? ` aria-current="page"` : ""}><span class="pf-v6-c-nav__link-text">Add phrase list</span></button></li>`;
  return `${items}${add}`;
}

function sourcesInOrder(state, names) {
  const docs = (state.ws?.docs || []).filter((doc) => doc.kind === "RuleSource");
  const byName = new Map(docs.map((doc) => [doc.name, doc]));
  const ordered = [];
  for (const name of names || []) {
    const doc = byName.get(name);
    if (doc) ordered.push(doc);
  }
  return ordered;
}

const PURPOSE_ORDER = ["Engine configuration", "Setup", "Protocol", "Attacks", "Decisions", "Responses", "Your rules"];

function configurationRank(doc) {
  const name = doc.name || "";
  if (name === "base-rules") return 0;
  if (name.startsWith("base-rules-") || directiveMode([doc])) return 1;
  if (name === "request-901-initialization" || name.startsWith("request-901-initialization-")) return 2;
  if (name === "request-905-common-exceptions" || name.startsWith("request-905-common-exceptions-")) return 3;
  return 4;
}

function chapterOf(doc) {
  if (isBaseConfiguration(doc.name, doc)) return "Engine configuration";
  const chapter = sourceMeta(doc.name).chapter;
  if (chapter === "Data" || chapter === "Assembly") return "Your rules";
  return chapter;
}

function groupByPurpose(docs) {
  const groups = new Map();
  for (const doc of docs) {
    const chapter = chapterOf(doc);
    if (!groups.has(chapter)) groups.set(chapter, []);
    groups.get(chapter).push(doc);
  }
  const base = groups.get("Engine configuration");
  if (base) {
    base.sort((a, b) => configurationRank(a) - configurationRank(b));
  }
  const ordered = new Map();
  for (const chapter of PURPOSE_ORDER) {
    if (groups.has(chapter)) ordered.set(chapter, groups.get(chapter));
  }
  for (const [chapter, group] of groups) {
    if (!ordered.has(chapter)) ordered.set(chapter, group);
  }
  return ordered;
}

function engineModeIcon(mode) {
  const value = String(mode || "").trim().replace(/^["']|["']$/g, "");
  if (value === "On") return `<span class="studio-engine-state studio-engine-state--on" title="Enforcing" role="img" aria-label="Enforcing"><i class="fas fa-shield-alt" aria-hidden="true"></i></span>`;
  if (value === "DetectionOnly") return `<span class="studio-engine-state studio-engine-state--watch" title="Detection only" role="img" aria-label="Detection only"><i class="fas fa-eye" aria-hidden="true"></i></span>`;
  if (value === "Off") return `<span class="studio-engine-state studio-engine-state--off" title="Off" role="img" aria-label="Off"><i class="fas fa-power-off" aria-hidden="true"></i></span>`;
  return "";
}

function directiveMode(docs) {
  let mode = "";
  for (const doc of docs || []) {
    for (const piece of doc.pieces || []) {
      const link = piece.links?.[0];
      if (piece.type === "rule" && link?.kind === "config" && link.directive === "SecRuleEngine") {
        mode = link.argsRaw;
      }
    }
  }
  return mode;
}

function rulesetForEngine(state, engineName) {
  if (engineName) {
    const engine = (state.clusterEngines || []).find((item) => item.name === engineName);
    if (!engine?.ruleset) return null;
    return (state.ws?.docs || []).find((doc) => doc.kind === "RuleSet" && doc.name === engine.ruleset) || null;
  }
  return ruleSetDoc(state);
}

function activeMode(state, engineName, docs) {
  const ruleset = rulesetForEngine(state, engineName);
  if (ruleset) {
    const mode = engineEnforcement(state.ws, ruleset).mode;
    if (mode && mode !== "unset") return mode;
  }
  return directiveMode(docs);
}

function engineTrouble(state, engine) {
  const notes = [];
  if (engine.readiness && !engine.readiness.ready) notes.push(engine.readiness.message || "This engine is not ready.");
  const ruleset = (state.ws?.docs || []).find((doc) => doc.kind === "RuleSet" && doc.name === engine.ruleset);
  const mark = ruleset ? resourceWorkability(state, ruleset) : null;
  if (mark && !mark.ready) notes.push(mark.message || "This rule set is not ready.");
  return notes.join(" ");
}

export function engineBarHtml(state) {
  const engines = state.clusterEngines || [];
  if (!engines.length) return "";
  const currentName = state.clusterEngine?.name || engines[0].name;
  const current = engines.find((engine) => engine.name === currentName) || engines[0];
  const place = enginePlace(current);
  const summary = `<p class="studio-engine-bar__label">Working on ${esc(current.name)}</p><p class="studio-engine-bar__current">${engineModeIcon(activeMode(state, current.name, []))}${engineMark(state, current)} ${esc(place.gateway)} · rule set ${esc(place.ruleset)}</p>`;
  if (engines.length === 1) return summary;
  const options = engines.map((engine) => {
    const itemPlace = enginePlace(engine);
    const trouble = engineTrouble(state, engine);
    const text = `${engine.name} · ${itemPlace.gateway} · ${itemPlace.ruleset}${trouble ? ` · ${trouble}` : ""}`;
    return `<option value="${esc(engine.name)}"${engine.name === current.name ? " selected" : ""}${trouble ? ` title="${esc(trouble)}"` : ""}>${esc(text)}</option>`;
  }).join("");
  return `${summary}<label class="studio-engine-pick"><span class="studio-engine-pick__label">Engine</span><span class="pf-v6-c-form-control"><select data-action="select-engine" aria-label="Choose the engine you are working on">${options}</select></span></label>`;
}

function runsChip(names, sourceName) {
  if (!names) return "";
  return names.has(sourceName) ? chip("Runs", "ok") : chip("Does not run", "warn");
}

function ruleCount(doc) {
  return (doc?.pieces || []).filter((piece) => piece.type === "rule" && piece.links?.[0]?.kind !== "config").length;
}

function rulePlace(doc, piece) {
  const rules = (doc?.pieces || []).filter((item) => item.type === "rule" && item.links?.[0]?.kind !== "config");
  const index = rules.findIndex((item) => item.uid === piece.uid);
  return { index: index + 1, total: rules.length };
}

function runsButton(names, sourceName, count = 1, engine = "") {
  if (!names) return "";
  const on = names.has(sourceName);
  const label = count > 1
    ? (on ? `Remove source (${count} rules)` : `Add source (${count} rules)`)
    : (on ? "Remove from rule set" : "Add to rule set");
  const engineAttr = engine ? ` data-engine="${esc(engine)}"` : "";
  return button(on ? "pf-m-secondary" : "pf-m-primary", `data-action="toggle-source" data-name="${esc(sourceName)}"${engineAttr}`, label);
}

function opMeta(name) {
  return OPERATORS.find((item) => item.name === name) || { name, label: `Custom @${name}`, needsArg: true, hint: "This operator is passed through as written." };
}

function outcomeOf(actions) {
  if (!actions) return "pass";
  if (actions.disruptive === "deny") return "deny";
  if (actions.disruptive === "block") return "block";
  if (actions.disruptive === "allow") return "allow";
  if (actions.disruptive === "drop") return "drop";
  if ((actions.disruptive === "pass" || !actions.disruptive) && actions.log === "log") return "log";
  return "pass";
}

function navSources(state, docs, listed, engineName) {
  const onSource = state.view.name === "source" ? state.view.docId : "";
  const engineAttr = engineName ? ` data-engine="${esc(engineName)}"` : "";
  const currentName = state.clusterEngine?.name || "";
  let html = "";
  for (const [chapter, group] of groupByPurpose(docs)) {
    const items = group.map((doc) => {
      const meta = sourceMeta(doc.name);
      const count = ruleCount(doc);
      const current = onSource === doc.id && (!engineName || currentName === engineName);
      return navButton(current, `data-nav="source" data-id="${esc(doc.id)}"${engineAttr}`, `${esc(meta.title)}${engineModeIcon(directiveMode([doc]))}${statusIconFor(state, doc)}`, navCount(withoutSettings(countRoles(doc))), doc.dirty, Boolean(listed && !listed.has(doc.name)), count > 1 ? `${count} rules in one source` : "");
    }).join("");
    const key = engineName ? `nav:${engineName}:${chapter}` : `nav:${chapter}`;
    const open = chapter === "Engine configuration" || chapter === "Your rules" || group.some((doc) => doc.id === onSource);
    const modeIcon = chapter === "Engine configuration" ? engineModeIcon(activeMode(state, engineName, group)) : "";
    html += folder(state, key, open, `<span class="pf-v6-c-nav__section-title">${esc(chapter)}${modeIcon}</span><span class="pf-v6-c-badge pf-m-read">${group.length}</span>`, `<ul class="pf-v6-c-nav__list" role="list">${items}</ul>`, "studio-fold--nav");
  }
  return html;
}

export function navHtml(state) {
  if (!state.ws) return hint("Open a rule file to browse sources.");
  const ruleset = ruleSetDoc(state);
  const sources = state.ws.docs.filter((doc) => doc.kind === "RuleSource");
  const byName = new Map(sources.map((doc) => [doc.name, doc]));
  const ordered = [];
  const seen = new Set();
  const take = (name) => {
    const doc = byName.get(name);
    if (!doc || seen.has(doc.name)) return;
    seen.add(doc.name);
    ordered.push(doc);
  };
  for (const item of ruleset?.sources || []) take(item.name);
  for (const doc of sources) take(doc.name);
  const listed = ruleSetNames(state);
  const engines = state.clusterEngines || [];
  const currentName = state.clusterEngine?.name || engines[0]?.name || "";
  let html = `<ul class="pf-v6-c-nav__list" role="list">${navButton(state.view.name === "overview" && !state.query, `data-nav="overview"`, "Overview")}</ul>`;
  if (engines.length) {
    const assigned = new Set();
    const buckets = engines.map((engine) => {
      const names = new Set((state.ws.docs.find((doc) => doc.kind === "RuleSet" && doc.name === engine.ruleset)?.sources || []).map((item) => item.name));
      const docs = ordered.filter((doc) => names.has(doc.name));
      for (const doc of docs) assigned.add(doc.name);
      return { engine, names, docs };
    });
    const shown = buckets.find((item) => item.engine.name === currentName) || buckets[0];
    const place = enginePlace(shown.engine);
    const body = `${settingsLink(state.view.name === "settings", shown.engine.name)}${shown.docs.length ? navSources(state, shown.docs, shown.names, shown.engine.name) : hint("This engine's rule set has no sources in the namespace.")}`;
    html += navBlock("Applied", folder(state, `nav-engine:${shown.engine.name}`, true, `<span class="pf-v6-c-nav__section-title">${esc(shown.engine.name)}${engineMark(state, shown.engine)}</span>`, `<p class="studio-fold__meta">${esc(place.gateway)} · ${esc(place.ruleset)}</p>${body}`, "studio-fold--nav"));
    const rest = ordered.filter((doc) => !assigned.has(doc.name));
    if (rest.length) html += navBlock("Not assigned", folder(state, "nav-engine:unassigned", false, `<span class="pf-v6-c-nav__section-title">Not assigned</span><span class="pf-v6-c-badge pf-m-read">${rest.length}</span>`, navSources(state, rest, listed, ""), "studio-fold--nav"), "loose");
  } else {
    html += navBlock("Rules", `${settingsLink(state.view.name === "settings")}${navSources(state, ordered, listed, "")}`);
  }
  html += navBlock("Reference data", `<ul class="pf-v6-c-nav__list" role="list">${referenceNav(state)}</ul>`, "tool");
  const orderLabel = state.clusterEngine?.ruleset ? `Rule set ${esc(state.clusterEngine.ruleset)}` : "Rule set order";
  const orderIcon = state.clusterEngine ? statusIconFor(state, ruleset) : (failedKindIcon(state, "RuleSet") || statusIconFor(state, ruleset));
  html += navBlock("Rule set order", `<ul class="pf-v6-c-nav__list" role="list">${navButton(state.view.name === "order", `data-nav="order"`, `${orderLabel}${orderIcon}`)}</ul>`, "tool");
  return html;
}

function settingsLink(current, engineName = "") {
  const engineAttr = engineName ? ` data-engine="${esc(engineName)}"` : "";
  return `<ul class="pf-v6-c-nav__list" role="list">${navButton(current, `data-nav="settings"${engineAttr}`, "Settings")}</ul>`;
}

function settingsHtml(state) {
  const engine = state.clusterEngine || (state.clusterEngines || [])[0] || null;
  const ruleset = ruleSetDoc(state);
  const place = engine ? enginePlace(engine) : null;
  return settingsPageHtml({
    title: engine?.name || ruleset?.name || "Engine",
    place: place ? `${place.gateway} · rule set ${place.ruleset}` : (ruleset ? `Rule set ${ruleset.name}` : ""),
    context: settingsContext(state.ws, ruleset),
    blockedMessage: engine && !ruleset ? `${engine.name} has no rule set in this namespace.` : "",
  });
}

export function viewHtml(state) {
  if (!state.ws) return welcomeHtml(state);
  if (state.query.trim()) return searchHtml(state);
  switch (state.view.name) {
    case "settings":
      return settingsHtml(state);
    case "source":
      return sourceHtml(state);
    case "editor":
      return editorHtml(state);
    case "incident":
      return incidentHtml(state);
    case "builder":
      return builderHtml(state);
    case "compose":
      return composeHtml(state);
    case "order":
      return orderHtml(state);
    case "data":
      return dataHtml(state);
    case "data-create":
      return dataCreateHtml(state);
    default:
      return overviewHtml(state);
  }
}

function welcomeHtml(state = {}) {
  const namespace = state.clusterNamespace && !state.clusterFileOpen ? state.clusterNamespace : "";
  const engine = state.clusterEngine;
  const loadLabel = engine
    ? `Load ${engine.ruleset || "rules"} for ${engine.targetName || engine.name}`
    : `Load rules from ${namespace}`;
  const reload = namespace ? button("pf-m-primary", `data-action="reload-cluster"`, esc(loadLabel)) : "";
  const cards = [
    ["Everyday changes", "Match a header, cookie, or parameter to a value and block it. You fill in the name and the value."],
    ["A zero-day", "Paste the payload from a CVE, choose where it appears, and get a virtual patch that runs before the rest of the rule set."],
    ["The full CRS", "Browse SQL injection, XSS, and the rest by what they stop. Chains, scores, and paranoia levels stay editable, and untouched text is preserved."],
  ].map(([title, body]) => `<article class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-card__title-text">${title}</h2></div><div class="pf-v6-c-card__body"><p>${body}</p></div></article>`).join("");
  return `<div class="studio-page">
    ${pageHead("Coraza operator", "Write the rule. Leave the SecLang syntax for the export.", "Rule Studio reads RuleSource, RuleData, and RuleSet files. You describe what to look at, what a match means, and whether to block or score. The YAML you export is what the operator compiles.", `<div class="pf-v6-l-flex pf-m-space-items-sm">${reload}${button(reload ? "pf-m-secondary" : "pf-m-primary", `data-action="create"`, "Create a rule")}${button("pf-m-secondary", `data-action="load-example" data-file="rules.yaml"`, "Open the OWASP CRS example")}${button("pf-m-secondary", `data-action="load-example" data-file="headers.yml"`, "Open a small example")}${button("pf-m-secondary", `data-action="import"`, "Import YAML")}</div>`)}
    <div class="pf-v6-l-gallery pf-m-gutter">${cards}</div>
  </div>`;
}

function stat(value, label) {
  return `<div class="pf-v6-l-grid__item"><div class="pf-v6-c-card"><div class="pf-v6-c-card__body"><p class="pf-v6-c-title pf-m-2xl">${esc(value)}</p><p>${esc(label)}</p></div></div></div>`;
}

function overviewControls(state, ruleset) {
  if (!ruleset) return "";
  const info = engineEnforcement(state.ws, ruleset);
  return wafControlsHtml({
    mode: info.mode,
    level: paranoiaLevel(state.ws, ruleset),
    learning: info.learning,
    icon: engineModeIcon,
  });
}

function overviewHtml(state) {
  const insights = workspaceInsights(state.ws.docs);
  const threshold = insights.settings.inbound_anomaly_score_threshold;
  const critical = insights.settings.critical_anomaly_score;
  const ruleset = ruleSetDoc(state);
  const level = ruleset ? String(paranoiaLevel(state.ws, ruleset)) : insights.settings.blocking_paranoia_level;
  const engine = state.clusterEngine;
  let lede;
  let steps = "";
  if (threshold) {
    const enough = critical && Number(critical) >= Number(threshold)
      ? `One critical match is enough to block, because a critical score is ${esc(critical)} and the threshold is ${esc(threshold)}.`
      : `The request is blocked when the score reaches ${esc(threshold)}.`;
    lede = `Detection rules add points for SQL injection, scripting, command injection, and the other families below. ${enough}`;
    steps = `<ol class="pf-v6-c-list">
      <li><strong>Read</strong> The engine starts, applies defaults${insights.parsesJson ? ", and parses JSON bodies" : ""} so later rules can see parameters.</li>
      <li><strong>Score</strong> A matching rule adds ${critical ? esc(critical) : "its"} points. Paranoia level ${esc(level || "1")} is selected above. Rules through that level can block, and higher rules stay off.</li>
      <li><strong>Decide</strong> The blocking rule stops the request at ${esc(threshold)} points. ${insights.settings.early_blocking === "1" ? "Early blocking is on, so that can happen before later rules run." : "Until then the request continues."}</li>
    </ol>`;
  } else {
    lede = "Each rule in this workspace decides for itself. A match can block, log, or continue without waiting for an anomaly score.";
  }
  const sources = state.ws.docs.filter((doc) => doc.kind === "RuleSource");
  const sourceCard = (doc, names, engineName = "") => {
    const meta = sourceMeta(doc.name);
    const mark = names ? (names.has(doc.name) ? " studio-in" : " studio-out") : "";
    const count = ruleCount(doc);
    const bundled = count > 1 ? chip(`${count} rules, one source`, "score") : "";
    const status = names ? `<div class="pf-v6-l-flex pf-m-space-items-sm">${runsChip(names, doc.name)}${bundled}<span class="pf-v6-c-badge pf-m-read">${esc(countLabel(withoutSettings(countRoles(doc))))}</span></div>` : `<div class="pf-v6-l-flex pf-m-space-items-sm">${bundled}<span class="pf-v6-c-badge pf-m-read">${esc(countLabel(withoutSettings(countRoles(doc))))}</span></div>`;
    const body = `<div class="pf-v6-c-card__title"><h3 class="pf-v6-c-card__title-text">${esc(meta.title)}${engineModeIcon(directiveMode([doc]))}${statusIconFor(state, doc)}</h3></div><div class="pf-v6-c-card__body studio-stack"><p>${esc(meta.blurb)}</p>${status}</div>`;
    const engineAttr = engineName ? ` data-engine="${esc(engineName)}"` : "";
    if (!names) return `<button class="pf-v6-c-card pf-m-clickable studio-card" type="button" data-nav="source" data-id="${esc(doc.id)}"${engineAttr}>${body}</button>`;
    return `<article class="pf-v6-c-card studio-card${mark}"><button class="studio-card-open" type="button" data-nav="source" data-id="${esc(doc.id)}"${engineAttr}>${body}</button><div class="studio-card-actions">${runsButton(names, doc.name, count, engineName)}</div></article>`;
  };
  const purposeBlocks = (docs, names, prefix, engineName = "") => {
    let html = "";
    for (const [chapter, group] of groupByPurpose(docs)) {
      if (chapter === "Assembly" || chapter === "Data") continue;
      const cards = `<div class="pf-v6-l-gallery pf-m-gutter">${group.map((doc) => sourceCard(doc, names, engineName)).join("")}</div>`;
      const modeIcon = chapter === "Engine configuration" ? engineModeIcon(activeMode(state, engineName, group)) : "";
      html += folder(state, `${prefix}:${chapter}`, chapter === "Engine configuration" || chapter === "Your rules", `<span class="studio-fold__title">${esc(chapter)}${modeIcon}</span><span class="pf-v6-c-badge pf-m-read">${group.length}</span>`, cards);
    }
    return html;
  };
  const engines = state.clusterEngines || [];
  const currentName = engine?.name || "";
  let grouped = "";
  if (engines.length) {
    const assigned = new Set();
    for (const item of engines) {
      const names = new Set((state.ws.docs.find((doc) => doc.kind === "RuleSet" && doc.name === item.ruleset)?.sources || []).map((source) => source.name));
      const docs = sourcesInOrder(state, [...names]);
      for (const doc of docs) assigned.add(doc.name);
      const place = enginePlace(item);
      const ready = item.readiness?.ready === false ? hint(item.readiness.message || "This engine is not ready.") : "";
      const body = docs.length ? purposeBlocks(docs, names, `purpose:${item.name}`, item.name) : hint("This engine's rule set has no sources in the namespace.");
      grouped += folder(state, `engine:${item.name}`, item.name === currentName, `<span class="studio-fold__title">${esc(item.name)}${engineMark(state, item)}</span><span class="studio-fold__meta">${esc(place.gateway)} · rule set ${esc(place.ruleset)}</span>`, `${ready}${body}`);
    }
    const rest = sources.filter((doc) => !assigned.has(doc.name));
    if (rest.length) {
      grouped += folder(state, "engine:unassigned", false, `<span class="studio-fold__title">Not assigned to an engine</span>`, `${hint("These sources are not listed by any engine's rule set. Add puts a source on the engine you are working on.")}${purposeBlocks(rest, ruleSetNames(state), "purpose:unassigned", currentName)}`);
    }
  } else {
    const listed = ruleset ? new Set(ruleset.sources.map((item) => item.name)) : null;
    const orderedNames = ruleset ? ruleset.sources.map((item) => item.name) : sources.map((doc) => doc.name);
    grouped += purposeBlocks(sourcesInOrder(state, orderedNames), listed, "purpose");
    const omitted = listed ? sources.filter((doc) => !listed.has(doc.name)) : [];
    if (omitted.length) {
      grouped += folder(state, "purpose:omitted", false, `<span class="studio-fold__title">Not in the rule set</span>`, `${hint("These sources are in the file, but the operator will not run them until you add them.")}<div class="pf-v6-l-gallery pf-m-gutter">${omitted.map((doc) => sourceCard(doc, listed)).join("")}</div>`);
    }
  }
  const callout = (title, body, action) => `<article class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-card__title-text">${title}</h2></div><div class="pf-v6-c-card__body studio-stack"><p>${body}</p>${action}</div></article>`;
  return `<div class="studio-page">
    ${pageHead(engine ? `${esc(engine.targetType || "Gateway")} ${esc(engine.targetName || engine.name)} · ${esc(engine.ruleset || "no rule set")}` : esc(ruleset ? ruleset.name : "Workspace"), "What these rules do", engine && !ruleset ? `Engine ${esc(engine.name)} points at rule set ${esc(engine.ruleset || "unknown")}, which is not in this namespace. ${lede}` : lede)}
    ${overviewControls(state, ruleset)}
    <div class="pf-v6-l-grid pf-m-gutter pf-m-all-6-col-on-sm pf-m-all-3-col-on-lg">${stat(insights.signals, "protection rules")}${stat(insights.sources, "rule sources")}${stat(insights.exceptions, "exceptions")}${stat(insights.files, "phrase lists")}</div>
    ${steps}
    <div class="pf-v6-l-gallery pf-m-gutter">${callout("Block a header, cookie, or parameter", "Pick the place, type the name, and type the value. Studio writes the rule. A path, a method, or the client address works the same way.", button("pf-m-primary", `data-action="create"`, "Create a rule"))}${callout("Respond to an attack the rule set does not know yet", "Name the header and the value, such as Accept-Encoding equals br. Studio writes a virtual patch, keeps it in its own source, and places it below the engine configuration.", button("pf-m-primary", `data-action="incident"`, "Write a virtual patch"))}</div>
    ${ownedHtml(state)}
    ${grouped}
  </div>`;
}

function hiddenCopy(filter, counts) {
  if (filter !== "signals") return "";
  const setup = (counts.setup || 0) + (counts.config || 0);
  const scaffold = counts.scaffold || 0;
  const parts = [];
  if (setup) parts.push(setup === 1 ? "1 setup rule" : `${setup} setup rules`);
  if (scaffold) parts.push(scaffold === 1 ? "1 scaffolding rule" : `${scaffold} scaffolding rules`);
  if (!parts.length) return "";
  const where = [setup ? "Setup" : "", scaffold ? "Machinery" : ""].filter(Boolean);
  const place = where.length === 2 ? `${where[0]} or ${where[1]}` : where[0];
  const verb = parts.length === 1 && parts[0].startsWith("1 ") ? "is" : "are";
  const listed = parts.length === 2 ? `${parts[0]} and ${parts[1]}` : parts[0];
  return `${listed} ${verb} hidden. Switch to ${place} when you need them.`;
}

function sourceHtml(state) {
  const doc = findDoc(state.ws, state.view.docId);
  if (!doc || doc.kind !== "RuleSource") return `<p>This source is no longer in the workspace.</p>`;
  const meta = sourceMeta(doc.name);
  let filter = state.filters[doc.id] || defaultFilter(doc);
  const rawCounts = countRoles(doc);
  const hiddenSettings = rawCounts.config || 0;
  const counts = withoutSettings(rawCounts);
  let sections = omitConfiguredSettings(sectionsFor(doc, filter));
  if (!sections.length && filter === "setup" && counts.signal) {
    filter = "signals";
    sections = omitConfiguredSettings(sectionsFor(doc, filter));
  }
  const filters = [
    ["signals", "Protection", counts.signal || 0],
    ["setup", "Setup", (counts.setup || 0) + (counts.config || 0)],
    ["exceptions", "Exceptions", counts.exception || 0],
    ["scaffold", "Machinery", (counts.scaffold || 0) + (counts.marker || 0)],
    ["all", "Everything", Object.values(counts).reduce((a, b) => a + b, 0)],
  ];
  const hiddenNote = hiddenCopy(filter, counts);
  const crs = meta.chapter === "Attacks" || meta.chapter === "Protocol" || meta.chapter === "Responses";
  const targets = otherSources(state.ws, doc);
  let body = "";
  if (!sections.length) body = hiddenSettings ? "" : hint("Nothing in this view.");
  for (const section of sections) {
    if (section.title) {
      body += `<div class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">${esc(section.title)}</h2>${section.note ? hint(esc(section.note)) : ""}</div>`;
    }
    body += `<div class="studio-rules">${renderRuleItems(doc, section.items, ruleSetNames(state), targets, state)}</div>`;
  }
  const filterBar = `<div class="pf-v6-c-toggle-group">${filters.filter((item) => item[2] > 0 || item[0] === "all").map(([id, label, n]) => `<div class="pf-v6-c-toggle-group__item"><button class="pf-v6-c-toggle-group__button${filter === id ? " pf-m-selected" : ""}" type="button" data-action="filter" data-id="${esc(doc.id)}" data-filter="${id}"><span class="pf-v6-c-toggle-group__text">${esc(label)} ${n}</span></button></div>`).join("")}</div>`;
  const listed = ruleSetNames(state);
  const count = ruleCount(doc);
  const bundled = count > 1;
  const membershipTitle = !listed
    ? ""
    : listed.has(doc.name)
      ? (bundled ? `In the rule set. All ${count} rules in this source run together.` : "In the rule set. These rules run.")
      : (bundled ? `Not in the rule set. All ${count} rules in this source stay off together.` : "Not in the rule set. These rules do not run.");
  const membership = listed
    ? `<div class="pf-v6-c-alert ${listed.has(doc.name) ? "pf-m-success" : "pf-m-warning"}" aria-label="${listed.has(doc.name) ? "In the rule set" : "Not in the rule set"}"><p class="pf-v6-c-alert__title">${membershipTitle}</p><div class="pf-v6-c-alert__action">${runsButton(listed, doc.name, count)}</div></div>`
    : "";
  const note = crs
    ? `<div class="pf-v6-c-alert pf-m-info" aria-label="Upstream rules"><p class="pf-v6-c-alert__title">This file is upstream Core Rule Set text. A rule added here is exported inside that text. A virtual patch stays in its own source and is easier to remove once the upstream rules cover the same attack.</p><div class="pf-v6-c-alert__action">${button("pf-m-link", `data-action="incident"`, "Write a virtual patch")}</div></div>`
    : isStudioRule(doc.name) ? hint("Delete removes a rule from the export. Deleting the last rule in a virtual patch also removes that patch from the rule set.") : "";
  return `<div class="studio-page">
    ${pageHead(esc(isBaseConfiguration(doc.name, doc) ? "Engine configuration" : meta.chapter), `${esc(meta.title)}${engineModeIcon(directiveMode([doc]))}${statusIconFor(state, doc)}`, esc(meta.blurb), `${hint(`Kubernetes name <code>${esc(doc.name)}</code>${doc.namespace ? ` in ${esc(doc.namespace)}` : ""}`)}<div class="pf-v6-l-flex pf-m-space-items-sm">${hiddenSettings ? button("pf-m-secondary", `data-nav="settings"`, "Engine settings") : ""}${button("pf-m-primary", `data-action="create" data-id="${esc(doc.id)}"`, "Create a rule here")}${button("pf-m-secondary", `data-action="export-doc" data-id="${esc(doc.id)}"`, "Download this source")}</div>${hiddenSettings ? hint("Engine settings for this source are on the Engine page.") : ""}${bundled ? "" : membership}${note}${filterBar}${hiddenNote ? hint(esc(hiddenNote)) : ""}${filter === "scaffold" ? hint("These rules skip ahead or mark a section. They are not the checks that score or block a request.") : ""}`)}
    ${bundled ? `<section class="studio-bundle${listed ? (listed.has(doc.name) ? " studio-in" : " studio-out") : ""}"><header class="studio-bundle__head"><div><p class="studio-kicker">One source</p><h2 class="pf-v6-c-title pf-m-xl">${esc(meta.title)}</h2><p>${esc(bundleLead(doc))}${listed ? (listed.has(doc.name) ? " Both run." : " Neither runs until you add the source.") : ""}${splitHint(targets)}</p></div><div class="studio-bundle__actions">${listed ? `${runsChip(listed, doc.name)}${runsButton(listed, doc.name, count)}` : chip(`${count} rules, one source`, "score")}${bundleModeButtons(doc)}</div></header>${body}</section>` : body}
  </div>`;
}

function splitHint(targets) {
  return targets?.length
    ? " New RuleSource gives one rule its own source. Add to source moves it into a source you already have."
    : " New RuleSource gives one rule its own source.";
}

function otherSources(ws, doc) {
  return (ws?.docs || [])
    .filter((item) => item.kind === "RuleSource" && item.id !== doc?.id)
    .map((item) => ({ name: item.name, title: sourceMeta(item.name).title }));
}

function moveControl(doc, piece, targets, canExtract) {
  if (!doc || !piece || (!canExtract && !targets?.length)) return "";
  const extract = canExtract
    ? button("pf-m-secondary", `data-action="extract-rule" data-doc="${esc(doc.id)}" data-id="${esc(piece.uid)}"`, "New RuleSource")
    : "";
  const menu = targets?.length
    ? select(`data-action="move-rule" data-doc="${esc(doc.id)}" data-id="${esc(piece.uid)}" aria-label="Add this rule to another source"`, `<option value="">Add to source…</option>${targets.map((item) => `<option value="${esc(item.name)}">${esc(item.title)}</option>`).join("")}`)
    : "";
  return `<div class="studio-move">${extract}${menu}</div>`;
}

function renderRuleItems(doc, items, names = null, targets = [], state = null) {
  let html = "";
  for (let i = 0; i < items.length; ) {
    const piece = items[i];
    const link = piece.links[0];
    if (link.kind === "exception") {
      const group = [piece];
      let j = i + 1;
      while (j < items.length) {
        const next = items[j].links[0];
        if (next.kind !== "exception" || next.exception.target !== link.exception.target || next.directive !== link.directive) break;
        if (!onlyBlankBetween(doc, items[j - 1], items[j])) break;
        group.push(items[j]);
        j++;
      }
      html += exceptionCard(group, doc, state);
      i = j;
      continue;
    }
    const place = rulePlace(doc, piece);
    html += ruleCard(piece, doc, names, { bundle: place.total > 1, index: place.index, total: place.total, targets }, state);
    i++;
  }
  return html;
}

function onlyBlankBetween(doc, a, b) {
  const start = doc.pieces.findIndex((piece) => piece.uid === a.uid);
  const end = doc.pieces.findIndex((piece) => piece.uid === b.uid);
  if (start < 0 || end < 0 || end <= start) return false;
  for (let i = start + 1; i < end; i++) {
    const piece = doc.pieces[i];
    if (piece.type !== "gap" || piece.text.trim() !== "") return false;
  }
  return true;
}

function ownedRules(ws) {
  const items = [];
  for (const doc of ws?.docs || []) {
    if (doc.kind !== "RuleSource") continue;
    for (const piece of doc.pieces || []) {
      if (piece.type !== "rule") continue;
      const tags = piece.links?.[0]?.actions?.tags || [];
      if (isStudioRule(doc.name, tags)) items.push({ doc, piece });
    }
  }
  return items;
}

function bundleCopy(doc) {
  const rules = (doc.pieces || []).filter((piece) => piece.type === "rule");
  const ids = rules.map((piece) => piece.links?.[0]?.actions?.id).filter(Boolean);
  const named = ids.length === rules.length && ids.length > 1 && ids.length <= 4
    ? (ids.length === 2 ? `#${ids[0]} and #${ids[1]}` : ids.map((id) => `#${id}`).join(", "))
    : `${rules.length} rules`;
  return `${named} are bundled in ${doc.name}. The rule set includes this source, so they run or stop together.`;
}

function bundleLead(doc) {
  return bundleCopy(doc) + bundleModeSummary(doc).note;
}

function bundleModeButtons(doc) {
  const mode = bundleMode(doc);
  const buttons = [];
  if (mode.scoring) buttons.push(button("pf-m-secondary", `data-action="bundle-mode" data-id="${esc(doc.id)}" data-mode="block"`, "Block on match"));
  if (mode.blocking) buttons.push(button("pf-m-secondary", `data-action="bundle-mode" data-id="${esc(doc.id)}" data-mode="score"`, "Score on match"));
  const mark = mode.scoring && !mode.blocking
    ? chip("Scoring", "score")
    : mode.blocking && !mode.scoring
      ? chip("Blocking", "bad")
      : mode.scoring
        ? chip("Mixed", "warn")
        : "";
  return `${mark}${buttons.join("")}`;
}

function bundleHtml(doc, pieces, names, targets = [], state = null) {
  const count = ruleCount(doc);
  const meta = sourceMeta(doc.name);
  const tone = names ? (names.has(doc.name) ? " studio-in" : " studio-out") : "";
  const cards = pieces.map((piece) => {
    const place = rulePlace(doc, piece);
    return ruleCard(piece, doc, names, { bundle: true, index: place.index, total: place.total, targets }, state);
  }).join("");
  const partial = pieces.length < count ? ` Showing ${pieces.length} of ${count} here.` : "";
  const runNote = !names ? "" : names.has(doc.name) ? " Both run." : " Neither runs until you add the source.";
  const actions = names ? `${runsChip(names, doc.name)}${runsButton(names, doc.name, count)}` : chip(`${count} rules, one source`, "score");
  return `<section class="studio-bundle${tone}"><header class="studio-bundle__head"><div><p class="studio-kicker">One source</p><h3 class="pf-v6-c-title pf-m-lg">${esc(meta.title)}${statusIconFor(state, doc)}</h3><p>${esc(bundleLead(doc))}${esc(partial)}${esc(runNote)}${splitHint(targets)}</p></div><div class="studio-bundle__actions">${actions}${bundleModeButtons(doc)}</div></header><div class="studio-rules">${cards}</div></section>`;
}

function ownedHtml(state) {
  const items = ownedRules(state.ws);
  const names = ruleSetNames(state);
  let body = hint("None yet. A custom rule or a virtual patch shows up here, with Delete on the card.");
  if (items.length) {
    const groups = [];
    const seen = new Map();
    for (const item of items) {
      if (!seen.has(item.doc.id)) {
        const group = { doc: item.doc, pieces: [] };
        seen.set(item.doc.id, group);
        groups.push(group);
      }
      seen.get(item.doc.id).pieces.push(item.piece);
    }
    body = `<div class="studio-rules">${groups.map((group) => ruleCount(group.doc) > 1 ? bundleHtml(group.doc, group.pieces, names, otherSources(state.ws, group.doc), state) : ruleCard(group.pieces[0], group.doc, names, {}, state)).join("")}</div>`;
  }
  return `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Rules you added</h2>${hint("Download YAML writes that rule together with the RuleSet that runs it. Delete removes one rule. A source with several rules is added or removed as a whole.")}${body}</section>`;
}

function ruleCard(piece, doc, names = null, place = {}, state = null) {
  const link = piece.links[0];
  const title = titleFor(piece);
  const sentence = sentenceFor(link, piece.links);
  const showSentence = sentence && sentence !== title;
  const tags = link.actions?.tags || [];
  const owned = Boolean(doc && isStudioRule(doc.name, tags));
  const kind = tags.includes("virtual-patch") || doc?.name?.startsWith("virtual-patch-") ? "Virtual patch" : "Custom rule";
  const pills = pillsFor(link).map((pill) => chip(pill.text, pill.tone)).join("");
  const id = link.actions?.id ? `#${link.actions.id}` : link.directive;
  const modeIcon = link.directive === "SecRuleEngine" ? engineModeIcon(link.argsRaw) : "";
  const heading = `<div class="pf-v6-c-card__title"><h3 class="pf-v6-c-card__title-text">${esc(title)}${modeIcon}${statusIconFor(state, doc)}</h3><span class="pf-v6-c-badge pf-m-read">${esc(id)}</span></div>`;
  const bundled = Boolean(place.bundle && place.total > 1);
  const member = bundled
    ? chip(`${place.index} of ${place.total} in this source`, "score")
    : (doc ? runsChip(names, doc.name) : "");
  const body = `<div class="pf-v6-c-card__body studio-stack">${showSentence ? `<p>${esc(sentence)}</p>` : ""}<div class="pf-v6-l-flex pf-m-space-items-sm">${member}${owned ? chip(kind, "score") : ""}${pills}</div></div>`;
  const injectable = link.kind === "rule" || link.kind === "action";
  const download = injectable && doc
    ? button("pf-m-secondary", `data-action="download-rule" data-doc="${esc(doc.id)}" data-id="${esc(piece.uid)}" aria-label="Download ${esc(title)} as YAML"`, "Download YAML")
    : "";
  const membership = bundled || !doc ? "" : runsButton(names, doc.name, ruleCount(doc));
  const split = place.total > 1 ? moveControl(doc, piece, place.targets, true) : "";
  const remove = owned
    ? button("pf-m-danger", `data-action="delete-owned" data-doc="${esc(doc.id)}" data-id="${esc(piece.uid)}" aria-label="Delete ${esc(title)}"`, "Delete")
    : "";
  const tone = bundled || !names || !doc ? "" : (names.has(doc.name) ? " studio-in" : " studio-out");
  if (!download && !remove && !membership && !split) {
    return `<button class="pf-v6-c-card pf-m-clickable studio-card" type="button" data-action="open" data-id="${esc(piece.uid)}" data-doc="${esc(doc?.id || "")}">${heading}${body}</button>`;
  }
  return `<article class="pf-v6-c-card studio-card${tone}">
    <button class="studio-card-open" type="button" data-action="open" data-id="${esc(piece.uid)}" data-doc="${esc(doc.id)}">${heading}${body}</button>
    <div class="studio-card-actions">${split}${membership}${download}${remove}</div>
  </article>`;
}

function exceptionCard(group, doc = null, state = null) {
  const link = group[0].links[0];
  const idList = group.map((piece) => piece.links[0].exception.id);
  const ids = idList.length > 6 ? `${idList.slice(0, 6).join(", ")}, and ${idList.length - 6} more` : idList.join(", ");
  const uids = group.map((piece) => piece.uid).join(",");
  return `<button class="pf-v6-c-card pf-m-clickable studio-card" type="button" data-action="open-exceptions" data-uids="${esc(uids)}">
    <div class="pf-v6-c-card__title"><h3 class="pf-v6-c-card__title-text">${esc(titleFor(group[0]))}${statusIconFor(state, doc)}</h3><span class="pf-v6-c-badge pf-m-read">${group.length} rule${group.length === 1 ? "" : "s"}</span></div>
    <div class="pf-v6-c-card__body studio-stack"><p>${esc(group.length === 1 ? `Rule ${idList[0]}.` : `Rules ${ids}.`)}</p><div class="pf-v6-l-flex">${chip("Exception")}</div></div>
  </button>`;
}

function searchHtml(state) {
  const q = state.query.trim().toLowerCase();
  const hits = [];
  for (const doc of state.ws.docs) {
    if (doc.kind !== "RuleSource") continue;
    const meta = sourceMeta(doc.name);
    for (const piece of doc.pieces) {
      if (piece.type !== "rule") continue;
      const link = piece.links[0];
      const hay = [
        link.actions?.msg,
        link.actions?.id,
        link.variablesRaw,
        link.operator?.name,
        link.operator?.arg,
        (link.actions?.tags || []).join(" "),
        link.directive,
        link.exception?.target,
        link.exception?.id,
        doc.name,
        meta.title,
      ].join("\n").toLowerCase();
      if (hay.includes(q)) hits.push({ doc, piece, meta });
      if (hits.length >= 40) break;
    }
    if (hits.length >= 40) break;
  }
  if (!hits.length) return `<div class="studio-page">${pageHead("", `No rules match “${esc(state.query.trim())}”`, "Try a rule id, a phrase from the message, or a family such as sqli.")}</div>`;
  const names = ruleSetNames(state);
  const groups = [];
  const seen = new Map();
  for (const hit of hits) {
    if (!seen.has(hit.doc.id)) {
      const group = { doc: hit.doc, pieces: [], meta: hit.meta };
      seen.set(hit.doc.id, group);
      groups.push(group);
    }
    seen.get(hit.doc.id).pieces.push(hit.piece);
  }
  const cards = groups.map((group) => {
    if (ruleCount(group.doc) > 1) return bundleHtml(group.doc, group.pieces, names, otherSources(state.ws, group.doc), state);
    return `<div>${ruleCard(group.pieces[0], group.doc, names, {}, state)}${hint(esc(group.meta.title))}</div>`;
  }).join("");
  return `<div class="studio-page">${pageHead("Search", `${hits.length}${hits.length === 40 ? "+" : ""} matching rules`)}
    <div class="studio-rules">${cards}</div></div>`;
}

function replayPanel(state) {
  const replay = state.replay || { method: "GET", path: "/", query: "", client: "", body: "", headers: [{ name: "", value: "" }], result: null };
  const methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
  const headers = (replay.headers || [{ name: "", value: "" }]).map((row, index) => `<div class="studio-name-line">${input(`data-replay="header-name" data-index="${index}" value="${esc(row.name)}" placeholder="Header name" aria-label="Header name ${index + 1}" autocomplete="off"`)}${input(`data-replay="header-value" data-index="${index}" value="${esc(row.value)}" placeholder="Header value" aria-label="Header value ${index + 1}" autocomplete="off"`)}${button("pf-m-link pf-m-inline", `data-action="replay-remove-header" data-index="${index}"`, "Remove")}</div>`).join("");
  const result = replay.result;
  const tone = result?.tone === "bad" || result?.tone === "error" ? "pf-m-danger" : result?.tone === "warn" ? "pf-m-warning" : result?.tone === "ok" ? "pf-m-success" : "pf-m-info";
  const outcome = result
    ? `<div class="pf-v6-c-alert ${tone}" id="replay-result"><h3 class="pf-v6-c-alert__title">${esc(result.title)}</h3><div class="pf-v6-c-alert__description">${esc(result.detail)}</div></div>`
    : `<p class="pf-v6-c-helper-text" id="replay-result" hidden></p>`;
  return block("Check this rule", `${hint("Compiles the SecLang, then runs it against a sample request.")}${formGroup("Method", select(`data-replay="method"`, methods.map((method) => `<option value="${method}" ${replay.method === method ? "selected" : ""}>${method}</option>`).join("")))}${formGroup("Path", input(`data-replay="path" value="${esc(replay.path || "/")}" autocomplete="off" spellcheck="false"`))}${formGroup("Query string", input(`data-replay="query" value="${esc(replay.query || "")}" placeholder="id=1" autocomplete="off" spellcheck="false"`))}<div class="pf-v6-c-form__group"><div class="pf-v6-c-form__group-label"><span class="pf-v6-c-form__label"><span class="pf-v6-c-form__label-text">Headers</span></span></div><div class="pf-v6-c-form__group-control studio-stack">${headers}${button("pf-m-link pf-m-inline", `data-action="replay-add-header"`, "Add a header")}</div></div>${formGroup("Body", area(`data-replay="body" rows="3" spellcheck="false"`, esc(replay.body || "")))}${formGroup("Client address", input(`data-replay="client" value="${esc(replay.client || "")}" placeholder="203.0.113.10" autocomplete="off" spellcheck="false"`))}${button("pf-m-secondary", `data-action="replay-run"`, "Compile and check")}${outcome}`);
}

function editorHtml(state) {
  const ed = state.editor;
  if (!ed) return "";
  if (ed.mode === "exceptions") return exceptionEditorHtml(state);
  const doc = findDoc(state.ws, ed.docId);
  const link = ed.links[0];
  const meta = sourceMeta(doc?.name || "");
  const kind = link.kind;
  const sentence = sentenceFor(link, ed.links);
  const scores = describeScores(link.actions?.setvars || []);
  let form = "";
  if (kind === "config") form = configForm(link);
  else if (kind === "marker") form = formGroup("Marker name", input(`data-bind="marker" value="${esc(link.marker)}"`));
  else if (kind === "unknown") form = hint(`This directive could not be structured. Edit the SecLang in the panel. ${esc(link.error || "")}`);
  else form = ruleForm(ed, link);
  const previewBody = ed.seclang
    ? area(`id="seclang-input" rows="18" spellcheck="false"`, esc(seclangText(ed)))
    : `<pre class="pf-v6-c-code-block__pre studio-preview" id="seclang-preview">${esc(seclangText(ed))}</pre>`;
  return `<div class="studio-page">
    <div class="pf-v6-l-flex pf-m-align-items-center studio-toolbar">
      <div class="studio-stack">${button("pf-m-link", `data-action="back"`, `Back to ${esc(meta.title || "source")}`)}<p class="studio-kicker">${esc(meta.title || "")}${statusIconFor(state, doc)}${link.actions?.id ? ` · ${esc(link.actions.id)}` : ""}</p></div>
      <div class="pf-v6-l-flex pf-m-space-items-sm">
        ${!ed.isNew && doc && (kind === "rule" || kind === "action") && ruleCount(doc) > 1 ? moveControl(doc, { uid: ed.uid }, otherSources(state.ws, doc), true) : ""}
        ${ed.isNew ? "" : button("pf-m-secondary", `data-action="duplicate"`, "Copy to a new source")}
        ${kind === "rule" || kind === "action" ? button("pf-m-secondary", `data-action="download-editor"`, "Download YAML") : ""}
        ${ed.isNew ? "" : button("pf-m-danger", `data-action="delete-rule"`, "Remove")}
        ${button("pf-m-primary", `data-action="save"`, "Save rule")}
      </div>
    </div>
    <div class="studio-editor">
      <div class="studio-stack">
        ${kind === "rule" || kind === "action" ? formGroup(ed.isNew ? "Name" : "Message people will see in the audit log", input(`data-bind="msg" aria-label="${ed.isNew ? "Name" : "Message people will see in the audit log"}" placeholder="${ed.isNew ? "Name this rule" : "What does this rule catch?"}" value="${esc(link.actions.msg)}"`)) : `<h1 class="pf-v6-c-title pf-m-2xl">${esc(titleFor({ links: ed.links }))}${engineModeIcon(link.directive === "SecRuleEngine" ? link.argsRaw : "")}</h1>`}
        <p class="studio-sentence" id="live-sentence">${esc(sentence)}</p>
        <p class="pf-v6-c-helper-text" id="score-notes">${esc(scores.join(" "))}</p>
        ${errorLine("editor-error", ed.error)}
        ${form}
      </div>
      <aside class="studio-stack">
        ${codeBlock("SecLang", button("pf-m-link", `data-action="toggle-seclang"`, ed.seclang ? "Use the form" : "Edit SecLang"), previewBody)}
        ${replayPanel(state)}
      </aside>
    </div>
  </div>`;
}

function seclangText(ed) {
  if (ed.seclangDirty) return ed.seclangText;
  if (!ed.structuredDirty && ed.originalText) return ed.originalText;
  return serializeLinks(ed.links);
}

function ruleForm(ed, link) {
  const actions = link.actions;
  const outcome = outcomeOf(actions);
  const tokens = splitVarTokens(link.variablesRaw || "");
  const exact = new Set(tokens);
  const operator = link.operator || { name: "rx", arg: "", negated: false };
  const meta = opMeta(operator.name);
  const draft = ed.pendingScores?.["0"] || "";
  const redirect = actions.disruptive === "redirect" || actions.disruptive === "proxy" || actions.disruptiveValue;
  const editorPhases = phasePlan((ed.links || []).map((link) => link.variablesRaw || ""), { blocking: actions.disruptive !== "pass" && actions.disruptive !== "allow" });
  const targets = TARGETS.map((item) => {
    const related = tokens.some((token) => token !== item.token && token.replace(/^[&!]+/, "") === item.token);
    const mod = exact.has(item.token) ? "pf-m-blue" : related ? "pf-m-outline studio-related" : "pf-m-outline";
    return `<button type="button" class="pf-v6-c-label pf-m-compact ${mod}" data-action="toggle-target" data-token="${esc(item.token)}"><span class="pf-v6-c-label__content"><span class="pf-v6-c-label__text">${esc(item.label)}</span></span></button>`;
  }).join("");
  const counted = tokens.some((token) => {
    const base = token.replace(/^[&!]+/, "");
    return base !== token && TARGETS.some((item) => item.token === base);
  });
  const explained = (token) => {
    if (TARGETS.some((item) => item.token === token)) return true;
    const base = token.replace(/^[&!]+/, "");
    return base !== token && !base.includes(":") && TARGETS.some((item) => item.token === base);
  };
  const complex = tokens.some((token) => !explained(token));
  return `<div class="studio-stack">
    ${block("When it runs", phaseCards(editorPhases, actions.phase || editorPhases.required, "choose-phase"))}
    ${block("When and what happens", `<div class="studio-split">${formGroup("Severity in the log", severitySelect(actions, 0))}</div>${choiceGrid(OUTCOMES.map((item) => choice(outcome === item.id, `data-action="outcome" data-link="0" data-outcome="${item.id}"`, esc(item.label), esc(item.detail))))}${outcome === "deny" ? formGroup("HTTP status", input(`data-bind="status" data-link="0" value="${esc(actions.status || "403")}"`)) : ""}${redirect ? formGroup(actions.disruptive === "proxy" ? "Proxy target" : "Redirect target", input(`data-bind="disruptiveValue" data-link="0" value="${esc(actions.disruptiveValue || "")}" spellcheck="false"`)) : ""}`)}
    ${link.directive === "SecAction" ? "" : `${block("Where it looks", `<div class="studio-targets">${targets}</div>${counted ? hint("An outline means that place is counted or excluded in the expression.") : ""}${formGroup("Target expression", input(`class="studio-mono" data-bind="variables" data-link="0" value="${esc(link.variablesRaw)}" spellcheck="false"`))}${complex ? hint("This expression uses a count, an exclusion, or a selector. The field is what gets exported.") : ""}`)}
    ${block("What a match is", `${formGroup("Match", operatorSelect(operator, 0))}${meta.needsArg || operator.arg ? formGroup(operator.name === "rx" ? "Regular expression" : "Value", area(`data-bind="arg" data-link="0" rows="${operator.name === "rx" ? 5 : 2}" spellcheck="false" class="studio-mono"`, esc(operator.arg))) : ""}${meta.hint ? hint(esc(meta.hint)) : ""}${check(`data-bind="negated" data-link="0" ${operator.negated ? "checked" : ""}`, "Invert the match")}`)}`}
    ${transformBlock(actions, 0)}
    ${conditionBlock(ed)}
    ${block("Score and tags", `${scoreBlock(actions, 0, draft)}${tagEditor(actions.tags, "tag-input", "remove-tag", "add-tag", ed.pendingTag || "")}`)}
        ${block("Identity and log", `<div class="studio-split">${formGroup("Rule id", `<div class="pf-v6-l-flex pf-m-align-items-center pf-m-space-items-sm">${input(`data-bind="id" data-link="0" value="${esc(actions.id)}"`)}${button("pf-m-link pf-m-inline", `data-action="suggest-id"`, "Use a free id")}</div>`)}${formGroup("Version or CVE", input(`data-bind="ver" data-link="0" value="${esc(actions.ver)}" placeholder="custom/1 or CVE-2026-111497" autocomplete="off" spellcheck="false"`))}</div>${formGroup("Log detail", input(`data-bind="logdata" data-link="0" value="${esc(actions.logdata)}"`))}<div class="studio-split">${formGroup("Logging", select(`data-bind="log" data-link="0"`, `<option value="" ${actions.log === "" ? "selected" : ""}>Leave to the default action</option><option value="log" ${actions.log === "log" ? "selected" : ""}>Write a log line</option><option value="nolog" ${actions.log === "nolog" ? "selected" : ""}>Do not log</option>`))}${formGroup("Audit log", select(`data-bind="audit" data-link="0"`, `<option value="" ${actions.audit === "" ? "selected" : ""}>Default</option><option value="auditlog" ${actions.audit === "auditlog" ? "selected" : ""}>Include in the audit log</option><option value="noauditlog" ${actions.audit === "noauditlog" ? "selected" : ""}>Keep it out of the audit log</option>`))}</div><p class="pf-v6-c-helper-text" id="id-warning"></p>`)}
    ${block("More control", `${check(`data-bind="capture" data-link="0" ${actions.capture ? "checked" : ""}`, "Keep the matched text for the log message")}${check(`data-bind="multiMatch" data-link="0" ${actions.multiMatch ? "checked" : ""}`, "Try the match again after every transformation")}${formGroup("Skip the next rules", input(`data-bind="skip" data-link="0" value="${esc(actions.skip || "")}" inputmode="numeric"`))}${formGroup("Skip ahead to a marker", input(`data-bind="skipAfter" data-link="0" value="${esc(actions.skipAfter)}"`))}${formGroup("Engine controls, one per line", area(`data-bind="ctls" data-link="0" rows="3" spellcheck="false" class="studio-mono"`, esc((actions.ctls || []).join("\n"))))}${formGroup("Other instructions, one per line", area(`data-bind="other" data-link="0" rows="3" spellcheck="false" class="studio-mono"`, esc((actions.other || []).map((item) => (item.value ? `${item.key}:${item.value}` : item.key)).join("\n"))))}${hint("Controls look like <code>requestBodyProcessor=JSON</code>. Other instructions are passed through, for example <code>initcol:ip=%{remote_addr}</code> or <code>maturity:1</code>.")}`)}
  </div>`;
}

function transformBlock(actions, linkIndex) {
  const items = (actions.transforms || []).map((name, index) => {
    const label = TRANSFORMS.find((item) => item[0] === name)?.[1] || name;
    return `<li class="pf-v6-c-list__item"><span>${esc(label)}</span> ${button("pf-m-link pf-m-inline", `data-action="transform-up" data-link="${linkIndex}" data-index="${index}"`, "Up")} ${button("pf-m-link pf-m-inline", `data-action="transform-down" data-link="${linkIndex}" data-index="${index}"`, "Down")} ${button("pf-m-link pf-m-inline", `data-action="transform-remove" data-link="${linkIndex}" data-index="${index}"`, "Remove")}</li>`;
  }).join("");
  return block("Before comparing", `<ol class="pf-v6-c-list">${items || `<li class="pf-v6-c-list__item">${hint("No transformations. The raw value is compared.")}</li>`}</ol>${formGroup("Add a step", select(`data-action="transform-add" data-link="${linkIndex}"`, `<option value="">Choose…</option>${TRANSFORMS.map(([name, label]) => `<option value="${esc(name)}">${esc(label)}</option>`).join("")}`))}${hint("Order matters. URL-decode before you look for a payload, or the encoded form slips through.")}`);
}

function scoreBlock(actions, linkIndex = 0, draft = "") {
  const rows = (actions.setvars || []).map((entry, index) => `<div class="studio-name-line">${input(`data-setvar="${index}" data-link="${linkIndex}" value="${esc(entry)}" aria-label="Assignment ${index + 1}" spellcheck="false" class="studio-mono"`)}${button("pf-m-link pf-m-inline", `data-action="remove-score" data-link="${linkIndex}" data-index="${index}"`, "Remove")}</div>`).join("");
  return `${rows}${formGroup("Add points", select(`data-action="add-score" data-link="${linkIndex}"`, `<option value="">Choose…</option>${SCORE_PRESETS.map(([label, value]) => `<option value="${esc(value)}">${esc(label)}</option>`).join("")}`))}${formGroup("Or a custom assignment", input(`data-custom-score="1" data-link="${linkIndex}" value="${esc(draft)}" placeholder="tx.exploit_seen=1" spellcheck="false"`))}`;
}

function phaseSelect(actions, linkIndex) {
  const current = actions.phase || "";
  return select(`data-bind="phase" data-link="${linkIndex}"`, phaseChoices(current).map(([id, label]) => `<option value="${esc(id)}" ${id === current ? "selected" : ""}>${esc(label)}</option>`).join(""));
}

function operatorSelect(operator, linkIndex) {
  const choices = operatorChoices(operator.name);
  const known = choices.some((item) => item.name === (operator.name || ""));
  const head = known ? "" : `<option value="${esc(operator.name || "")}" selected>Choose an operator</option>`;
  return select(`data-bind="operator" data-link="${linkIndex}" data-rerender="1"`, `${head}${choices.map((item) => `<option value="${esc(item.name)}" ${item.name === operator.name ? "selected" : ""}>${esc(item.label)}</option>`).join("")}`);
}

function severitySelect(actions, linkIndex) {
  const known = ["", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO"];
  const extra = actions.severity && !known.includes(actions.severity) ? `<option value="${esc(actions.severity)}" selected>${esc(actions.severity)}</option>` : "";
  return select(`data-bind="severity" data-link="${linkIndex}"`, `${known.map((item) => `<option value="${item}" ${actions.severity === item ? "selected" : ""}>${item ? esc(severityInfo(item).label) : "Unset"}</option>`).join("")}${extra}`);
}

function chainHasExtras(actions) {
  return Boolean(
    actions.msg || actions.id || actions.phase || actions.severity || actions.ver || actions.logdata || actions.log || actions.audit
    || actions.status || actions.disruptive || actions.disruptiveValue || actions.skip || actions.skipAfter
    || actions.setvars?.length || actions.ctls?.length || actions.other?.length || actions.tags?.length
    || actions.capture || actions.multiMatch
  );
}

function chainFields(ed, link, index) {
  const actions = link.actions || {};
  const operator = link.operator || { name: "rx", arg: "", negated: false };
  const meta = opMeta(operator.name);
  const draft = ed.pendingScores?.[String(index)] || "";
  const disruptive = ["", "deny", "block", "pass", "allow", "drop", "redirect", "proxy"];
  if (actions.disruptive && !disruptive.includes(actions.disruptive)) disruptive.push(actions.disruptive);
  const foldKey = `chain:${ed.uid || "new"}:${index}`;
  const open = groupOpen({ folded: ed.folded }, foldKey, chainHasExtras(actions));
  const details = `<details class="studio-fold" data-fold="${esc(foldKey)}"${open ? " open" : ""}><summary>Actions on this condition</summary><div class="studio-fold__body studio-stack">
    ${formGroup("Message", input(`data-bind="msg" data-link="${index}" value="${esc(actions.msg || "")}"`))}
    <div class="studio-split">${formGroup("Rule id", input(`data-bind="id" data-link="${index}" value="${esc(actions.id || "")}"`))}${formGroup("When it runs", phaseSelect(actions, index))}</div>
    <div class="studio-split">${formGroup("Severity", severitySelect(actions, index))}${formGroup("Version or CVE", input(`data-bind="ver" data-link="${index}" value="${esc(actions.ver || "")}" spellcheck="false"`))}</div>
    ${formGroup("Log detail", input(`data-bind="logdata" data-link="${index}" value="${esc(actions.logdata || "")}"`))}
    <div class="studio-split">${formGroup("Logging", select(`data-bind="log" data-link="${index}"`, `<option value="" ${actions.log === "" || !actions.log ? "selected" : ""}>Leave to the default action</option><option value="log" ${actions.log === "log" ? "selected" : ""}>Write a log line</option><option value="nolog" ${actions.log === "nolog" ? "selected" : ""}>Do not log</option>`))}${formGroup("Audit log", select(`data-bind="audit" data-link="${index}"`, `<option value="" ${actions.audit === "" || !actions.audit ? "selected" : ""}>Default</option><option value="auditlog" ${actions.audit === "auditlog" ? "selected" : ""}>Include in the audit log</option><option value="noauditlog" ${actions.audit === "noauditlog" ? "selected" : ""}>Keep it out of the audit log</option>`))}</div>
    <div class="studio-split">${formGroup("Action", select(`data-bind="disruptive" data-link="${index}"`, disruptive.map((item) => `<option value="${esc(item)}" ${actions.disruptive === item ? "selected" : ""}>${item ? esc(item) : "None"}</option>`).join("")))}${formGroup("HTTP status", input(`data-bind="status" data-link="${index}" value="${esc(actions.status || "")}"`))}</div>
    ${formGroup("Redirect or proxy target", input(`data-bind="disruptiveValue" data-link="${index}" value="${esc(actions.disruptiveValue || "")}" spellcheck="false"`))}
    ${formGroup("Tags, one per line", area(`data-bind="tags" data-link="${index}" rows="3" spellcheck="false"`, esc((actions.tags || []).join("\n"))))}
    ${scoreBlock(actions, index, draft)}
    ${formGroup("Skip the next rules", input(`data-bind="skip" data-link="${index}" value="${esc(actions.skip || "")}"`))}
    ${formGroup("Skip ahead to a marker", input(`data-bind="skipAfter" data-link="${index}" value="${esc(actions.skipAfter || "")}"`))}
    ${check(`data-bind="capture" data-link="${index}" ${actions.capture ? "checked" : ""}`, "Keep the matched text")}
    ${check(`data-bind="multiMatch" data-link="${index}" ${actions.multiMatch ? "checked" : ""}`, "Try the match again after every transformation")}
    ${formGroup("Engine controls, one per line", area(`data-bind="ctls" data-link="${index}" rows="3" spellcheck="false" class="studio-mono"`, esc((actions.ctls || []).join("\n"))))}
    ${formGroup("Other instructions, one per line", area(`data-bind="other" data-link="${index}" rows="3" spellcheck="false" class="studio-mono"`, esc((actions.other || []).map((item) => (item.value ? `${item.key}:${item.value}` : item.key)).join("\n"))))}
  </div></details>`;
  return `${formGroup("Where", input(`class="studio-mono" data-bind="variables" data-link="${index}" value="${esc(link.variablesRaw)}" spellcheck="false"`))}${formGroup("Match", operatorSelect(operator, index))}${meta.needsArg || operator.arg ? formGroup("Value", area(`data-bind="arg" data-link="${index}" rows="2" spellcheck="false" class="studio-mono"`, esc(operator.arg || ""))) : ""}${check(`data-bind="negated" data-link="${index}" ${operator.negated ? "checked" : ""}`, "Invert the match")}${transformBlock(actions.transforms ? actions : { ...actions, transforms: [] }, index)}${details}${hint(esc(sentenceFor(link)))}`;
}

function conditionBlock(ed) {
  const extras = ed.links.slice(1).map((link, offset) => {
    const index = offset + 1;
    return `<div class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h3 class="pf-v6-c-title pf-m-md">Also require</h3>${button("pf-m-link", `data-action="remove-condition" data-link="${index}"`, "Remove")}</div><div class="pf-v6-c-card__body studio-stack">${chainFields(ed, link, index)}</div></div>`;
  }).join("");
  return block("Extra conditions", `${hint("Every condition has to match. This is a rule chain. Open Actions on this condition to edit its id, phase, tags, scores, and any other instruction stored on that line.")}${extras}${button("pf-m-secondary", `data-action="add-condition"`, "Add a condition")}`);
}

function configForm(link) {
  const spec = settingSpec(link.directive);
  if (spec?.choices) {
    return block(esc(CONFIG_TITLES[link.directive] || spec.directive), choiceGrid(spec.choices.map(([id, label, detail]) => choice(link.argsRaw === id, `data-action="engine" data-value="${esc(id)}"`, `${link.directive === "SecRuleEngine" ? engineModeIcon(id) : ""}${label}`, detail))));
  }
  if (/Access$/.test(link.directive) || /LimitAction$/.test(link.directive)) {
    return block(esc(CONFIG_TITLES[link.directive] || link.directive), formGroup("Value", input(`data-bind="argsRaw" value="${esc(link.argsRaw)}"`)));
  }
  return block(esc(CONFIG_TITLES[link.directive] || link.directive), formGroup("Value", area(`data-bind="argsRaw" rows="3"`, esc(link.argsRaw))));
}

function exceptionEditorHtml(state) {
  const ed = state.editor;
  return `<div class="studio-page">
    <div class="pf-v6-l-flex pf-m-align-items-center studio-toolbar"><div class="studio-stack">${button("pf-m-link", `data-action="back"`, "Back")}<p class="studio-kicker">Exception</p><h1 class="pf-v6-c-title pf-m-2xl">Ignore a field in selected rules</h1></div>${button("pf-m-primary", `data-action="save"`, "Save exception")}</div>
    <p class="studio-sentence">${esc(ed.ids.length)} rule${ed.ids.length === 1 ? "" : "s"} will skip ${esc(ed.target)}.</p>
    ${errorLine("editor-error", ed.error)}
    ${block("What to ignore", `${formGroup("Target", input(`class="studio-mono" id="ex-target" value="${esc(ed.target)}" spellcheck="false"`))}${hint("A leading ! removes that place from the rule. Example: <code>!REQUEST_COOKIES:_ga</code>")}${formGroup("Rule ids, one per line", area(`id="ex-ids" rows="8"`, esc(ed.ids.join("\n"))))}`)}
  </div>`;
}

function phaseCards(plan, selected, action) {
  const lead = plan.needsChoice
    ? "More than one phase can run this rule. Choose when it should run. The selected phase is the earliest that can see every condition, until you choose another. A dimmed phase is too early for one of the conditions."
    : "One phase can see every condition. A dimmed phase is too early.";
  const cards = plan.options.map((option) => {
    const label = `Phase ${esc(option.id)} · ${esc(option.label)}`;
    const detail = `${esc(option.detail)} ${esc(option.note)}`;
    if (!option.available) {
      return `<div class="pf-v6-l-grid__item"><div class="pf-v6-c-card studio-card studio-phase-card is-disabled" aria-disabled="true"><div class="pf-v6-c-card__body"><strong>${label}</strong><p>${detail}</p></div></div></div>`;
    }
    return choice(option.id === selected, `data-action="${action}" data-phase="${esc(option.id)}"`, label, detail);
  });
  return `${hint(lead)}${choiceGrid(cards)}`;
}

function curlBox(state) {
  return block("Block a copied request", `${hint("Paste the cURL copied from the browser network panel. The rule blocks that call: method, site, path, and query. Cookies and headers you set are included. Common browser headers such as User-Agent are left out. Remove a line if it should not be part of the match.")}${area(`id="curl-input" rows="6" spellcheck="false" class="studio-mono" placeholder="curl --url 'https://example.com/account.html?view=virtual_card'"`, esc(state.curlText || ""))}${errorLine("curl-error", state.curlError || "")}${button("pf-m-secondary", `data-action="curl-rule"`, "Create a blocking rule")}`);
}

function builderHtml(state) {
  const form = state.builder;
  const doc = form.docId ? findDoc(state.ws, form.docId) : null;
  const meta = doc ? sourceMeta(doc.name) : null;
  const preview = builderPreview(form);
  const phases = builderPhasePlan(form);
  const outcomes = [
    ["deny", "Block the request", "Stop it and return an HTTP status."],
    ["score", "Add to the score", "Block only when the anomaly total is already high."],
    ["log", "Log only", "Record the match and let the request through."],
  ];
  const rows = form.rows.map((row, index) => {
    const place = placeById(row.place);
    const compare = compareById(row.compare);
    const showName = place.names && row.scope !== "any";
    const slots = Array.isArray(row.names) && row.names.length ? row.names : [row.name || ""];
    const names = showName ? `<div class="pf-v6-c-form__group studio-names"><div class="pf-v6-c-form__group-label"><span class="pf-v6-c-form__label"><span class="pf-v6-c-form__label-text">${esc(place.nameLabel)}${slots.length > 1 ? "s" : ""}</span></span></div><div class="pf-v6-c-form__group-control studio-stack">${slots.map((slot, slotIndex) => `<div class="studio-name-line">${input(`data-build="name" data-index="${index}" data-slot="${slotIndex}" value="${esc(slot)}" placeholder="${esc(place.namePlaceholder)}" aria-label="${esc(place.nameLabel)} ${slotIndex + 1}"`)}${slots.length > 1 ? button("pf-m-link pf-m-inline", `data-action="remove-name" data-index="${index}" data-slot="${slotIndex}"`, "Remove") : ""}</div>`).join("")}${button("pf-m-link pf-m-inline", `data-action="add-name" data-index="${index}"`, `Add another ${esc(place.nameNoun)}`)}${hint(place.id === "header" ? "Any of these names can match. Content-Encoding and Accept-Encoding each get their own line." : "Any of these names can match.")}</div></div>` : "";
    return `${index ? `<p class="studio-and">and</p>` : ""}
      <div class="studio-match">
        <div class="studio-match-line">
          ${formGroup("Where", select(`data-build="place" data-index="${index}"`, PLACES.map((item) => `<option value="${item.id}" ${item.id === row.place ? "selected" : ""}>${esc(item.label)}</option>`).join("")))}
          ${place.names ? `<div class="pf-v6-c-form__group"><div class="pf-v6-c-form__group-label"><span class="pf-v6-c-form__label"><span class="pf-v6-c-form__label-text">Which</span></span></div><div class="pf-v6-c-form__group-control"><div class="pf-v6-c-toggle-group"><div class="pf-v6-c-toggle-group__item"><button class="pf-v6-c-toggle-group__button${row.scope !== "any" ? " pf-m-selected" : ""}" type="button" data-action="builder-scope" data-scope="named" data-index="${index}"><span class="pf-v6-c-toggle-group__text">Named</span></button></div><div class="pf-v6-c-toggle-group__item"><button class="pf-v6-c-toggle-group__button${row.scope === "any" ? " pf-m-selected" : ""}" type="button" data-action="builder-scope" data-scope="any" data-index="${index}"><span class="pf-v6-c-toggle-group__text">Any</span></button></div></div></div></div>` : ""}
        </div>
        ${names}
        <div class="studio-match-line">
          ${formGroup("Matches", select(`data-build="compare" data-index="${index}"`, COMPARES.map((item) => `<option value="${item.id}" ${item.id === row.compare ? "selected" : ""}>${esc(item.label)}</option>`).join("")))}
          ${compare.needsValue ? formGroup("Value", input(`data-build="value" data-index="${index}" value="${esc(row.value)}" placeholder="${esc(valuePlaceholder(row))}"`), "studio-value") : ""}
          ${button("pf-m-link pf-m-inline", `data-action="remove-match" data-index="${index}"`, "Remove")}
        </div>
      </div>`;
  }).join("");
  const saved = doc && form.uid ? findPiece(doc, form.uid) : null;
  const canDelete = Boolean(saved && isStudioRule(doc.name, saved.links?.[0]?.actions?.tags || []));
  const examples = `<div class="pf-v6-l-flex pf-m-space-items-sm">${BUILDER_EXAMPLES.map((item) => button("pf-m-secondary", `data-action="builder-example" data-example="${esc(item.id)}"`, esc(item.label))).join("")}</div>`;
  return `<div class="studio-page">
    ${pageHead(meta ? `${esc(meta.title)}${statusIconFor(state, doc)}` : "New rule", form.isNew ? "Match a value and block it" : "Edit this match", "Choose the place the way you would describe it. A header named User-Agent equals curl. A response body match runs when the response is available. Every line has to match.", button("pf-m-link", `data-action="back"`, "Back"))}
    <div class="studio-editor">
      <div class="studio-stack">
        <p class="studio-sentence" id="builder-sentence">${esc(builderSentence(form))}</p>
        ${curlBox(state)}
        ${examples}
        <div class="studio-stack">${rows}</div>
        ${button("pf-m-secondary", `data-action="add-match"`, "Add another condition")}
        ${block("When it runs", phaseCards(phases, phases.phase, "builder-phase"))}
        ${block("What should happen", `${choiceGrid(outcomes.map(([id, label, detail]) => choice(form.outcome === id, `data-action="builder-outcome" data-outcome="${id}"`, label, detail)))}${form.outcome === "deny" ? formGroup("HTTP status", input(`data-build="status" value="${esc(form.status || "403")}"`)) : ""}${formGroup("Version or CVE", input(`data-build="version" value="${esc(form.version || "custom/1")}" placeholder="custom/1 or CVE-2026-111497" autocomplete="off" spellcheck="false"`))}${tagEditor(builderTags(form), "builder-tag-input", "remove-builder-tag", "add-builder-tag", form.pendingTag || "")}${formGroup("Name", input(`data-build="message" value="${esc(form.message)}" placeholder="Name this rule" aria-label="Name" autocomplete="off"`))}`)}
        ${errorLine("builder-error", form.error)}
        <div class="pf-v6-l-flex pf-m-space-items-sm">${button("pf-m-primary", `data-action="save-builder"`, form.isNew ? "Create rule" : "Save rule")}${button("pf-m-secondary", `data-action="download-builder"`, "Download YAML")}${button("pf-m-secondary", `data-action="builder-advanced"`, "Open the full editor")}${canDelete ? button("pf-m-danger", `data-action="delete-owned" data-doc="${esc(doc.id)}" data-id="${esc(form.uid)}"`, "Delete rule") : ""}</div>
        ${hint("The full editor is for transforms, anomaly points, and rules that are already more than a match.")}
      </div>
      <aside class="studio-stack">
        ${codeBlock("SecLang preview", "", `<pre class="pf-v6-c-code-block__pre studio-preview${preview.ready ? "" : " is-placeholder"}" id="builder-preview">${esc(preview.text || "The rule appears here when each condition has a value.")}</pre>`)}
        <p class="pf-v6-c-helper-text" id="builder-phase">${esc(preview.phase)}</p>
        ${replayPanel(state)}
      </aside>
    </div>
  </div>`;
}

function composeHtml(state) {
  const doc = state.view.docId ? findDoc(state.ws, state.view.docId) : null;
  const meta = doc ? sourceMeta(doc.name) : null;
  const cards = RECIPES.map((recipe) => `<button class="pf-v6-c-card pf-m-clickable studio-card" type="button" data-action="recipe" data-recipe="${esc(recipe.id)}"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-card__title-text">${esc(recipe.title)}</h2></div><div class="pf-v6-c-card__body"><p>${esc(recipe.detail)}</p></div></button>`).join("");
  return `<div class="studio-page">${pageHead(meta ? esc(meta.title) : "New rule", "What kind of rule?", "Pick a starting point, or paste a request copied from the browser. You can change every field before it is saved.")}<div class="studio-stack">${curlBox(state)}</div><div class="pf-v6-l-gallery pf-m-gutter">${cards}</div></div>`;
}

function incidentHtml(state) {
  const form = state.incident;
  const style = patchStyle(form);
  const places = [
    ["url", "URL"],
    ["path", "Path only"],
    ["args", "Parameters"],
    ["headers", "Headers"],
    ["cookies", "Cookies"],
    ["body", "Raw body"],
    ["files", "Upload names"],
  ];
  const previewState = incidentPreview(form);
  const placeChips = places.map(([id, label]) => `<label class="pf-v6-c-label pf-m-compact ${form.places[id] ? "pf-m-blue" : "pf-m-outline"}"><input class="studio-check" type="checkbox" data-incident="place:${id}" ${form.places[id] ? "checked" : ""} /><span class="pf-v6-c-label__content"><span class="pf-v6-c-label__text">${esc(label)}</span></span></label>`).join("");
  const fields = Array.isArray(form.fields) ? form.fields : [];
  const fieldRows = fields.map((field, index) => {
    const kind = FIELD_KINDS.find((item) => item.id === field.kind) || FIELD_KINDS[0];
    const compare = field.compare || "equals";
    return `${index ? `<p class="studio-and">${fieldJoiner(fields[index - 1], field)}</p>` : ""}
      <div class="studio-match">
        <div class="studio-match-line">
          ${formGroup("Where", select(`data-field="kind" data-index="${index}" aria-label="Where ${index + 1}"`, FIELD_KINDS.map((item) => `<option value="${item.id}" ${item.id === (field.kind || "header") ? "selected" : ""}>${esc(item.label)}</option>`).join("")))}
          ${formGroup("Name", input(`data-field="name" data-index="${index}" value="${esc(field.name || "")}" placeholder="${esc(index === 0 ? "Accept-Encoding" : kind.placeholder)}" aria-label="Name ${index + 1}"`))}
        </div>
        <div class="studio-match-line">
          ${formGroup("Matches", select(`data-field="compare" data-index="${index}" aria-label="Matches ${index + 1}"`, VALUE_COMPARES.map((item) => `<option value="${item.id}" ${item.id === compare ? "selected" : ""}>${esc(item.label)}</option>`).join("")))}
          ${formGroup("Value", input(`data-field="value" data-index="${index}" value="${esc(field.value || "")}" placeholder="${kind.id === "header" ? "br" : "value"}" aria-label="Value ${index + 1}"`), "studio-value")}
          ${button("pf-m-link pf-m-inline", `data-action="remove-field" data-index="${index}"`, "Remove")}
        </div>
      </div>`;
  }).join("");
  const approach = choiceGrid([
    ["value", "Match a value", "Accept-Encoding equals br. Content-Encoding can be the next line."],
    ["payload", "Search for a payload", "A snippet or a pattern that can show up in several places."],
  ].map(([id, label, detail]) => choice(style === id, `data-action="incident-approach" data-approach="${id}"`, label, detail)));
  const valueMatch = `<div class="studio-stack">${fieldRows}${button("pf-m-link pf-m-inline", `data-action="add-field"`, "Add another header, cookie, or parameter")}</div>${hint("Each line is one field and the value to block. Add Accept-Encoding and Content-Encoding when either header can carry br.")}`;
  const payloadMatch = `<div class="studio-targets">${placeChips}</div>${choiceGrid([["phrases", "Exact snippets", "Each snippet is escaped and joined into one pattern."], ["regex", "A regular expression", "For a signature you already wrote."], ["sqli", "Looks like SQL injection", "No value to type."], ["xss", "Looks like scripting", "No value to type."]].map(([id, label, detail]) => choice(form.mode === id, `data-action="incident-mode" data-mode="${id}"`, label, detail)))}${form.mode === "regex" ? formGroup("Regular expression", area(`data-incident="regex" rows="4" spellcheck="false" class="studio-mono"`, esc(form.regex))) : ""}${form.mode === "phrases" ? `<div id="phrases" class="studio-stack">${form.phrases.map((phrase, index) => formGroup(`Snippet ${index + 1}`, input(`data-phrase="${index}" value="${esc(phrase)}"`))).join("")}</div>${button("pf-m-secondary", `data-action="add-phrase"`, "Add another snippet")}${check(`data-incident="ignoreCase" ${form.ignoreCase ? "checked" : ""}`, "Ignore letter case")}` : ""}`;
  return `<div class="studio-page">
    ${pageHead("Virtual patch", "Stop an attack the current rules miss", "Name the attack, then say which header, cookie, or parameter has the bad value. For brotli, the Accept-Encoding header equals br. Studio writes the rule and places it below the engine configuration.", button("pf-m-link", `data-action="back"`, "Back"))}
    <div class="studio-editor">
      <div class="studio-stack">
        <p class="studio-sentence" id="incident-sentence">${esc(incidentSentence(form))}</p>
        ${block("The threat", `${formGroup("CVE or short name", input(`data-incident="identifier" value="${esc(form.identifier)}" placeholder="CVE-2025-12345"`))}${formGroup("What is happening", input(`data-incident="summary" value="${esc(form.summary)}" placeholder="Brotli encoding is abused"`))}`)}
        ${block("What to match", `${approach}${style === "value" ? valueMatch : payloadMatch}`)}
        ${block("Limit it to some requests", `<div class="studio-split">${formGroup("Path starts with", input(`data-incident="pathPrefix" value="${esc(form.pathPrefix)}" placeholder="/optional"`))}${formGroup("HTTP method is", input(`data-incident="method" value="${esc(form.method)}" placeholder="POST"`))}</div>${hint("Leave both blank to block every request whose header matches. Use these only when the attack is limited to one path or one method.")}`)}
        ${block("What should happen", choiceGrid([["deny", "Block now", "Return 403. Right for an active exploit."], ["score", "Add to the score", "Block only if the anomaly total is already high."], ["log", "Log only", "Watch the signature before you enforce it."]].map(([id, label, detail]) => choice(form.outcome === id, `data-action="incident-outcome" data-outcome="${id}"`, label, detail))))}
        ${errorLine("incident-error", form.error)}
        <div class="pf-v6-l-flex pf-m-space-items-sm">${button("pf-m-primary", `data-action="save-incident"`, "Add this virtual patch")}${button("pf-m-secondary", `data-action="download-incident"`, "Download YAML")}</div>
      </div>
      <aside class="studio-stack">
        ${codeBlock("SecLang preview", "", `<pre class="pf-v6-c-code-block__pre studio-preview${previewState.ready ? "" : " is-placeholder"}" id="incident-preview">${esc(previewState.text || "The rule appears here after you name the header and enter the value.")}</pre>`)}
        <p class="pf-v6-c-helper-text" id="incident-phase">${esc(previewState.phase)}</p>
      </aside>
    </div>
  </div>`;
}

function mergePanel(state) {
  const entries = state.mergeEntries || [];
  if (entries.length < 2) return "";
  const plan = mergeFileYaml(entries);
  const rows = entries.map((entry, index) => {
    const names = fileSourceOrder(parseWorkspace(entry.yaml));
    const listed = names.length ? names.map((name) => `<code>${esc(name)}</code>`).join(", ") : "no sources";
    return `<div class="pf-v6-c-data-list__item" role="listitem"><div class="pf-v6-c-data-list__item-row"><div class="pf-v6-c-data-list__item-content"><div class="pf-v6-c-data-list__cell"><span class="pf-v6-c-badge pf-m-read">${index + 1}</span></div><div class="pf-v6-c-data-list__cell"><strong>${esc(entry.name)}</strong><div class="pf-v6-c-helper-text">${listed}</div></div></div><div class="pf-v6-c-data-list__item-action">${button("pf-m-link pf-m-inline", `data-action="move-file" data-dir="-1" data-index="${index}"`, "Up")} ${button("pf-m-link pf-m-inline", `data-action="move-file" data-dir="1" data-index="${index}"`, "Down")}</div></div></div>`;
  }).join("");
  const result = plan.sources.length ? plan.sources.map((name) => `<code>${esc(name)}</code>`).join(", ") : "no sources";
  return `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Open files</h2>${hint("Merge keeps each file's rule set order. The first file's sources run first. Move a file up or down to change that.")}<div class="pf-v6-c-data-list" role="list">${rows}</div>${hint(`One rule set <code>${esc(plan.rulesetName)}</code> will run ${result}.`)}${button("pf-m-primary", `data-action="merge-files"`, "Merge into one rule set")}</section>`;
}

function applyControl(state) {
  if (!state.clusterWritable || !state.clusterNamespace) {
    if (state.clusterLoaded && state.clusterNamespace) return hint(`Namespace ${esc(state.clusterNamespace)} is read-only. This rule set cannot be applied.`);
    return "";
  }
  const label = engineActionText(state.clusterEngine, state.clusterNamespace);
  const engine = state.clusterEngine;
  const detail = engine ? `Apply rule set ${engine.ruleset || "rules"} for engine ${engine.name}${engine.targetName ? ` on ${engine.targetType || "Gateway"} ${engine.targetName}` : ""}.` : `Apply these rules to namespace ${state.clusterNamespace}.`;
  return button("pf-m-primary", `data-action="apply-namespace" aria-label="${esc(detail)}"`, esc(label));
}

function orderHtml(state) {
  const panel = mergePanel(state);
  const apply = applyControl(state);
  const ruleset = ruleSetDoc(state);
  const engine = state.clusterEngine;
  const wasm = button("pf-m-secondary", `data-action="export-wasm" title="Download an Istio WasmPlugin in this order. Core Rule Set files are referenced from the Wasm image so Kubernetes can store the object."`, "Export WasmPlugin");
  if (engine && !ruleset) {
    return `<div class="studio-page">${pageHead(`${esc(engine.name)}`, "Rule set is missing", `Engine ${esc(engine.name)} protects ${esc(engine.targetType || "Gateway")} ${esc(engine.targetName || "an unnamed target")} with rule set ${esc(engine.ruleset || "unknown")}. That rule set is not in this namespace.`, wasm)}${panel}</div>`;
  }
  if (!ruleset) {
    return `<div class="studio-page">${pageHead("", "Rule set order", "A RuleSet tells the operator which sources to compile, from top to bottom.", `${wasm}${button("pf-m-primary", `data-action="create-ruleset"`, "Create a rule set from these sources")}${apply}`)}${panel}</div>`;
  }
  const byName = new Map(state.ws.docs.filter((doc) => doc.kind === "RuleSource").map((doc) => [doc.name, doc]));
  const listed = new Set(ruleset.sources.map((item) => item.name));
  const missing = state.ws.docs.filter((doc) => doc.kind === "RuleSource" && !listed.has(doc.name));
  const rows = ruleset.sources.map((item, index) => {
    const doc = byName.get(item.name);
    const meta = sourceMeta(item.name);
    const count = doc ? ruleCount(doc) : 0;
    const bundled = count > 1 ? chip(`${count} rules, one source`, "score") : "";
    return `<div class="pf-v6-c-data-list__item studio-in" role="listitem"><div class="pf-v6-c-data-list__item-row"><div class="pf-v6-c-data-list__item-content"><div class="pf-v6-c-data-list__cell"><span class="pf-v6-c-badge pf-m-read">${index + 1}</span></div><div class="pf-v6-c-data-list__cell"><strong>${esc(meta.title)}</strong> ${statusIconFor(state, doc || { kind: "RuleSource", name: item.name })} ${chip("Runs", "ok")} ${bundled}<div class="pf-v6-c-helper-text">${esc(item.name)}${doc ? "" : " · missing source"}</div></div></div><div class="pf-v6-c-data-list__item-action">${button("pf-m-link pf-m-inline", `data-action="move" data-dir="-1" data-index="${index}"`, "Up")} ${button("pf-m-link pf-m-inline", `data-action="move" data-dir="1" data-index="${index}"`, "Down")} ${button("pf-m-link pf-m-inline", `data-action="drop-source" data-index="${index}"`, "Remove")}</div></div></div>`;
  }).join("");
  const extras = missing.map((doc) => {
    const count = ruleCount(doc);
    const label = count > 1 ? `Add ${sourceMeta(doc.name).title} (${count} rules)` : `Add ${sourceMeta(doc.name).title}`;
    return button("pf-m-secondary", `data-action="add-source" data-name="${esc(doc.name)}"`, esc(label));
  }).join("");
  const lede = engine
    ? `Engine ${esc(engine.name)} runs rule set ${esc(ruleset.name)} on ${esc(engine.targetType || "Gateway")} ${esc(engine.targetName || "its target")}. Sources run from top to bottom. Engine setup belongs first. Detection rules follow. The blocking decision belongs after the rules that add points.`
    : "Engine setup belongs first. Detection rules follow. The blocking decision belongs after the rules that add points. A rule you add is placed below the engine configuration so it runs after setup.";
  const head = engine
    ? pageHead(`${esc(engine.name)} · ${esc(engine.targetType || "Gateway")} ${esc(engine.targetName || "target")}`, `${esc(ruleset.name)}${statusIconFor(state, ruleset)}`, lede, `${wasm}${apply}`)
    : pageHead(`${esc(ruleset.name)}${statusIconFor(state, ruleset)}`, "Rules run from top to bottom", lede, `${wasm}${apply}`);
  return `<div class="studio-page">${head}
    ${panel}
    <div class="pf-v6-c-data-list" role="list">${rows}</div>
    ${extras ? `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Not in the rule set</h2>${hint("These sources are in the file but the operator will not compile them until they are listed.")}<div class="pf-v6-l-flex pf-m-space-items-sm">${extras}</div></section>` : ""}
    ${dataSection(state, ruleset)}
    ${otherRulesets(state, ruleset)}</div>`;
}

function otherRulesets(state, current) {
  const others = (state.ws?.docs || []).filter((doc) => doc.kind === "RuleSet" && doc !== current);
  if (!others.length) return "";
  const bound = new Map((state.clusterEngines || []).filter((engine) => engine.ruleset).map((engine) => [engine.ruleset, engine]));
  const rows = others.map((doc) => {
    const engine = bound.get(doc.name);
    const where = engine ? ` · ${engine.name} on ${engine.targetType || "Gateway"} ${engine.targetName || ""}` : "";
    const open = engine ? ` ${button("pf-m-link pf-m-inline", `data-action="select-engine" data-engine="${esc(engine.name)}"`, "Use this engine")}` : "";
    return `<li>${esc(doc.name)}${statusIconFor(state, doc)}${esc(where)}${open}</li>`;
  }).join("");
  return `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Other rule sets</h2><ul class="pf-v6-c-list">${rows}</ul></section>`;
}

function dataSection(state, ruleset) {
  const docs = (state.ws?.docs || []).filter((doc) => doc.kind === "RuleData");
  const listed = new Set((ruleset?.data || []).map((item) => item.name));
  const rows = docs.map((doc) => {
    const on = listed.has(doc.name);
    const files = doc.files.length === 1 ? "1 file" : `${doc.files.length} files`;
    return `<div class="pf-v6-c-data-list__item${on ? " studio-in" : " studio-out"}" role="listitem"><div class="pf-v6-c-data-list__item-row"><div class="pf-v6-c-data-list__item-content"><div class="pf-v6-c-data-list__cell"><strong>${esc(doc.name)}</strong>${statusIconFor(state, doc)} ${chip(on ? "Loaded" : "Not loaded", on ? "ok" : "warn")}<div class="pf-v6-c-helper-text">${files}</div></div></div><div class="pf-v6-c-data-list__item-action">${button("pf-m-link pf-m-inline", `data-nav="data" data-id="${esc(doc.id)}"`, "Open")} ${button("pf-m-link pf-m-inline", `data-action="toggle-data" data-name="${esc(doc.name)}"`, on ? "Remove from rule set" : "Add to rule set")}</div></div></div>`;
  }).join("");
  const missing = [...listed].filter((name) => !docs.some((doc) => doc.name === name));
  const missingNote = missing.length ? hint(`Listed on the rule set, and not in this namespace: ${missing.map((name) => `<code>${esc(name)}</code>`).join(", ")}.`) : "";
  return `<section class="studio-stack"><h2 class="pf-v6-c-title pf-m-xl">Phrase lists</h2>${hint("Reference data is a RuleData object. The rule set loads it so <code>@pmFromFile</code> can read the file names.")}${rows ? `<div class="pf-v6-c-data-list" role="list">${rows}</div>` : hint("None yet.")}${missingNote}<div class="pf-v6-l-flex pf-m-space-items-sm">${button("pf-m-primary", `data-action="create-data"`, "Add phrase list")}</div></section>`;
}

function dataMembership(state, doc) {
  const ruleset = ruleSetDoc(state);
  if (!ruleset) return hint("Open a rule set to load this phrase list.");
  const on = (ruleset.data || []).some((item) => item.name === doc.name);
  const title = on
    ? `On ${ruleset.name}. The operator loads these files for @pmFromFile.`
    : `Not on ${ruleset.name}. These files stay unused until you add this list.`;
  return `<div class="pf-v6-c-alert ${on ? "pf-m-success" : "pf-m-warning"}" aria-label="${on ? "On the rule set" : "Not on the rule set"}"><p class="pf-v6-c-alert__title">${esc(title)}</p><div class="pf-v6-c-alert__action">${button("pf-m-secondary", `data-action="toggle-data" data-name="${esc(doc.name)}"`, on ? "Remove from rule set" : "Add to rule set")}</div></div>`;
}

function dataCreateHtml(state) {
  const ruleset = ruleSetDoc(state);
  const where = ruleset
    ? `The list is added to rule set ${esc(ruleset.name)}. A rule reads a file with <code>@pmFromFile</code> and the file name.`
    : "The list is saved in this workspace. Add it to a rule set when one is open. A rule reads a file with <code>@pmFromFile</code> and the file name.";
  return `<div class="studio-page">${pageHead("Reference data", "Add a phrase list", where)}
    <div class="pf-v6-c-form studio-stack">
      ${formGroup("Name", input(`id="data-name" placeholder="Blocked words"`))}
      ${formGroup("File name", input(`id="data-file" placeholder="blocked-words.data"`))}
      ${hint("This is the name a rule passes to @pmFromFile.")}
      ${formGroup("Phrases", area(`id="data-phrases" class="studio-mono" spellcheck="false"`, ""))}
      ${hint("One phrase per line. A trailing slash matches that path and everything under it.")}
      <div class="pf-v6-l-flex pf-m-space-items-sm">${button("pf-m-primary", `data-action="save-data"`, "Add phrase list")}${button("pf-m-link", `data-nav="overview"`, "Cancel")}</div>
    </div></div>`;
}

function dataHtml(state) {
  const doc = state.ws.docs.find((item) => item.kind === "RuleData" && (!state.view.docId || item.id === state.view.docId)) || state.ws.docs.find((item) => item.kind === "RuleData");
  if (!doc) return dataCreateHtml(state);
  const file = doc.files.find((item) => item.uid === state.view.fileUid) || doc.files[0];
  const buttons = doc.files.map((item) => navButton(item.uid === file?.uid, `data-action="open-file" data-id="${esc(doc.id)}" data-file="${esc(item.uid)}"`, esc(item.name), item.text.split("\n").length, false)).join("");
  const text = file ? (file.dirty ? file.generated : file.text) : "";
  return `<div class="studio-page">${pageHead(`RuleData · ${esc(doc.name)}${statusIconFor(state, doc)}`, "Phrase lists", `Rules that use <code>@pmFromFile</code> read these names. A line is a phrase. A trailing slash matches that path and everything under it.`, button("pf-m-secondary", `data-action="create-data"`, "Add phrase list"))}
    ${dataMembership(state, doc)}
    <div class="studio-data"><nav class="pf-v6-c-nav" aria-label="Phrase lists"><ul class="pf-v6-c-nav__list" role="list">${buttons}</ul></nav>
      <div class="studio-stack">${file ? `<h2 class="pf-v6-c-title pf-m-xl">${esc(file.name)}</h2>${area(`id="data-text" class="studio-mono" data-file="${esc(file.uid)}" data-doc="${esc(doc.id)}" spellcheck="false"`, esc(text))}` : hint("This list has no files yet.")}
        <h2 class="pf-v6-c-title pf-m-xl">Add a file</h2>
        ${formGroup("File name", input(`id="data-new-file" placeholder="blocked-words.data"`))}
        ${formGroup("Phrases", area(`id="data-new-phrases" class="studio-mono" spellcheck="false"`, ""))}
        ${button("pf-m-secondary", `data-action="add-data-file" data-id="${esc(doc.id)}"`, "Add file")}
      </div>
    </div></div>`;
}
