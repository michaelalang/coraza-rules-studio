import { paranoiaCopy } from "./paranoia.js";

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const MODES = [
  ["On", "Enforce", "Matches can block."],
  ["DetectionOnly", "Watch", "Matches are logged and allowed."],
  ["Off", "Off", "Rules are not evaluated."],
];

export function wafControlsHtml({ mode, level, learning, icon }) {
  const current = ["On", "DetectionOnly", "Off"].includes(mode) ? mode : "";
  const selected = Number(level) || 1;
  const buttons = MODES.map(([id, label, detail]) => {
    const on = current === id;
    return `<div class="pf-v6-c-toggle-group__item"><button class="pf-v6-c-toggle-group__button${on ? " pf-m-selected" : ""}" type="button" data-action="waf-mode" data-value="${id}" title="${esc(detail)}" aria-pressed="${on ? "true" : "false"}"><span class="pf-v6-c-toggle-group__text">${icon ? icon(id) : ""} ${label}</span></button></div>`;
  }).join("");
  const ticks = [1, 2, 3, 4].map((n) => `<button class="studio-paranoia__tick${n === selected ? " is-selected" : ""}" type="button" data-action="paranoia-set" data-level="${n}" aria-label="Paranoia level ${n}" aria-pressed="${n === selected ? "true" : "false"}">${n}</button>`).join("");
  const watch = learning
    ? "Watch is active because learning mode is on. Enforce or Off turns learning off and uses the mode you pick."
    : "Enforce blocks matches. Watch logs them and allows the request. Off does not evaluate rules.";
  return `<section class="studio-controls" aria-label="WAF controls"><article class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-card__title-text">WAF mode</h2></div><div class="pf-v6-c-card__body studio-stack"><div class="pf-v6-c-toggle-group" role="group" aria-label="WAF mode">${buttons}</div><p class="pf-v6-c-helper-text">${esc(watch)}</p></div></article><article class="pf-v6-c-card"><div class="pf-v6-c-card__title"><h2 class="pf-v6-c-card__title-text">Paranoia level <span data-paranoia-value>${selected}</span></h2></div><div class="pf-v6-c-card__body studio-stack"><div class="studio-paranoia"><input type="range" min="1" max="4" step="1" value="${selected}" data-paranoia="level" aria-valuemin="1" aria-valuemax="4" aria-valuenow="${selected}" aria-label="Paranoia level"><div class="studio-paranoia__ticks">${ticks}</div></div><p class="pf-v6-c-helper-text">${esc(paranoiaCopy(selected))}</p></div></article></section>`;
}
