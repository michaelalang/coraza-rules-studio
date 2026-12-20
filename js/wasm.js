import { sourceMeta } from "./catalog.js";
import { slugify } from "./cr.js";
import { paranoiaLevel } from "./paranoia.js";
import { rulesTextFromPieces, suggestId } from "./seclang.js";

const WASM_URL = "oci://ghcr.io/corazawaf/coraza-proxy-wasm:latest";

function sourcesFor(ws, ruleset) {
  const docs = ws?.docs || [];
  if (ruleset) {
    return (ruleset.sources || [])
      .map((item) => docs.find((doc) => doc.kind === "RuleSource" && doc.name === item.name))
      .filter(Boolean);
  }
  return docs.filter((doc) => doc.kind === "RuleSource");
}

function sourceText(doc) {
  return rulesTextFromPieces(doc?.pieces || []).replace(/\r\n/g, "\n").trim();
}

function pieceText(piece) {
  if (piece?.dirty && piece.generated != null) return String(piece.generated).replace(/\r\n/g, "\n").trim();
  return String(piece?.text || "").replace(/\r\n/g, "\n").trim();
}

function dnsName(value) {
  const text = String(value || "").trim();
  if (!text) return "";
  if (/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(text) && text.length <= 63) return text;
  return slugify(text);
}

function labelValue(value, fallback) {
  const text = String(value || "").trim();
  if (/^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/.test(text) && text.length <= 63) return text;
  return slugify(text || fallback || "gateway");
}

function pluginName(engine, ruleset) {
  const base = engine?.targetName || engine?.name || ruleset?.name || "gateway";
  const named = /(?:^|-)waf$/i.test(base) ? base : `${base}-waf`;
  return slugify(named);
}

// Upstream CRS files are part of the Wasm image. Pasting them into the
// WasmPlugin makes metadata.annotations exceed the 256KB API limit.
export function isBundledCrs(name) {
  if (!/^(request|response)-\d+-/.test(String(name || ""))) return false;
  return sourceMeta(name).chapter !== "Your rules";
}

function crsInclude(name) {
  return `Include @owasp_crs/${String(name).toUpperCase()}.conf`;
}

// These files sit next to the Core Rule Set inside the Wasm image. A rule
// written into the plugin is compiled on its own, so a bare name such as
// unix-shell.data is not found. The @owasp_crs prefix is the image path.
const CRS_DATA_FILES = new Set([
  "iis-errors.data",
  "java-classes.data",
  "java-errors.data",
  "lfi-os-files.data",
  "php-config-directives.data",
  "php-errors-pl2.data",
  "php-errors.data",
  "php-function-names-933150.data",
  "php-function-names-933151.data",
  "php-variables.data",
  "restricted-files.data",
  "restricted-upload.data",
  "scanners-user-agents.data",
  "sql-errors.data",
  "ssrf.data",
  "unix-shell.data",
  "web-shells-asp.data",
  "web-shells-php.data",
  "windows-powershell-commands.data",
]);

function anchorCrsData(directive) {
  return String(directive).replace(
    /@(pmFromFile|pmf|ipMatchFromFile|ipMatchF)\s+(?:"([^"]*)"|'([^']*)'|([^\s"']+))/gi,
    (full, op, doubleQuoted, singleQuoted, bare) => {
      const file = doubleQuoted ?? singleQuoted ?? bare;
      if (!file || file.startsWith("@")) return full;
      const base = file.split(/[/\\]/).pop().toLowerCase();
      if (!CRS_DATA_FILES.has(base)) return full;
      const anchored = `@owasp_crs/${base}`;
      if (doubleQuoted != null) return `@${op} "${anchored}"`;
      if (singleQuoted != null) return `@${op} '${anchored}'`;
      return `@${op} ${anchored}`;
    },
  );
}

function crsOverrides(doc) {
  const lines = [];
  for (const piece of doc?.pieces || []) {
    if (piece.type !== "rule" || !piece.dirty) continue;
    const text = pieceText(piece);
    if (!text) continue;
    const id = String(piece.links?.[0]?.actions?.id || "").trim();
    if (id) lines.push(`SecRuleRemoveById ${id}`);
    lines.push(text);
  }
  return lines;
}

function logicalDirectives(text) {
  const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  const directives = [];
  let current = [];
  const flush = () => {
    const body = current.join("\n").trim();
    current = [];
    if (body) directives.push(body);
  };
  for (const line of lines) {
    if (!current.length && !line.trim()) continue;
    current.push(line);
    if (!/\\\s*$/.test(line)) flush();
  }
  flush();
  return directives;
}

function defaultActionPhase(directive) {
  const first = String(directive || "").split("\n")[0];
  if (!/^\s*SecDefaultAction\b/i.test(first)) return "";
  const phase = directive.match(/phase\s*:\s*([0-9])/i);
  return phase ? phase[1] : "";
}

// crs-setup.conf defines SecDefaultAction for phase 1 and phase 2. Coraza
// rejects a second definition of the same phase, which is what the engine
// setup file usually repeats.
function acceptDirective(directive, definedPhases) {
  const phase = defaultActionPhase(directive);
  if (!phase) return true;
  if (definedPhases.has(phase)) return false;
  definedPhases.add(phase);
  return true;
}

function pluginDirectives(ws, ruleset) {
  const sources = sourcesFor(ws, ruleset);
  const bundled = sources.some((doc) => isBundledCrs(doc.name));
  const definedPhases = new Set(bundled ? ["1", "2"] : []);
  const directives = [];
  const push = (text) => {
    for (const directive of logicalDirectives(text)) {
      if (!acceptDirective(directive, definedPhases)) continue;
      directives.push(anchorCrsData(directive));
    }
  };
  if (bundled) push("Include @recommended-conf\nInclude @crs-setup-conf");
  let openedCrs = false;
  for (const doc of sources) {
    if (!isBundledCrs(doc.name)) {
      push(sourceText(doc));
      continue;
    }
    if (!openedCrs) {
      openedCrs = true;
      const level = paranoiaLevel(ws, ruleset);
      const id = suggestId(ws?.docs || []);
      push(`SecAction "id:${id},phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=${level},setvar:tx.detection_paranoia_level=${level}"`);
    }
    push([crsInclude(doc.name), ...crsOverrides(doc)].join("\n"));
  }
  return directives;
}

function yamlDirective(directive) {
  const text = String(directive || "").replace(/\s+$/, "");
  if (!text.includes("\n") && !text.includes("'")) return `'${text}'`;
  if (!text.includes("\n")) return `'${text.replace(/'/g, "''")}'`;
  return `|\n${text.split("\n").map((line) => (line ? `          ${line}` : "")).join("\n")}`;
}

// Rule set order is preserved. Core Rule Set files are referenced from the
// Wasm image. Engine configuration, the paranoia level, edited rules, and
// rules you added are written in place.
export function wasmPluginYaml(ws, { ruleset = null, engine = null } = {}) {
  const directives = pluginDirectives(ws, ruleset);
  if (!directives.length) return "";
  const name = pluginName(engine, ruleset);
  const namespace = dnsName(engine?.namespace || ruleset?.namespace || "");
  const app = labelValue(engine?.targetName || engine?.name || ruleset?.name || "gateway", name);
  const lines = [
    "apiVersion: extensions.istio.io/v1alpha1",
    "kind: WasmPlugin",
    "metadata:",
    `  name: ${name}`,
  ];
  if (namespace) lines.push(`  namespace: ${namespace}`);
  lines.push(
    "spec:",
    "  imagePullPolicy: IfNotPresent",
    "  phase: AUTHN",
    "  pluginConfig:",
    "    default_directives: default",
    "    directives_map:",
    "      default:",
    ...directives.map((directive) => `        - ${yamlDirective(directive)}`),
    "    rules: |",
    ...directives.map((directive) => directive.split("\n").map((line) => (line ? `      ${line}` : "")).join("\n")),
    "  selector:",
    "    matchLabels:",
    `      app: ${app}`,
    `  url: ${WASM_URL}`,
  );
  return `${lines.join("\n")}\n`;
}
