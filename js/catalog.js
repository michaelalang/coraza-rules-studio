import { roleOf } from "./seclang.js";

export const SOURCE_META = {
  "base-rules": {
    title: "Engine setup",
    chapter: "Foundation",
    blurb: "Turns the firewall on, reads request bodies, and writes the audit log.",
  },
  "request-901-initialization": {
    title: "Defaults",
    chapter: "Foundation",
    blurb: "Fills in scores, the paranoia level, and allowed protocol values when nothing else set them.",
  },
  "request-905-common-exceptions": {
    title: "Early exceptions",
    chapter: "Foundation",
    blurb: "Removes known false positives before the detection rules run.",
  },
  "request-911-method-enforcement": {
    title: "HTTP methods",
    chapter: "Protocol",
    blurb: "Allows only the methods you expect.",
  },
  "request-913-scanner-detection": {
    title: "Scanners",
    chapter: "Protocol",
    blurb: "Spots security scanners by their user agent and behavior.",
  },
  "request-920-protocol-enforcement": {
    title: "Protocol checks",
    chapter: "Protocol",
    blurb: "Rejects malformed requests: bad headers, encoding, and sizes.",
  },
  "request-921-protocol-attack": {
    title: "Protocol attacks",
    chapter: "Protocol",
    blurb: "Catches HTTP request smuggling and header injection.",
  },
  "request-922-multipart-attack": {
    title: "Upload attacks",
    chapter: "Protocol",
    blurb: "Checks multipart bodies used by file uploads.",
  },
  "request-930-application-attack-lfi": {
    title: "Local file access",
    chapter: "Attacks",
    blurb: "Stops attempts to read files from the server, such as /etc/passwd.",
  },
  "request-931-application-attack-rfi": {
    title: "Remote file access",
    chapter: "Attacks",
    blurb: "Stops attempts to make the server fetch a remote file.",
  },
  "request-932-application-attack-rce": {
    title: "Command injection",
    chapter: "Attacks",
    blurb: "Stops shell commands hidden in parameters, headers, and cookies.",
  },
  "request-933-application-attack-php": {
    title: "PHP injection",
    chapter: "Attacks",
    blurb: "Stops PHP code and PHP stream wrappers in user input.",
  },
  "request-934-application-attack-generic": {
    title: "Generic attacks",
    chapter: "Attacks",
    blurb: "Catches session and Node.js attacks that do not fit a single language.",
  },
  "request-941-application-attack-xss": {
    title: "Cross-site scripting",
    chapter: "Attacks",
    blurb: "Stops script and HTML injection in parameters, headers, and cookies.",
  },
  "request-942-application-attack-sqli": {
    title: "SQL injection",
    chapter: "Attacks",
    blurb: "Stops database queries hidden in user input, including libinjection checks.",
  },
  "request-943-application-attack-session-fixation": {
    title: "Session fixation",
    chapter: "Attacks",
    blurb: "Stops attempts to force a known session id onto a user.",
  },
  "request-944-application-attack-java": {
    title: "Java attacks",
    chapter: "Attacks",
    blurb: "Stops Java payloads such as Log4Shell lookups and serialization gadgets.",
  },
  "request-949-blocking-evaluation": {
    title: "Blocking decision",
    chapter: "Decisions",
    blurb: "Stops the request when the inbound anomaly score reaches the threshold.",
  },
  "request-999-common-exceptions-after": {
    title: "False-positive exceptions",
    chapter: "Decisions",
    blurb: "Tells specific rules to ignore cookies and fields that are safe in your app.",
  },
  "response-950-data-leakages": {
    title: "Data leakages",
    chapter: "Responses",
    blurb: "Watches responses for secrets and application errors.",
  },
  "response-951-data-leakages-sql": {
    title: "SQL errors",
    chapter: "Responses",
    blurb: "Stops database error messages from reaching the client.",
  },
  "response-952-data-leakages-java": {
    title: "Java errors",
    chapter: "Responses",
    blurb: "Stops Java stack traces from reaching the client.",
  },
  "response-953-data-leakages-php": {
    title: "PHP errors",
    chapter: "Responses",
    blurb: "Stops PHP errors and source from reaching the client.",
  },
  "response-954-data-leakages-iis": {
    title: "IIS errors",
    chapter: "Responses",
    blurb: "Stops IIS and ASP.NET errors from reaching the client.",
  },
  "response-955-web-shells": {
    title: "Web shells",
    chapter: "Responses",
    blurb: "Looks for web-shell output in responses.",
  },
  "response-956-data-leakages-ruby": {
    title: "Ruby errors",
    chapter: "Responses",
    blurb: "Stops Ruby on Rails errors from reaching the client.",
  },
  "response-959-blocking-evaluation": {
    title: "Response blocking",
    chapter: "Decisions",
    blurb: "Stops the response when the outbound anomaly score reaches the threshold.",
  },
  "response-980-correlation": {
    title: "Correlation",
    chapter: "Decisions",
    blurb: "Records the final scores so the audit log explains why a request matched.",
  },
  "coreruleset-data": {
    title: "Phrase lists",
    chapter: "Data",
    blurb: "Lists of shells, error strings, and file names used by the detection rules.",
  },
  "default-ruleset": {
    title: "Rule set order",
    chapter: "Assembly",
    blurb: "The order the operator compiles. Earlier sources run first.",
  },
  "header-limits": {
    title: "Header limits",
    chapter: "Your rules",
    blurb: "Blocks requests with too many headers, or headers that are too large.",
  },
};

export const CHAPTERS = ["Foundation", "Protocol", "Attacks", "Decisions", "Responses", "Your rules", "Data", "Assembly"];

export function isStudioRule(name, tags = []) {
  if (sourceMeta(name).chapter === "Your rules") return true;
  return tags.includes("custom") || tags.includes("virtual-patch");
}

export function sourceMeta(name) {
  if (SOURCE_META[name]) return SOURCE_META[name];
  if (String(name || "").startsWith("studio-learning-")) {
    return {
      title: "Learning mode",
      chapter: "Setup",
      blurb: "Logs matches and does not block or drop. The original block and drop actions stay in the rules.",
    };
  }
  const title = name
    .replace(/^request-\d+-/, "")
    .replace(/^response-\d+-/, "")
    .replace(/-/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
  return { title, chapter: "Your rules", blurb: "A rule source you imported or created." };
}

export function isBaseConfiguration(name, doc = null) {
  const text = String(name || "");
  if (sourceMeta(text).chapter === "Foundation") return true;
  const foundation = Object.entries(SOURCE_META).filter(([, meta]) => meta.chapter === "Foundation").map(([item]) => item);
  if (foundation.some((item) => text.startsWith(`${item}-`))) return true;
  const rules = (doc?.pieces || []).filter((piece) => piece.type === "rule");
  if (!rules.length) return false;
  let config = 0;
  let setup = 0;
  for (const piece of rules) {
    const role = roleOf(piece.links?.[0]);
    if (role === "config") config += 1;
    else if (role === "setup") setup += 1;
  }
  return config > 0 && config + setup >= rules.length - config - setup;
}

export const TARGETS = [
  { group: "Request", token: "REQUEST_URI", label: "Full URL" },
  { group: "Request", token: "REQUEST_FILENAME", label: "Path" },
  { group: "Request", token: "REQUEST_BASENAME", label: "File name" },
  { group: "Request", token: "QUERY_STRING", label: "Query string" },
  { group: "Request", token: "REQUEST_METHOD", label: "Method" },
  { group: "Parameters", token: "ARGS", label: "Parameter values" },
  { group: "Parameters", token: "ARGS_NAMES", label: "Parameter names" },
  { group: "Headers", token: "REQUEST_HEADERS", label: "All headers" },
  { group: "Headers", token: "REQUEST_HEADERS_NAMES", label: "Header names" },
  { group: "Headers", token: "REQUEST_HEADERS:User-Agent", label: "User-Agent" },
  { group: "Headers", token: "REQUEST_HEADERS:Referer", label: "Referer" },
  { group: "Cookies", token: "REQUEST_COOKIES", label: "Cookies" },
  { group: "Cookies", token: "REQUEST_COOKIES_NAMES", label: "Cookie names" },
  { group: "Body", token: "REQUEST_BODY", label: "Raw body" },
  { group: "Body", token: "XML:/*", label: "XML values" },
  { group: "Body", token: "FILES_NAMES", label: "Upload names" },
  { group: "Response", token: "RESPONSE_BODY", label: "Response body" },
  { group: "Response", token: "RESPONSE_HEADERS", label: "Response headers" },
  { group: "Response", token: "RESPONSE_STATUS", label: "Status code" },
];

export const OPERATORS = [
  { name: "detectSQLi", label: "Looks like SQL injection", needsArg: false, hint: "Uses libinjection. There is no pattern to write." },
  { name: "detectXSS", label: "Looks like cross-site scripting", needsArg: false, hint: "Uses libinjection. There is no pattern to write." },
  { name: "rx", label: "Matches a regular expression", needsArg: true, hint: "Regular expression, without surrounding slashes." },
  { name: "contains", label: "Contains this text", needsArg: true },
  { name: "pm", label: "Contains any of these phrases", needsArg: true, hint: "Separate phrases with spaces." },
  { name: "pmFromFile", label: "Matches a phrase from a data file", needsArg: true, hint: "File name from a RuleData object, for example lfi-os-files.data." },
  { name: "streq", label: "Is exactly this text", needsArg: true },
  { name: "eq", label: "Equals this number or text", needsArg: true },
  { name: "gt", label: "Is greater than", needsArg: true },
  { name: "ge", label: "Is at least", needsArg: true },
  { name: "lt", label: "Is less than", needsArg: true },
  { name: "le", label: "Is at most", needsArg: true },
  { name: "beginsWith", label: "Starts with", needsArg: true },
  { name: "endsWith", label: "Ends with", needsArg: true },
  { name: "within", label: "Is one of these values", needsArg: true, hint: "Separate values with spaces." },
  { name: "ipMatch", label: "IP address is in this list", needsArg: true },
  { name: "validateUtf8Encoding", label: "Is invalid UTF-8", needsArg: false },
  { name: "validateUrlEncoding", label: "Has invalid URL encoding", needsArg: false },
  { name: "validateByteRange", label: "Contains bytes outside this range", needsArg: true, hint: "Example: 32-126 for printable ASCII." },
  { name: "unconditionalMatch", label: "Always matches", needsArg: false },
];

export const TRANSFORMS = [
  ["none", "Start from the raw value"],
  ["lowercase", "Lowercase"],
  ["urlDecode", "URL-decode once"],
  ["urlDecodeUni", "URL-decode, including overlong encodings"],
  ["htmlEntityDecode", "Decode HTML entities"],
  ["jsDecode", "Decode JavaScript escapes"],
  ["cssDecode", "Decode CSS escapes"],
  ["base64Decode", "Base64-decode"],
  ["removeNulls", "Remove null bytes"],
  ["removeWhitespace", "Remove whitespace"],
  ["compressWhitespace", "Collapse whitespace"],
  ["replaceComments", "Strip SQL comments"],
  ["removeCommentsChar", "Remove comment characters"],
  ["utf8toUnicode", "Normalize UTF-8 to Unicode"],
  ["cmdLine", "Normalize a shell command"],
  ["normalizePath", "Normalize the path"],
  ["normalizePathWin", "Normalize a Windows path"],
  ["length", "Use the length instead of the value"],
  ["sha1", "SHA-1 hash"],
  ["hexEncode", "Hex-encode"],
];

export const PHASES = [
  ["1", "Request headers", "Runs before the body is read. Use this for the URL, headers, and cookies."],
  ["2", "Request body", "Runs after the body is available. Required for parameters and uploads."],
  ["3", "Response headers", "Runs when the response status and headers are ready."],
  ["4", "Response body", "Runs when the response body is available."],
  ["5", "Logging", "Runs while the audit log is written. Cannot block."],
];

export function operatorChoices(name) {
  const current = String(name || "");
  if (!current || OPERATORS.some((item) => item.name === current)) return OPERATORS;
  return [...OPERATORS, { name: current, label: `Custom @${current}`, needsArg: true, hint: "This operator is passed through as written." }];
}

export function phaseChoices(current) {
  const phase = String(current ?? "");
  const pairs = [["", "Unset — keep the default action"], ...PHASES.map(([id, label, detail]) => [id, `${label} — ${detail}`])];
  if (phase && !pairs.some(([id]) => id === phase)) pairs.push([phase, phase]);
  return pairs;
}

export const OUTCOMES = [
  { id: "deny", label: "Block now", detail: "Stop the request and return an HTTP status. Use this for an exploit you are sure about." },
  { id: "block", label: "Add to the score", detail: "The Core Rule Set style. The request is blocked only if the total reaches the threshold." },
  { id: "pass", label: "Continue", detail: "Record something, or make an exception, and keep evaluating later rules." },
  { id: "log", label: "Log only", detail: "Write a match to the log and let the request through. Useful while you watch a new signature." },
  { id: "allow", label: "Allow immediately", detail: "Accept the request and skip the remaining rules." },
  { id: "drop", label: "Drop the connection", detail: "Close the connection without a normal response." },
];

export const SCORE_PRESETS = [
  ["Critical points", "tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}"],
  ["Error points", "tx.inbound_anomaly_score_pl1=+%{tx.error_anomaly_score}"],
  ["Warning points", "tx.inbound_anomaly_score_pl1=+%{tx.warning_anomaly_score}"],
  ["Notice points", "tx.inbound_anomaly_score_pl1=+%{tx.notice_anomaly_score}"],
  ["Count as SQL injection", "tx.sql_injection_score=+%{tx.critical_anomaly_score}"],
  ["Count as cross-site scripting", "tx.xss_score=+%{tx.critical_anomaly_score}"],
  ["Count as command injection", "tx.rce_score=+%{tx.critical_anomaly_score}"],
];

export const RECIPES = [
  {
    id: "path",
    title: "Block a path",
    detail: "Take one URL offline. Runs on the headers, before the body is read.",
  },
  {
    id: "phrase",
    title: "Block a phrase",
    detail: "Stop a known payload in the URL and in parameters.",
  },
  {
    id: "sqli",
    title: "SQL injection check",
    detail: "The same libinjection check the Core Rule Set uses, scored as critical.",
  },
  {
    id: "xss",
    title: "Script injection check",
    detail: "Flag parameters that look like cross-site scripting and add them to the score.",
  },
  {
    id: "header",
    title: "Limit header size",
    detail: "Block a header, or all headers, once they pass a size you choose.",
  },
  {
    id: "blank",
    title: "Empty rule",
    detail: "Start from a block action and fill in every condition yourself.",
  },
];

export const CONFIG_TITLES = {
  SecRuleEngine: "Rule engine",
  SecRequestBodyAccess: "Read request bodies",
  SecRequestBodyLimit: "Request body limit",
  SecRequestBodyInMemoryLimit: "In-memory body limit",
  SecRequestBodyLimitAction: "Oversized request body",
  SecResponseBodyAccess: "Read response bodies",
  SecResponseBodyMimeType: "Response types to read",
  SecResponseBodyLimit: "Response body limit",
  SecResponseBodyLimitAction: "Oversized response body",
  SecAuditEngine: "Audit log",
  SecAuditLogType: "Audit log type",
  SecAuditLog: "Audit log destination",
  SecAuditLogFormat: "Audit log format",
  SecAuditLogParts: "Audit log sections",
  SecAuditLogRelevantStatus: "Statuses worth logging",
  SecAuditLogDir: "Audit log directory",
  SecAuditLogDirMode: "Audit log directory mode",
  SecAuditLogFileMode: "Audit log file mode",
  SecDataDir: "Persistent data directory",
  SecDefaultAction: "Default action",
  SecComponentSignature: "Rule set signature",
  SecServerSignature: "Server signature",
  SecWebAppID: "Application id",
  SecSensorID: "Sensor id",
  SecArgumentsLimit: "Argument limit",
  SecIgnoreRuleCompilationErrors: "Ignore compilation errors",
  SecRequestBodyNoFilesLimit: "Request body limit without files",
  SecResponseBodyMimeTypesClear: "Clear response types",
  SecDebugLog: "Debug log",
  SecDebugLogLevel: "Debug log level",
  SecUploadKeepFiles: "Keep uploaded files",
  SecUploadFileMode: "Upload file mode",
  SecUploadFileLimit: "Upload file limit",
  SecConnEngine: "Connection engine",
  SecConnReadStateLimit: "Connection read limit",
  SecConnWriteStateLimit: "Connection write limit",
  SecCollectionTimeout: "Collection timeout",
  SecPcreMatchLimit: "Regex match limit",
  SecPcreMatchLimitRecursion: "Regex recursion limit",
};

export function configCopy(directive, argsRaw) {
  const value = String(argsRaw || "").replace(/^"|"$/g, "");
  switch (directive) {
    case "SecRuleEngine":
      if (value === "On") return "Matching rules are enforced. A block or deny stops the request.";
      if (value === "DetectionOnly") return "Rules still match and log, but nothing is blocked.";
      if (value === "Off") return "Rules are not evaluated.";
      return `Rule engine is ${value}.`;
    case "SecRequestBodyAccess":
      return value === "On"
        ? "The engine reads request bodies, so parameter and upload rules can see them."
        : "Request bodies are not read. Body rules will not see POST data.";
    case "SecRequestBodyLimit":
      return `Request bodies larger than ${Number(value).toLocaleString("en-US")} bytes are rejected or truncated, depending on the limit action.`;
    case "SecResponseBodyAccess":
      return value === "On" ? "Response bodies are inspected for data leakages." : "Response bodies are not inspected.";
    case "SecResponseBodyMimeType":
      return `Only these response types are inspected: ${value}.`;
    case "SecAuditEngine":
      return value === "RelevantOnly"
        ? "The audit log records requests that matched a rule or returned an error status."
        : `Audit log mode is ${value}.`;
    case "SecAuditLogFormat":
      return `Audit entries are written as ${value}.`;
    case "SecDefaultAction":
      return `Unless a rule says otherwise, phase rules ${value}.`;
    case "SecComponentSignature":
      return `Rules report themselves as ${value}.`;
    default:
      return `${directive} ${value}`.trim();
  }
}
