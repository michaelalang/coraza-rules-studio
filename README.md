![Rule Studio](img/rule-studio-large.svg)

# Rule Studio

Rule Studio is a no-build vanilla ESM UI in `rules-studio/` for authoring Coraza operator CRs (`waf.k8s.coraza.io/v1alpha1`): RuleSource, RuleData, and RuleSet. SecLang stays out of the forms. Untouched rule text round-trips; only edited rules are regenerated.

## Version 0.0.10

0.0.10 adds the Engine settings page, the overview paranoia slider and Enforce, Watch, and Off controls, a kubeconfig chooser that can see `~/.kube/config`, and the standalone icon. The release notes are in [CHANGELOG.md](CHANGELOG.md) under v0.0.10.

## Run

Both images build from this branch. `Dockerfile.standalone` serves the studio and the cluster proxy. `Dockerfile.console` serves the OpenShift console plugin and the studio page that the console mounts.

```sh
podman build -f Dockerfile.standalone -t quay.io/rhn_support_milang/rules-studio:v0.0.10
podman build -f Dockerfile.console -t quay.io/rhn_support_milang/rules-studio:v0.0.10-ocp
podman run -d --name rules-studio --rm --replace -p 8080:8080 quay.io/rhn_support_milang/rules-studio:v0.0.10
```

## Layout

- `index.html`, `css/studio.css`, `js/app.js` — standalone shell, theme, files, clicks, persistence
- `index.console.html`, `js/app.console.js`, `js/views.console.js` — the same studio mounted by the OpenShift console
- `js/views.js` — standalone HTML
- `js/cr.js` — YAML CR parse and emit
- `js/seclang.js` — SecLang parse and serialize
- `js/builder.js`, `js/incident.js` — new rule and virtual patch
- `js/catalog.js`, `js/summary.js` — labels, chapters, English sentences
- `vendor/patternfly/` — PatternFly 6 CSS only (`pf-v6-c-*`). Dark theme class is `pf-v6-theme-dark` on `<html>`.
- Examples: `GET /examples/rules.yaml` and `/examples/headers.yml` from `tmp/rules/`

Browser state is `localStorage` key `rule-studio-v1`: `{ fileId, files: [{ id, name, yaml, view }] }`. Theme key is `rule-studio-theme`. Several open files can be switched. Import appends a file; it does not replace the current one.

## RuleSet behavior

A RuleSet lists RuleSource names, not SecRule ids. Every rule in a source runs or stops together.

When a RuleSet is loaded:

- Sources in it are marked **Runs**. Sources left out are marked **Does not run**, show **Off** in the sidebar, and appear under **Not in the rule set**.
- **Add to rule set** / **Remove from rule set** are on overview source cards and on single-rule cards. **Rule set order** still reorders, adds, and removes sources.
- A source with more than one rule is a bundle: a **One source** frame, cards marked **1 of N in this source**, and one button, **Remove source (N rules)** or **Add source (N rules)**. `headers.yml` is `header-limits` with `#10001` and `#10002`.

Per-rule YAML download (`injectYaml` in `js/cr.js`) is the RuleSource plus a RuleSet. A loaded RuleSet is copied and this source is inserted after `base-rules` if it was missing. With no RuleSet, the file contains `<name>-ruleset` listing only that source.

## Split a bundled rule

On each rule in a multi-rule source, and in the editor for that rule:

- **New RuleSource** calls `extractPiece`. The new name is `<source>-<id>` (for example `header-limits-10002`). If the original source is in the RuleSet, the new source is inserted immediately after it.
- **Add to source…** calls `movePiece` and the rule then follows that source’s membership.

An empty source is removed from the workspace and from every RuleSet. Unsaved editor changes must be saved before a move.

## Other behavior already in place

- Friendly rule builder: header, cookie, parameter, path, method, client address. Several header names with the same comparison share one OR rule.
- Virtual patch value mode is the default. Accept-Encoding equals `br` is a phase-1 `@streq` with `t:none`. Path and method are optional limits.
- Custom rules and virtual patches can be deleted. Deleting the last rule of a `virtual-patch-*` source removes that source from the RuleSet.
- Light/dark control is the sun/moon switch at the top-right of the masthead.
- Open files persist and can be switched.

## Screenshots

### Overview page
![Overview of loaded rules](pictures/overview.png)

### Details/Editor page
![Details/Editor of rules](pictures/details.png)

### Rulesets page
![Rulesets ordering and listing page](pictures/rulesets.png)

### Search context
![Search for context in all rules](pictures/search.png)

### Add or update a phrase list
![Add a phrase list and edit its file](pictures/create-update-phraselists.png)

### Phrase lists on the rule set
![Phrase lists loaded on the rule set](pictures/phraselists-to-rulesets.png)

### Switch bundled rules between scoring and blocking
![Block on match for a bundled source such as Command injection](pictures/switch-related-rules-to-score-or-block.png)


## Tests

17 parser tests and 5 builder tests, last run green, including:

- CRS byte-for-byte round trip when nothing is edited (28 RuleSources, one RuleData, one RuleSet)
- brotli value-mode virtual patch
- `injectYaml` keeps the loaded RuleSet and adds the new source after `base-rules`
- `extractPiece` / `movePiece` on the header-limits rules

