# Changelog

## Unreleased

## v0.0.10

### Added

- The Engine page lists settings. Configured settings stay on that page, and every engine setting that is not configured yet can be added. The setting is still saved in the engine configuration source.
- The overview has a paranoia slider from 1 to 4. The chosen level sets detection paranoia and blocking paranoia together, so rules written for that level and below run and their scores can block. A detection value that copies the blocking level is left alone.
- The overview has Enforce, Watch, and Off buttons for the WAF mode, next to the paranoia slider.
- The standalone page shows a Rule Studio icon in the browser tab and beside the name in the header. The larger mark is the head icon in the README.

### Changed

- The Kubernetes config file chooser lists every file, including `~/.kube/config`, which has no extension.
- Nested groups under Applied, Not assigned, and the other arrow sections are indented. The arrows stay.
- Standalone and the OpenShift console share the overview paranoia slider and WAF mode buttons.
- Build and run instructions use `v0.0.10` and `v0.0.10-ocp`.

## v0.0.9

### Added

- Export WasmPlugin downloads an Istio WasmPlugin for the current rule set. The directives stay in rule set order and are written as `directives_map`, which the Wasm image reads.

### Changed

- Core Rule Set files are `Include`s from the Wasm image, so the object stays under Kubernetes' 256KB annotation limit. Engine configuration, the paranoia level, edited rules, and rules you added are written in place. A source that is not on the rule set is left out.
- Phase 1 and phase 2 `SecDefaultAction` lines from the engine setup are omitted. `@crs-setup-conf` already defines those actions, and a second definition makes Coraza refuse the plugin. Later phases from the engine setup are kept.
- An edited rule that reads a Core Rule Set data file, such as `unix-shell.data`, uses `@owasp_crs/unix-shell.data`. That is the path of the file in the Wasm image.

## 2026-12-14

### Added

- Add a phrase list from Reference data. The list is a RuleData object with a file name and one phrase per line, and it is attached to the current rule set so `@pmFromFile` can read it.
- Rule set order lists phrase lists and can add or remove a list. Removing the last list clears `spec.data` and keeps the rest of the rule set.
- A bundled source such as Command injection can switch every scoring rule to blocking, and switch those rules back to anomaly scoring. **Block on match** denies with status 403. **Score on match** restores the score action. Setup and scaffolding rules stay as they are.
- Screenshots for creating a phrase list, attaching phrase lists to a rule set, and switching a bundled source between scoring and blocking.

### Changed

- Standalone and the OpenShift console share the phrase-list and bundle-switch behavior.
- A cluster save writes the RuleData and the RuleSet together. An existing rule set keeps fields the studio does not edit, such as `emptyRulesPolicy`.
