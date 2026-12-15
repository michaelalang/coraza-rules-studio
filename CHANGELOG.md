# Changelog

## Unreleased

### Added

- The overview has a paranoia slider from 1 to 4. The chosen level sets detection paranoia and blocking paranoia together, so rules written for that level and below run and their scores can block. A detection value that copies the blocking level is left alone.
- The overview has Enforce, Watch, and Off buttons for the WAF mode, next to the paranoia slider.

### Changed

- Nested groups under Applied, Not assigned, and the other arrow sections are indented. The arrows stay.
- Standalone and the OpenShift console share the overview paranoia slider and WAF mode buttons.

## 2026-12-14

### Added

- Add a phrase list from Reference data. The list is a RuleData object with a file name and one phrase per line, and it is attached to the current rule set so `@pmFromFile` can read it.
- Rule set order lists phrase lists and can add or remove a list. Removing the last list clears `spec.data` and keeps the rest of the rule set.
- A bundled source such as Command injection can switch every scoring rule to blocking, and switch those rules back to anomaly scoring. **Block on match** denies with status 403. **Score on match** restores the score action. Setup and scaffolding rules stay as they are.
- Screenshots for creating a phrase list, attaching phrase lists to a rule set, and switching a bundled source between scoring and blocking.

### Changed

- Standalone and the OpenShift console share the phrase-list and bundle-switch behavior.
- A cluster save writes the RuleData and the RuleSet together. An existing rule set keeps fields the studio does not edit, such as `emptyRulesPolicy`.
