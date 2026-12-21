# Rule conventions

## Files

- One rule per file, under `rules/<product>/<log source>/`.
- File name: `<category>_<os>_<what>.yml` in lowercase snake_case, for example
  `proc_creation_lnx_netcat_exec.yml`. Same prefixes as SigmaHQ (`proc_creation_`, `file_event_`,
  `net_connection_`, `lnx_auditd_`, `win_security_`, `posh_ps_`) so rules are easy to compare.
- `id` is a fresh UUID; never reuse one, even for a rewrite.

## Fields

- `status: experimental` until the rule has run against real telemetry for a while without noise;
  then `test`, and `stable` only when it has not needed changes.
- `tags`: at least one technique (`attack.tNNNN[.NNN]`) plus its tactic, with ATT&CK v20 names
  (`attack.stealth` / `attack.defense-impairment`, not the old `defense_evasion`).
- `falsepositives`: what will really trigger it in a normal environment. "Unknown" is not allowed;
  if nothing comes to mind, write "Unlikely".
- `level`: `informational` for context-only rules meant for correlation, `critical` only when a
  hit almost certainly means compromise (LSASS dump, NTDS copy, shadow copy deletion).

## Detection logic

- Name selections `selection_<what>` and filters `filter_main_<what>` (always applied) or
  `filter_optional_<what>` (environment specific, safe to drop).
- Prefer `endswith` on `Image` with the leading path separator (`/curl`, `\certutil.exe`) so
  `foo-curl` does not match.
- Keep command-line matches case-correct for Linux; Sigma backends handle Windows case-insensitively.

## Checks

`make validate` runs `tools/validate_rules.py` (repo conventions) and `sigma check`
(Sigma specification). CI runs the same on every pull request.
