# detection-rules

Sigma rules for Linux and Windows hosts, mapped to MITRE ATT&CK (v20 names), each with the false
positives to expect. They are written from public technique documentation and are all
`status: experimental`: they have not been tuned against production telemetry, so expect to adjust
filters before alerting on them.

## Layout

```text
rules/
├── linux/
│   ├── process_creation/     # Sysmon for Linux / auditd EXECVE
│   ├── auditd/               # needs the watches in docs/auditd/lab.rules
│   ├── file_event/
│   └── network_connection/
└── windows/
    ├── process_creation/     # Sysmon EID 1 / Security 4688 with command line
    ├── builtin/              # Security and System channels
    └── powershell/           # script block logging (4104)
tools/
├── validate_rules.py         # repo conventions (fields, ids, tags, selections)
└── coverage.py               # writes docs/coverage.md
```

Coverage per tactic and technique: [docs/coverage.md](docs/coverage.md).
Writing conventions: [docs/rule-style.md](docs/rule-style.md).

## Using the rules

Convert them with [sigma-cli](https://github.com/SigmaHQ/sigma-cli) to the query language of your SIEM,
for example:

```bash
pip install -r requirements.txt
sigma plugin install splunk
sigma convert -t splunk -p sysmon rules/windows/process_creation/
```

The Linux auditd rules expect the audit keys from `docs/auditd/lab.rules`.

## Checks

```bash
make install     # pyyaml + sigma-cli
make validate    # tools/validate_rules.py + sigma check
make coverage    # regenerate docs/coverage.md
```

CI runs the same checks on every pull request and fails if `docs/coverage.md` is out of date.

## License

MIT
