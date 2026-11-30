# Agent Instructions

Before starting any task in this repository:

1. Run `make agents/sync`. It writes the shared Plus3 IT instructions for this repository's tardigrade-ci version to `.agents/plus3it/AGENTS.md`.
2. Read `.agents/plus3it/AGENTS.md` and follow it together with this file. If the sync fails, tell the user, and don't guess the conventions.

These rules always apply, even without the shared instructions:

- Don't push, open pull requests, publish releases, or apply infrastructure changes unless the user asks. List those steps for a person in your final report.
- Don't edit files under `.agents/plus3it/`; they are generated and overwritten by the sync.

@.agents/plus3it/AGENTS.md


## Repository-specific

### Purpose

The `ash-linux` formula applies security hardening to Enterprise Linux 8 and 9 hosts. Its main states are `ash-linux.stig`, `ash-linux.iavm` and `ash-linux.vendor`. Each one includes a per-release directory, `ash-linux/el8/` or `ash-linux/el9/`. `ash-linux.stig` applies individual STIG findings from `STIGbyID/`. `ash-linux.vendor` runs `oscap xccdf eval --remediate` from `VendorSTIG/`, then undoes known problem settings in `scap_undos.sls`. `ash-linux.iavm` (`Nessus/`) only prints a notice and changes nothing. `map.jinja` maps Amazon Linux 2023 to the EL9 content. `test.yml` tests the three main states on EL 8 and 9. `integration.yml` builds AL2023, CentOS Stream 9, RHEL 8, RHEL 9 and OL 9.

### Formula-specific files

- `ash-linux/map.jinja`: sets `ver` from the `osmajorrelease` grain (2023 becomes 9). The main states use it to pick `el8` or `el9`.
- `ash-linux/el9/STIGbyID/TEMPLATE.sls` and `FINDING.sls.tpl`: templates for new EL9 STIG finding states. The templates, like most finding states, check the `ash-linux:lookup:skip-stigs` pillar list. Copy this pattern when you add a finding, and add the file to the `init.sls` of its `cat1`, `cat2` or `cat3` directory.
- `ash-linux/el9/RuleById/`: EL9 states named after Compliance As Code rules (`content_rule_*`), grouped by `high`, `medium` and `low`. No main state includes them.
- `ash-linux/el8/README_KnownFindings-*.md`: findings that typically remain after hardening EL8 hosts.
- `ash-linux/audit_load.sls` and `ash-linux/authconfig.sls`: standalone helper states. They are not in the `test.yml` matrix.
- `_modules/ash_linux.py` and `_states/ash_linux.py`: custom execution module and state module, both with the virtual name `ash`. They provide FIPS functions (`ash.fips_enable`, `ash.fips_disable`, `ash.fips_status`, and the `ash.fips_state` state). No state file in this repository uses them.
- `.pylintrc`: pylint settings for the Python modules. The `Makefile` exports `PYLINT_RCFILE` to point at it.
- `README_PillarContents.md`: explains the pillar keys under `ash-linux:lookup`. Update it with `pillar.example` when you add or change a key.
- `README.md` and `README_testing.md`: describe EL6 content and scripts (`setup.sh`, `policyrun.sh`) that are not in this repository. Do not use them as a guide to the current layout.

### Deviations from the salt-formula profile

- `pillar.example` and `tests/pillar/test-linux-main/main.sls` contain only comments. The test jobs therefore run with an empty pillar.
