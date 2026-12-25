# Testing

> How the repository is tested before anything reaches a server: the offline suites, the static checks, the documentation gate and the optional browser and virtual-machine tests.

| | |
|---|---|
| **Audience** | Contributor · Integrator |
| **Components** | `run-tests.sh`, `tests/`, `tools/check-*.py`, `tools/ci-lint.sh`, `tests/browser/` |
| **Configuration** | `OMNI_TEST_PYTHON`, `requirements-dev.txt`, `requirements-lint.txt`, `ruff.toml`, `.shellcheckrc` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Writing tests](#writing-tests)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Every check in this page runs **offline**: no test contacts a deployed SIEM, a Graylog API, a mail relay or a vendor
console. External systems are replaced by fakes and synthetic fixtures. A contributor can therefore run the full suite
on a laptop, and the same suite gates every pull request.

There are five layers:

| Layer | Tool | What it catches |
|---|---|---|
| Byte-compilation | `python -m compileall` | Syntax errors in every Python package and tool |
| Manifest check | [`tools/check-manifest.py`](../tools/check-manifest.py) | A deployed file missing from the [deployment manifest](glossary.md#deployment-manifest), or a manifest line pointing to nothing |
| Documentation gate | [`tools/check-doc-links.py`](../tools/check-doc-links.py) and [`tools/check-docs.py`](../tools/check-docs.py) | Broken links and anchors, missing navigation footers, untagged code fences, incomplete Mermaid diagrams, internal data, non-English prose |
| Unit and contract tests | `pytest` on `tests/` and on `oms-ml/`, `oms-xdr/`, `oms-graph/` | Behavior of the services, engines, installers and console |
| Static analysis | [`tools/ci-lint.sh`](../tools/ci-lint.sh) | ShellCheck warnings not in the accepted baseline, blocking Ruff errors |

## How it works

```mermaid
flowchart LR
    DEV["Contributor change"] --> RT["run-tests.sh"]
    RT --> CA["compileall"]
    RT --> CM["check-manifest.py"]
    RT --> CL["check-doc-links.py"]
    RT --> CD["check-docs.py"]
    RT --> PT["pytest tests/"]
    RT --> PP["pytest oms-ml, oms-xdr, oms-graph"]
    DEV --> LINT["tools/ci-lint.sh<br/>ShellCheck + Ruff"]
    CA & CM & CL & CD & PT & PP --> RC{"exit code"}
    LINT --> RC
    RC -->|"0"| OK["Ready for review"]
    RC -->|"non-zero"| FIX["Fix and rerun"]

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class DEV src
    class RT,LINT ingest
    class CA,CM,CL,CD,PT,PP detect
    class RC proc
    class OK ui
    class FIX respond
```

`run-tests.sh` runs every step even when an earlier one fails, so one run reports all problems. It exits `0` only when
all steps pass and prints `All offline suites passed.`; otherwise it prints `Offline checks failed.` and exits `1`.
It exits `2` when no suitable Python interpreter or test dependency is found.

### The documentation gate

`tools/check-doc-links.py` resolves every relative link and every path mentioned in backticks in Markdown files and code
comments. `tools/check-docs.py` adds the rules of the documentation standard:

| Rule | Scope | Result |
|---|---|---|
| Relative links and `#anchors` resolve (GitHub slugs, explicit `id`/`name` attributes) | all Markdown | error |
| No internal address, no mailbox outside example domains, no denied word or host prefix | all Markdown | error, value masked in the output |
| No French prose | all Markdown except `README.fr.md` | error |
| Navigation footer `… Documentation hub …` as the last paragraph | `docs/*.md`, `docs/modules/*.md` (not the hub) | error |
| Every code fence declares a language; Mermaid flowcharts declare the seven shared class definitions | all Markdown | error |
| Pages planned by another workstream but not merged yet | listed in `PLANNED` in `check-doc-links.py` | warning |
| Legacy component documents awaiting migration | listed in `LEGACY` in `check-docs.py` | warning (anchors still checked) |

The denied words are stored as SHA-256 hashes, so the public check does not publish the list it protects. A site can
add its own words, host prefixes and address prefixes in a local deny-list (one entry per line), read from
`OMNI_DOCS_DENYLIST` or `/etc/omni-siem/docs-denylist.txt`. That file is ignored by Git.

## Configuration

| Key | Default | Description |
|---|---|---|
| `OMNI_TEST_PYTHON` | first of `.venv/bin/python`, `oms-ml/.venv/bin/python`, `python3` | Interpreter used by `run-tests.sh` |
| `requirements-dev.txt` | – | Test dependencies: `pytest` plus the `oms-ml` requirements (`numpy`, `scikit-learn`, `joblib`, `PyYAML`, `requests`) |
| `requirements-lint.txt` | – | Pinned `ruff` and `shellcheck-py` used by `tools/ci-lint.sh` |
| `ruff.toml` | – | Blocking Ruff rules |
| `.shellcheckrc`, `tools/shellcheck-baseline.txt` | – | Global ShellCheck exclusions and accepted findings |
| `SHELLCHECK`, `RUFF` | `shellcheck`, `ruff` | Binaries used by `tools/ci-lint.sh` |
| `OMNI_DOCS_DENYLIST` | `/etc/omni-siem/docs-denylist.txt` | Optional local deny-list for the documentation gate |

## Operating it

### 1. Prepare a test environment

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
```

### 2. Run the full offline suite

```bash
bash run-tests.sh
# or
make test
```

Expected end of output:

```text
docs check: 0 error(s), … warning(s), … legacy file(s) awaiting migration or translation.
… passed, … skipped in …s
All offline suites passed.
```

> [!IMPORTANT]
> Run the suite with `umask 022`. Some tests check the modes of generated files, and a restrictive umask makes them
> fail for reasons unrelated to the change.

### 3. Run a subset while iterating

```bash
.venv/bin/python -m pytest tests/test_deploy_engine.py -q
.venv/bin/python -m pytest tests -q -k "modules and not console"
.venv/bin/python tools/check-docs.py            # full report with warnings
.venv/bin/python tools/check-docs.py --quiet    # errors and summary only
```

### 4. Run the static analysis

```bash
.venv/bin/pip install -r requirements-lint.txt
bash tools/ci-lint.sh      # or: make lint
```

### 5. Optional: browser smoke tests

The console smoke tests serve `mobile/soc/` locally, answer every API call with synthetic data and drive Chromium.
They never contact a deployed SIEM.

```bash
pip install playwright
python -m playwright install chromium
python tests/browser/console_smoke.py --screenshots /tmp/console-shots
python tests/browser/modules_smoke.py
```

### 6. Optional: virtual-machine tests

`tools/test-ubuntu-vm.sh`, `tools/test-integration-vm.py` and `tools/test-adoption-vm.py` install or adopt a complete
platform on a disposable virtual machine. The integration and adoption tests sit behind an isolated-VM guard: without
`OMNI_ISOLATED_VM_TEST` in the environment they create no client and change nothing. The supported targets and the continuous-integration workflows are described in [Compatibility](compatibility.md).

## Writing tests

- Put tests in `tests/test_<area>.py`, or in the `tests/` directory of `oms-ml`, `oms-xdr` or `oms-graph` for those
  projects.
- Use synthetic data only: documentation-safe domains (`example.com`, `corp.example`), hosts (`dc01`, `ws-fin-042`),
  users (`alice`, `bob`) and RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). The pre-commit
  scan and the documentation gate reject real identifiers.
- Replace every network call with a fake. `tests/update_fakes.py` and the fixtures under `tests/fixtures/` show the
  pattern; `tests/conftest.py` loads the console backend without opening a socket.
- Test both the plan and the apply path of anything that changes a system, and assert that the plan path writes nothing.
- A numbered installer is run as a copy in the sandbox of `tests/installer_sandbox.py`: a closed `PATH` (links to
  harmless tools, fakes for `curl`, `install`, `chown`, `chmod`, `systemctl`, `sleep`, `mongosh`), a small stateful fake
  Graylog behind the fake `curl`, and the system paths of the copy rewritten to the temporary directory. Never run an
  installer of the checkout itself in a test.
- When a test needs a file written by the code under test, use `tmp_path` and pass the path explicitly; never write to
  `/etc` or `/var`.
- A new deployed file must be added to the manifest with `bash generer-manifeste.sh`; `check-manifest.py` fails otherwise.
  `bash generer-manifeste.sh --verifier` only reports differences.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Python required (or set OMNI_TEST_PYTHON).` | No interpreter found | Create `.venv` or export `OMNI_TEST_PYTHON` |
| `Missing test dependencies` | The selected interpreter lacks `pytest`, `numpy`, `scikit-learn`… | `pip install -r requirements-dev.txt` in that interpreter |
| Mode or permission assertions fail | Restrictive umask | `umask 022` before running |
| `check-manifest.py` reports a missing entry | New file under `deploye/sbin` or `deploye/systemd` | `bash generer-manifeste.sh` and commit the manifest |
| `check-docs.py` reports `French prose detected` | French paragraph in an English document | Translate it, or move French content to `README.fr.md` |
| `check-docs.py` reports a masked denied word | Real name, host or address in a document | Replace it with a documentation-safe example |
| ShellCheck reports a new finding | New warning-level issue | Fix it; add it to `tools/shellcheck-baseline.txt` only if it is a deliberate construct |

## Security notes

- Tests must never embed credentials, tokens, real alert samples or real identifiers. `scan-depot.sh` runs as a
  pre-commit hook and rejects secrets; the documentation gate rejects internal data in Markdown.
- The browser and virtual-machine tests run against synthetic data and disposable machines only.

## Related

- [Contributing](../CONTRIBUTING.md): branch, commit and review workflow.
- [Compatibility](compatibility.md): supported platforms and CI workflows.
- [Updating](updating.md): how a tested change reaches a server.

---
<p align="center"><a href="troubleshooting.md">← Previous: Troubleshooting</a> · <a href="README.md">Documentation hub</a> · <a href="glossary.md">Next: Glossary →</a></p>
