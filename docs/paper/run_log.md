# Run log – VulnHunterX experiment v3.3

Hand-written summary (plan.md §10.4). Raw per-call logs stay outside git; this file records paths and hashes.
`docs/paper/` is git-ignored: use `git add -f docs/paper/run_log.md` only on purpose.

## Day 1 – Wed 18 Nov 2026 – P0 Environment (set up 17 Nov, machine clock)

Status: environment and datasets ready. Not done: model pin, API key, storage decision (all need Tuannt).

### Toolchain (B0)
| Item | Value |
| --- | --- |
| Python | 3.12.10, venv `VulnHunterX_Paper/.venv` (git-ignored); `pip install -e ".[dev,benchmark]"` |
| Key packages | litellm 1.109.1, tree-sitter 0.26.1, pytest 9.2.0, ruff 0.17.5, mypy 2.4.1 |
| CodeQL CLI | 2.27.4 (bundle at `tools/codeql`, reused, not re-downloaded) |
| CodeQL query pack | `codeql/java-queries` 1.12.0; `codeql/java-all` 9.3.4; suite `codeql-suites/java-security-extended.qls` resolves to 124 queries |
| JDK | Temurin 21.0.13+9, `tools/jdk/jdk-21.0.13+9`, SHA-256 `a4dbaa05fca4bd89d84584e58c459bd732efebb1722af80ab13c6516832004f9` (checked against the Adoptium API value) |
| Activation | `. D:\Project\VulnHunterX\exp-data\scripts\env.ps1` |
| `vuln-hunter-x check-env` | CodeQL OK, tree-sitter OK. Semgrep/OpenGrep not installed (not needed: CodeQL only). No LLM key set |

CodeQL toolchain smoke (synthetic Java, no dataset): `database create --build-mode=none` rc 0 (46 s), `database analyze` with the suite rc 0 (~56 s), SARIF produced.
Seen: `java/relative-path-command` and `java/concatenated-command-line` alerts; SARIF CWE tags are `external/cwe/cwe-078` (3-digit, lower-case) → normalisation to `CWE-78` is required. **Not yet seen:** a taint-flow alert (`SqlTainted`/`ExecTainted`) with `codeFlows`; check on the OWASP scan (day 2).
`codeql resolve qlpacks` prints "found in N same-priority locations" warnings for the bundled packs (same versions, duplicated under `.codeql/libraries`). `resolve queries` and `database analyze` work regardless.

### Baseline tests, before any code change (commit `fdaec4a`, working tree = docs only)
| Suite | Result |
| --- | --- |
| `tests/` | **3904 passed, 2 failed, 214 skipped, 1 collection error** (74 s) |
| `benchmark/tests/` | **58 passed** (0.5 s) |

Command: `python -m pytest -o addopts='' -q -p no:cacheprovider --continue-on-collection-errors --basetemp=D:\t\main tests/`
Known baseline failures (environment, not code changes):
- `tests/test_recall_1192_services.py` collection error: needs `benchmarks/results/test_proj/1192/ground-truth.json` (git-ignored results dir, absent here).
- `tests/test_rule_profiles.py::TestCodeQLSuiteStacking::test_c_language_maps_to_cpp_custom_dir` and `tests/test_stage1_custom_rules.py::TestRunAnalysisExtraSuites::test_missing_extra_suite_filtered_out`: assert `endswith('cpp/suite.qls')` against a Windows `\` path.
Earlier attempts and why they differ: with pytest's default temp dir 523 tests errored (`PermissionError` on `...\Temp\pytest-of-<user>`); with a long `--basetemp` two `test_revpair_pipeline` tests failed with "Filename too long". Use a **short, existing** basetemp (`D:\t`).

### Datasets (outside git, `D:\Project\VulnHunterX\exp-data\datasets`)
| Dataset | Pin | Verified |
| --- | --- | --- |
| BenchmarkJava | `a452b3aafd232245d0753e54eb243d6651f8ef96` (Khoa's audit commit; not in v3.3, awaiting Tuannt, plan §9 #5) | `expectedresults-1.2.csv`: 1023 cases, 531 real / 492 not; sqli 272/232, cmdi 126/125, path 133/135 – exact match |
| Juliet Java 1.3 | zip SHA-256 `d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60` (prefix matches plan) | `.java` files: CWE23 724, CWE36 724, CWE78 724, CWE89 3682; `testcasesupport/` present – matches audit |
| Real-Vuln-Benchmark | `90c3221a83e44242b7b67555094349107c21283f` | see RealVuln below |
| ZeroFalse | `3ca00e44840c41cd479efce8b18fbaf8601e99e9` | OpenVuln CWE-22: 5 projects, 29 alerts = 23 true + 6 false; CWE-79: 2 projects, 29 false (out of scope) |
| WebGoat | `38096af4c90d74a770b1162edbd2259fcc03d20a` | equals RealVuln's pinned commit |
| VulnerableApp | `6f5aded1421a3bbd57733f54b6e06c20a75cfd89` | equals RealVuln's pinned commit |
| OpenVuln CWE-22 projects (`openvuln-projects/`) | `buggy_commit_id` from `Projects_info.csv`; also equals the tag commit for all 5 | spark `ce57dfb949`, undertow `4aa98c80fa`, DependencyCheck `c3b5b3c0d7`, zt-zip `bd3f3d77f3`, org.hl7.fhir.core `0b8e2c39841b51def04e29d3b745602517602d5b` |
| RealVuln Java targets (`realvuln-targets/`) | each repo's `commit_sha` from its `ground-truth.json`, fetched with `--depth 1` | 63/63 ok (24 human_authored + 39 llm_generated), HEAD == pinned for all; status in `realvuln-targets/clone_status.json`, script `exp-data/scripts/clone_realvuln_targets.py` |

Sizes on disk: BenchmarkJava 313M, Juliet 388M (plus the 77 MB zip in `_downloads/`), Real-Vuln-Benchmark 498M, ZeroFalse 34M, WebGoat 132M, VulnerableApp 176M, openvuln-projects 497M, realvuln-targets 1.3G. D: had about 96 GB free before the downloads.

Notes:
- hapifhir checkout needs `core.longpaths=true` (one test resource path is too long for Windows); set in that repo's local config.
- First hapifhir attempt used a SHA completed from a 10-character prefix instead of the CSV value, and failed; the final checkout uses the full value from `Projects_info.csv`.

### RealVuln counts (Java, 3 families), recomputed from ground truth
Using RealVuln's own family map (`config/cwe-families.json`: command_injection = CWE-78 **and CWE-77**):
- human_authored: 24 repos, 26 entries (SQLi 18, cmdi 4, path 4). Without WebGoat and VulnerableApp: 20 entries (SQLi 18, cmdi 1, path 1) in 22 repos – matches plan.
- llm_generated: 39 repos, 128 entries (SQLi 32, cmdi 49, path 47) – matches plan **only if the 3 `CWE-77` entries count as command injection** (46 are CWE-78). Plan §3 says "command injection (CWE-78)": the manifest must keep the source CWE and record this mapping.
- Only 6 of the 22 human-authored track repos hold in-scope entries (altoroj, dvja, easybuggy, javavulnerablelab, lamp-cloud, securityshepherd); the other 16 contribute only scanner alerts that the students label.

### Prior-use statement (plan §3.2 / v3.3 §3.2 "Khoa confirms on day 1")

Recorded 2026-11-17 from Khoa's own account given in the working session; Khoa is the author of the statement and Tuannt can contest it.

1. **No tuning run.** No run on OpenVuln or on the RealVuln Java repositories was used to tune, select or change any prompt, policy, question, rule, configuration or code of VulnHunterX. No run result influenced any such choice.
2. **Disclosed harness trials.** Five trial runs on OpenVuln exist in the earlier working clone `D:\Project\VulnHunterX\VulnHunterX` (`benchmarks/results/trial_*`, 12 Nov 2026 UTC). Two made real model calls (`trial_gemini`, `trial_gemini_lite`, on spark, undertow and DependencyCheck); three were dry runs. Their only purpose was to check that the tool and harness run. Khoa states they had no effect on the design, the code or the plans.
3. **This repository** (`exp-implementation`, from commit `0fafb5c`) is the experiment repository. It holds no run output and no results directory.
4. **No RealVuln Java run exists** on this machine.
5. **Handling.** Because the trials were not tuning, the plan's rule "a project used for tuning moves to development" does not trigger. All five OpenVuln CWE-22 projects stay in the real-application track. The paper discloses the trials in one sentence (suggested: "Before the study, the tool was smoke-tested on three OpenVuln CWE-22 projects with a different model; no result from those runs was used to tune the system."). The trial result files in the old clone are kept unchanged as evidence; do not delete them.

### Tree-sitter context for local copies (command checked on a throwaway copy)
`vuln-hunter-x prepare --local-path repos/java/<copy> --name <copy> --lang java --skip-db --backend treesitter` only works if `output/java/<copy>/` already holds a `*.sarif` file; otherwise it prints "No CodeQL databases or source repos found" and still exits 0. With a SARIF present it wrote `functions.csv`, `callers.csv`, `classes.csv` and needed no symlink (copy placed directly under `repos/java/`). Probe copy was deleted.

### Open at the end of Day 1
1. Model and pinned ID, API key (Tuannt). 2. Raw-result storage location (Tuannt). 3. OWASP commit confirmation. 4. Temperature policy (plan §9 #4). 5. Prior-use statement: recorded above. 6. Delivery process of plan §10 (Tuannt).

## Day 2 – Thu 19 Nov 2026 – P1 Data (run 17–18 Nov, machine clock)

Status: OWASP copy, scan and manifest done; development copies scanned and counted. No model call (0 runs). Code: branch `exp/day2-data-prep`, commit `9de3003`, draft PR #2 into `exp-implementation` (scripts under `scripts/exp/`, tests under `tests/test_exp_*.py`). Nothing in `src/` or `benchmarks/` changed. Outputs (copies, name maps, label map, SARIF, manifest) stay outside git under `exp-data/work/<copy>/`, `repos/` and `output/`; this file records hashes.
Config gate: passed. Open: OWASP commit `a452b3a` is used **provisionally** (Tuannt has not confirmed it, plan §9 #5); re-run B3b and B3a if he picks another.

### B3b – renamed OWASP copy (`repos/java/shopapp-java`)
- Source BenchmarkJava `a452b3aafd232245d0753e54eb243d6651f8ef96`, `src/main/java` only, without the three `report` files: 2763 files (2740 test cases, 23 helpers). No expected results, metadata, git history or resources.
- Every comment blanked (line numbers kept). `BenchmarkTestNNNNN` → random token (file, class and strings); `org.owasp.benchmark` → `com.acme.app`; the sub-packages `helpers`, `testcode`, `service` → neutral names derived from the seed (`ma6b65f`, `m18b4f2`, `mb6dbe9`; their own sub-folders such as `entities`, `filters`, `pojo` are unchanged); servlet paths → `/svc/<token>`; `benchmarkprops`, `benchmark.properties`, `Problem executing … TestCase` strings. `org.owasp.esapi` kept (whitelisted).
- Reading of v3.2 B3b: v3.3 §5.2 says "As v3.2"; v3.2 says "the package and folder names `org.owasp.benchmark` (including `helpers` and `testcode`) with neutral names". The sentence has two readings (prefix only, or sub-package names too). Khoa chose the strict one (sub-packages renamed). B3b and B3a were run twice (first prefix only, then strict); counts, alert set, toolchain and the 30% figure are identical, only paths and hashes differ. Hashes of the first run: `exp-data/work/_prev_readingB/`. Class names such as `DatabaseHelper` and `ThingFactory` are unchanged (v3.3 does not ask for it).
- Checks: case-insensitive leak search (`owasp|benchmark|test ?case|expectedresults|real vulnerability|sqli-|cmdi-|pathtraver|problem executing`) = 0 outside `org.owasp.esapi`; independent grep agrees; no directory or package named `helpers`/`testcode`/`service`; no file gained a parse error; every `com.acme.app.*` import resolves to a file; line count per file equals the source; no token collision; two builds with the same seed give the same tree hash.
- Left in the helpers of the original code (not labels of single cases): `insecureCmd.sh/.bat` (3 places in `Utils.java`) and `unsafe-inline` in a CSP header.
- Seed `vhx-owasp-v33-seed1`. Tree SHA-256 `42235aee3cd8e6f5bc9985965948b100e98019f2adfb6fcee8601b8da9989754`; `name_map.json` `51ba17d77eae2a9504beaa380f3d0de4450cd6b00f7204f596642d819c4eccc5`.

### B3a – CodeQL scan and manifest (OWASP)
- CodeQL CLI 2.27.4; `codeql/java-queries` 1.12.0; `codeql/java-all` 9.3.4; `codeql/threat-models` 1.1.1. Suite `java-security-extended`, `--build-mode=none`, CLI called directly.
- Probe on 60 files (20 per family) before the full scan: taint-flow alerts with `codeFlows` appear (`java/sql-injection` 14/14, `java/path-injection` 16/16, `java/command-line-injection` 8/8). Build mode none loses no taint source in this setup. This closes the day-1 open check.
- Full scan: **4163 alerts**, **2680 with `codeFlows`**; 3295 outside the three families; 59 `java/exec-tainted-environment` excluded and counted (`java/relative-path-command`: none in OWASP).
- Manifest (one alert per test case, rule with a data-flow path preferred, rule recorded): **809 entries = 488 genuine + 321 false alarms**. ZeroFalse reports 868 (531 + 337). The whole gap is the excluded rule: 531 − 488 = 43 and 337 − 321 = 16, together 59. These cases have no other alert. Not compared alert by alert with the ZeroFalse SARIF.

| Family | Genuine alerts / cases | False alarms / cases | Genuine cases without alert | False cases without alert |
| --- | --- | --- | --- | --- |
| SQLi | 272 / 272 | 207 / 232 | 0 | 25 |
| Command injection | 83 / 126 | 48 / 125 | 43 | 77 |
| Path traversal | 133 / 133 | 66 / 135 | 0 | 69 |
| **Total** | **488 / 531** | **321 / 492** | **43** | **171** |

- Share of genuine alerts whose data-flow path leaves the method that contains the sink (any step in another file, or outside that method's lines; definition set by Khoa, v3.3 does not define it): SQLi 200/272 (73.5%), cmdi 61/83 (73.5%), path 96/133 (72.2%), **total 357/488 = 73.2%**. Gate (≥ 30%) passed, so function-only stays a candidate. Every genuine alert has a data-flow path. Checked by hand on two samples (one leaving, one not).
- All 809 entries resolve to exactly one policy: `sql_injection_java` 479, `command_injection_java` 131, `path_access_java` 199 (no overlap error).
- Context (tree-sitter): 7515 functions, 72296 callers, 3643 classes.
- Hashes: SARIF `47235d8c145f0f4da642109d12509e3896921716eb0ef04303f3727f2b6ebecc`; `manifest.jsonl` `88ea0d48f965c6cc095d7379d5c44fe872c3696d2f204153f7bbf300af083bfa`.
- The manifest has the fields `source_case` (original test name) and `label`. It stays outside the copy; the B3c adapter must not pass these to anything the model reads (v3.3 §3.6).

### Development tier
- **Juliet Java 1.3** (`repos/java/suite-java`): CWE89, CWE78, CWE23, CWE36 (5854 files) + `testcasesupport/` (10) = 5864 files. Label map made before any edit from the line ranges of every `bad*` and `good*` method; file-name rule for `_81_bad` / `_81_good*`; 5854 cases; three files checked by hand. On-disk redaction, consistent across the repo: comments blanked; methods `bad*`/`good*`, classes, files and folders containing `CWE…`, and `testcases` renamed; `Benign, fixed string` replaced. Leak search = 0. Seed `vhx-juliet-v33-seed1`. Because `AbstractTestCase` declares `bad`/`good`, each replaced name still stands for one label across the repo (consistency required by v3.3).
  Hashes: tree `91332a1a270a288b38e5cfa0ee50520bb6832fe04572de1c03b7b1a2b97058d1`, `name_map.json` `8c591bd8dbdf73d03a707353573319703db83fd279e65721b73ba7cc037cfc62`, `label_map.json` `515478a5339656844600a3826c3ac429dbde1c5c707c50c99a2eb7dc29bbe1f1`, SARIF `168b93e43f91871dfda98243579f4dd85f4f52ffe9187ebf4dae7a40acd0b7a8`. Context: 25820 / 196499 / 5960.
- **WebGoat `38096af`, VulnerableApp `6f5aded`**: copies without `.git` (tree `5a809dc105e04db5e05935e093774e31465e8b5b667607aff57063f21bd88c80`, `d3911643b79171a7a00b9f65c2736b9c440101cd5b8b946abf7920c4af23ce87`); SARIF `7db898c0b551ce0d4bc8f1388203d0401d966c4bc73170bc7541f2ae788878b5`, `620ec261e8408b12f60424d7c7079ab2b285c1a64213357badce708d2b870f15`. Context (functions / callers / classes): 1388 / 10998 / 434 and 1370 / 8578 / 173.

Alerts by source × family × label (Juliet by `bad`/`good` line range; apps: genuine = matches a RealVuln entry with the same file, line range and family; other alerts are unlabelled, not false alarms):

| Source | Family | Genuine | False alarm | Unlabelled |
| --- | --- | --- | --- | --- |
| Juliet | SQLi | 2220 | 1140 | – |
| Juliet | cmdi | 444 | 240 | – |
| Juliet | path (CWE23 + CWE36) | 1332 | **36** (in 12 files) | – |
| WebGoat | path | 1 | – | 15 |
| WebGoat | SQLi | 0 | – | 16 |
| VulnerableApp | cmdi | 2 | – | 0 |
| VulnerableApp | path | 1 | – | 4 |
| VulnerableApp | SQLi | 0 | – | 11 |

- Juliet: 81 alerts outside the three families were left out; none lies outside both `bad*` and `good*`. VulnerableApp: 2 `java/relative-path-command` alerts excluded and counted.
- RealVuln entries in the three families: WebGoat cmdi 1 and path 2 (path 1 flagged, cmdi not); VulnerableApp cmdi 2 and path 1 (all flagged). Neither app has a SQLi entry.
- Pooled rule (v3.3 §2: fewer than 20 development false alarms in a family → the "Decided share" check is computed on the three families pooled): the path family has 36 false-alarm alerts but only 12 cases. By cases (one alert per case, as the development manifest will do) it is below 20, so the pooled rule is likely to apply; by raw alerts it is not. Decided when the development manifest is built (B3c, 100 cases per family); handwritten cases and student labels may add false alarms.

### Checks
- Full `tests/`: 3926 passed, 2 failed, 214 skipped, 1 collection error (day-1 baseline: 3904 passed, same 2 failures, same collection error). 22 new tests, no new failure. `ruff check` and `git diff --check` clean.
- Commands (from the repo root after `. ..\exp-data\scripts\env.ps1`): `python -m scripts.exp.b3b_owasp_copy --benchmark-dir <BenchmarkJava> --pin a452b3aafd232245d0753e54eb243d6651f8ef96 --out repos/java/shopapp-java --work-dir <exp-data>/work/shopapp-java --seed vhx-owasp-v33-seed1 --force`; `python -m scripts.exp.b3a_scan_manifest scan …` and `… manifest …`; `python -m scripts.exp.dev_data_prep juliet|app-copy …`; `python -m scripts.exp.count_dev_alerts …`; `vuln-hunter-x prepare --local-path repos/java/<copy> --name <copy> --lang java --skip-db --backend treesitter` for the four copies.

### Open at the end of Day 2
1. OWASP commit confirmation (provisional `a452b3a`). 2. Accept 488 genuine alerts instead of 531 (the excluded rule `java/exec-tainted-environment` removes 43 genuine and 16 false-alarm command-injection cases). 3. Pooled rule: confirm when the development manifest is built. 4. Model and pinned ID, API key, temperature, storage location (needed before B2/B6, day 3–4). 5. Not built yet: development manifest and the Juliet sample (100 cases per family, at least 50 genuine); labels for the WebGoat/VulnerableApp alerts that match no ground-truth entry.
## Day 3–4 – Fri 20 – Sat 21 Nov 2026 – P2 Core (run 18 Nov, machine clock)

Status: B2 and B6 coded and tested with mocks; committed as `dea728f` on branch `exp/day3-4-core` (one branch for both items, pushed to `tuanttn/VulnHunterX`; the PR is opened by Khoa, no review yet). No model call (0 runs). Config gate: B2 passed; B6 coded with temperature as a parameter only. The temperature (plan §9 #4) does not block the merge; it blocks real model runs, which the harness refuses without a stated value.

### B2 – harness and engine
- `entry_to_finding`: `cwe_ids` normalised with `sarif/parser.py:_normalize_cwe` from `metadata.cwe_ids`, `metadata.cwe_tags_raw` and `cwe_id`; raw tags kept in `Finding.tags`; `metadata.dataflow_path` (manifest steps `{file, line, message?}` or SARIF strings) → `Finding.dataflow_path` as `line N (file): message`.
- Missing context: new `verification.require_repo_context` (default off for the CLI) turns both snippet-fallback sites in the engine into an Error verdict (`decision_source=context_gate`); `ContextProvider.missing_context_files` checks all three CSVs, not only the directory. `vulnhunterx-repo` option `require_context` (default `true`) fails before building the engine and records `context_path`.
- `--repeats N` / `--condition LABEL`: checkpoint `<dataset>_<approach>_<route>_<condition>_r<k>_results.json`, fresh approach per repeat, `run_id` per alert and repeat, labels in `result_metadata` and `findings.jsonl`; old names when neither flag is passed.
- `BenchmarkResult.result_metadata` (serialized as `result_metadata`, separate from the entry's `metadata`): route, decision source, policy record (family, terminal reason, facts), end reason, confidence, iterations, context path, run settings.
- Found while reading the code: the harness always injects `max_iterations=10` unless `--approach-option max_iterations=…` is given; the policy path already forces `force_decision=False`; `--nmd-handling fp` would turn unresolved into FP (use the default `exclude`).
- Manifest check (now `scripts/exp/b2_manifest_routing.py`, see "Risk follow-up"): all **809/809** OWASP manifest alerts → exactly one policy via `entry_to_finding`: `sql_injection_java` 479, `command_injection_java` 131, `path_access_java` 199 (same as day 2); no excluded rule in the manifest.

### B6 – model client
- `LLMClient(temperature=None)` sends no temperature; `seed=None` sends no seed (already supported). Defaults unchanged (0.0 / 42) for the CLI. `vulnhunterx-repo` options `seed` and `temperature`: `default | none | <number>`.
- New `llm/call_log.py`: one JSONL record per completion from `LLMClient._completion` (run ID, entry ID, repeat, condition, route, requested and **returned** model ID, litellm version, tokens incl. cached, latency, finish reason, parameters sent, litellm cache flag). No prompt or response text; errors keep type and status code only. Harness default: `<run_dir>/llm_calls_<dataset>_<run name>.jsonl` (not in dry runs). `run_config.json` records the client version, `drop_params` and the cache flag.
- One engine and one `LLMClient` per verified alert (separate session); `models_returned` in result metadata.
- Limit: `litellm.drop_params=True` stays; the log shows parameters sent, not what the provider accepted.

### Audit pass (same day, after the first full run)
Found and fixed: (1) `single-shot-cwe` (the single-call method) built its own `LLMClient`, still sent seed 42 / temperature 0.0 and had no call log; it now takes `seed`, `temperature`, `call_log`, builds one client per entry and records `models_returned`. (2) The preflight call was not logged (now `llm_calls_preflight.jsonl`). (3) The harness did not check `litellm.cache` (now exits 2 on a real run when it is on). (4) A `config.md` table cell contained bare `|` characters. (5) No test drove the real engine: added `tests/test_exp_b2_b6_integration.py` (real engine + real policy registry + real client, mocked `litellm.completion`). Mutation check: blanking `cwe_ids` in `entry_to_finding` makes 7 tests fail.

### Checks
- New tests: `tests/test_exp_b2_entry_finding.py`, `test_exp_b2_engine_context.py`, `test_exp_b2_repo_context.py`, `test_exp_b2_repeats.py`, `test_exp_b2_b6_integration.py`, `test_exp_b6_model_client.py` (see the final count below); `tests/test_approach_repo_context.py` updated (fixtures now provide context CSVs).
- Full `tests/` (CodeQL not on PATH, as for the day-1 baseline), first run: **3955 passed, 2 failed, 214 skipped, 1 collection error**; final count after the audit and the risk follow-up is in "Risk follow-up" (baseline 3904 / same 2 failures / same collection error; this tree lacks the 22 day-2 tests of PR #2). `benchmark/tests/`: 58 passed. `ruff check`, `ruff format --check src/`, `mypy src/`, `git diff --check`: clean (one B904 in `run_benchmark.py` exists at HEAD).
- Note: with `env.ps1` active, CodeQL is on PATH and `tests/test_custom_codeql_queries.py` compiles every query (the full suite then runs far beyond 10 minutes). Compare with the baseline with CodeQL removed from PATH.

### Risk follow-up (same day; items numbered as in the list of remaining limits)
Result: items 1, 2 (log part), 4 and 6 done; item 3 analysed offline, re-baselining deferred; items 5 and 7 open. No model call (0 runs).

**1. Real runs without `seed=none` (done).** `run_benchmark.py` now exits with code 2 for an experiment run (`--repeats` or `--condition`, not `--dry-run`) when an approach that has a `seed` option (`vulnhunterx-repo`, `single-shot-cwe`) is left at the default, i.e. the client's built-in seed 42. A fixed number is accepted with a warning. Runs without the repeat flags and dry runs are not guarded, so other users of the harness are unchanged. Tests: refused with the option missing or `default`; allowed with `none`; dry run and non-experiment run unaffected. Not guarded: temperature (still waiting for Tuannt, see below).

**2. drop_params and retries.**
- Done (log part): every call record now has `params_sent.names`, `params_sent.num_retries_configured` and `params_outside_litellm_supported_list` (sent parameters absent from litellm's supported list for that model; `null` when litellm does not know the model). Example from the tests: `seed` sent to `anthropic/claude-sonnet-4-20250514` is listed, because litellm's list for Anthropic has no `seed`. The list is litellm's static table, so it shows a likely drop, not what the provider received.
- Limit to state (not fixable here): one log record is one `litellm.completion` call. litellm's own retries (`num_retries`, default 1 from `LLMConfig`) happen inside that call; they are not visible, so tokens and latency in the record are those of the final attempt and billed usage can be higher. The configured retry count is logged. A rate-limit rotation of keys (Ollama/Gemini pools) is also invisible.
- Before publishing numbers: compare the provider's billed usage with the logged tokens, and report any run whose calls list a parameter in `params_outside_litellm_supported_list`.

**3. Datasets whose route changed (analysed; re-baselining not done and not possible yet).** `scripts/exp/b2_route_impact.py` computes, without a model, the route of every entry before B2 (no CWE ids) and after. On the 10 bundled fixtures (91 entries, small samples of each dataset, not the full data) 18 entries change route, in six datasets: `cvefixes-diff` (php CWE-89 → `sql_injection`; python CWE-89 → `sql_injection_python`), `juliet-java` (CWE-89 → `sql_injection_java`), `owasp-java` (CWE-89 → `sql_injection_java`), `realvuln` (python CWE-89 → `sql_injection_python`), `secllmholmes` (python CWE-78 → `command_injection_python`, CWE-89 → `sql_injection_python`) and `security-rules` (php CWE-98 → `path_access`; python CWE-502 → `deserialization_python`). Unchanged: `castle`, `diversevul`, `juliet` (C), and every entry whose CWE no policy owns. Only approaches that call `entry_to_finding` are affected (`vulnhunterx`, `vulnhunterx-repo`, ablations); `raw-sast` and `single-shot-cwe` are not. Any number produced for these datasets before B2 (for example in older clones or papers) is not comparable with a run after B2. Re-running those baselines needs real model calls, so it is **not** done now: the config gate allows real calls only on days 9, 10–11 and 13–16 and only when the user asks for that run, and no model, key or temperature is fixed yet (plan §9 #1, #4). It is also not needed for the validity of the experiment: every number the paper reports is produced after B2 (OWASP, Juliet dev, real-application and AI tracks all run through the manifests and the B2 code), and nothing produced before B2 may be reported (v3.3 §5.1). It matters only for comparing with older numbers (the July run, the old-clone trial runs, other papers), which v3.3 already excludes. A result file written before B2 has no `result_metadata`; a file written after B2 has it with `decision_source`, so the two cannot be pooled by mistake. If a pre/post comparison is still wanted, it needs the user's explicit request, a pinned model and a budget; the dataset list above is the scope. The fixture counts are a lower bound: run the script on the full exported entries of each dataset before choosing what to re-run.

**4. Manifest contract and label leakage (done) and a limit.**
- `MODEL_VISIBLE_METADATA_KEYS` (`message`, `cwe_ids`, `cwe_tags_raw`, `dataflow_path`) and `ROUTING_METADATA_KEYS` (`repo_name`, `lang`) in `benchmarks/approaches/base.py` are the only metadata keys the harness reads. `tests/test_exp_manifest_contract.py` records every key read through a spying dict: `entry_to_finding` and `vulnhunterx-repo` stay within the lists, so adding a read of `label`, `source_case` or another field fails the test (checked by mutation: reading `label` into the message fails 3 tests). The reference row → entry mapping (`manifest_row_to_entry` in `b2_manifest_routing.py`) copies only the allow-listed fields and never the row label; changing a row's label changes nothing a model can see. `tests/test_exp_b2_b6_integration.py` sends an entry whose id, function name, snippet, label and metadata carry a sentinel through the real engine and checks every message passed to `litellm.completion` and every field of the call log (except the by-design `entry_id`): no sentinel; a control sentinel in the allowed `message` does appear. The B3c adapter must use the same two lists.
- Limit to state: the manifest stores a data-flow step as file and line only, no step message. A scan from the CLI gives the model steps such as `line 12: request.getParameter(...)` and, from the first step, a source-kind note (remote or operator input). In benchmark runs the steps are `line 12 (file)`, so the model sees where the flow runs but not what each step is, and the source-kind note cannot fire. The two variants see the same text, so the comparison is not biased, but absolute rates are not those of a CLI scan. Say so when describing the system; changing it means re-scanning with step messages (B3a).

**5. Handoff with an Error verdict (done).** `tests/test_exp_handoff_error.py` (9 tests). Findings: (a) the Java families have no `handoff_from` (`path_access_java` is a primary owner), so the Java experiment never runs the handoff combiner; only PHP, C#, Go, JavaScript and Python families do. (b) The combiner treats an Error verdict as an unresolved handoff. Error on both routes returns the handoff's Error; handoff Error with base False Positive returns the Error, so a failed handoff can never be turned into a dismissal by the base route; handoff Error with base True Positive keeps the True Positive; an applicable handoff FP followed by a base Error returns the base Error. (c) Real path with the B2 context gate on both routes (policy and legacy, real `_verify_policy_finding`): one Error verdict, `decision_source=context_gate`, no model call, also through `verify_findings`. The combiner docstring says "Needs More Data" for an unresolved handoff; an Error is returned as an Error (the harness records it as ERROR and the run is retried or excluded and counted), which is a non-dismissal either way. No code change was needed. Mutation check: letting the base FP override an unresolved handoff fails 5 of the 9 tests.

**6. Routing script in the repo (done).** `scripts/exp/b2_manifest_routing.py` (with an empty `scripts/exp/__init__.py`, same as PR #2) checks that every manifest alert resolves to exactly one family, that no excluded rule is present and, with `--expect FAMILY=N`, the counts. Exit 0 / 1 / 2. On the OWASP manifest: 809 entries, `sql_injection_java` 479, `command_injection_java` 131, `path_access_java` 199, exit 0. It reads no label (placeholder entry label, test checks the source). Command: `python -m scripts.exp.b2_manifest_routing ../exp-data/work/shopapp-java/manifest.jsonl --expect sql_injection_java=479 --expect command_injection_java=131 --expect path_access_java=199`.

**7. B6 merge (waiting).** Blocked until Tuannt decides the temperature (plan §9 #4); until then the experiment commands carry a placeholder for `temperature`.

Checks after the follow-up: full `tests/` (CodeQL not on PATH): **4020 passed, 2 failed, 214 skipped, 1 collection error** (baseline 3904 passed with the same 2 failures and the same collection error; +116 tests, none failing; count after the completeness review and the temperature check). `benchmark/tests/`: 58 passed. `ruff check` (src, scripts/exp, benchmarks/approaches, new tests), `ruff format --check src/ scripts/exp`, `mypy src/`, `git diff --check`: clean; the only ruff finding is the B904 in `run_benchmark.py` that exists at HEAD. Mutation checks: blanking `cwe_ids` fails 7 tests; reading `label` into the message fails 3; letting a base FP override an unresolved handoff fails 5.

### Completeness review (end of Day 3–4)
Checked every "Xong khi" of B2 and B6 (plan §6), the day 3–4 checklist (plan §7, config §3) and the places where a default of the harness differs from the fixed configuration. Two things were still open and are now fixed:
- **Guard for all fixed settings, not only the seed.** The harness defaults were wrong for the experiment in more than one place and relied on whoever typed the command: `--model` fell back to `gpt-4.1` (the model is a decision of the study, plan §9 #1), `--provider` to `openai`, `max_iterations` to 10, forced choice stayed on, `require_context=false` re-enabled the snippet fallback, and `--nmd-handling fp` would score an unresolved run as a False Positive, and a missing temperature silently sent the client's 0.0. An experiment run (`--repeats`/`--condition`, no `--dry-run`) now exits with code 2 and lists every missing or wrong item at once (`_experiment_config_problems`; the temperature must be stated as `none` or a number, the harness does not pick it, plan §9 #4); `max_iterations` other than 5 and a fixed seed are only warned. Dry runs and runs without the repeat flags are unchanged. `--model`/`--provider` are resolved after parsing so "chosen" can be told from "fallback"; an `LLM_MODEL`/`LLM_PROVIDER` environment variable counts as chosen. Tests: 20 new in `tests/test_exp_b2_repeats.py` (full configuration accepted; each missing or wrong item refused, temperature included for both approaches; all reported together; dry run exempt). Mutation check: disabling the temperature check fails 5 tests.
- **Report generation with the new checkpoint names.** `main()` swallows a report failure into a warning, so the earlier tests could not show it. Checked directly: three repeats in one run directory produce `REPORT.md`, `summary.json` and charts without error; each repeat is its own row (`vulnhunterx-repo_auto_full_r1..r3`); the generated "best F1" line compares rows and is not the experiment analysis (B5).

Status against the checklist: all items of plan §7 day 3–4 are done and tested with mocks except the temperature, which waits for Tuannt. What day 3–4 still lacks is delivery, not code: no branch, commit or PR exists (Khoa's choice), PR #1 and #2 are unreviewed, so the config gate's rule "a PR that changes a configured value updates `config.md` and records the gate result in the PR description" is met in the files but not yet in a PR. Delivery decision (Khoa, after the entanglement check): **one branch `exp/day3-4-core` and one PR** for B2 and B6 instead of two, because `run_benchmark.py` (about 50 B2 / 28 B6 lines), `repo_context.py` (16 / 33) and the repeat tests are interleaved and B6 would branch from B2 anyway. This deviates from "one PR per build item" (CLAUDE.md, plan §10.1; §10 is still Khoa's proposal pending Tuannt, §10.5 #1) and goes in "Lệch so với plan" of the daily report; precedent: `exp/day2-data-prep`. The PR description keeps one "Xong khi" list per item and a file → item map. Temperature does not block the merge (B6 only adds a parameter and picks no value); it blocks real model runs, which the harness now refuses without a stated temperature. Order: PR #1 (docs) first, because `exp-implementation` has no `config.md`/`plan.md`; then branch from the updated `exp-implementation`. Still to write: the PR description (plan §10.1 template) and the day 3–4 daily report.

### Open at the end of Day 3–4
0. New since the follow-up: re-baseline decision (item 3: only if a pre/post comparison with old numbers is wanted, needs an explicit run request and a pinned model), billed-versus-logged token check (item 2) before any number is published. The handoff test (item 5) is done.
1. Temperature (blocks real runs and the freeze, not the merge). 2. Model + pinned ID, key. 3. Open the PR for `exp/day3-4-core` (`dea728f`); review/merge it together with PR #1 and #2 before day 5 starts. 4. Earlier open points (OWASP commit, 488 genuine alerts, storage) unchanged.

## Day 5 – Mon 23 Nov 2026 – P3 Manifest (run 20 Nov, machine clock)

Status: B3c and B7 done on a **local** stacked branch `exp/day5-manifests` (commits `7084c09` and `696b89b`, on top of `exp/day3-4-core` and `exp/day2-data-prep`; not pushed, no PR). **Config-gate step 3 (dependencies merged) was waived on purpose** at Khoa's request; the branch needs `rebase --onto` when the base PRs merge. No model call (0 runs). The ⏳ items are unchanged (OWASP commit `a452b3a` provisional, 488 genuine alerts, pooled rule, temperature, model).

### B3c – manifest adapter and development manifest
- Adapter `alert-manifest` (`benchmarks/adapters/manifest_adapter.py`), registered in `registry._ensure_loaded`. One entry per row; strict on the `.sha256` sidecar, labels, families, duplicate IDs and unsafe paths. Model-visible metadata is only `message`, `cwe_ids`, `cwe_tags_raw`, `dataflow_path` (plus `repo_name`, `lang` to locate the copy); `source_case`, `source_id`, `source_cwe` and the row label are never copied into the entry. No redaction rule. `code_snippet`: numbered window of ±40 lines read from the copy (the window is Khoa's proposal; only the single-call baseline uses it).
- Checked on the real manifests: OWASP 809 rows -> 809 entries, all pass `filter_for_approach` for `vulnhunterx-repo`, all resolve to one policy (479 / 131 / 199).
- Development manifest (`scripts/exp/b3c_dev_manifest.py`, seed `vhx-dev-v33-seed1`): **304 entries** = Juliet 300 (sqli 50 genuine + 50 false alarm, cmdi 50 + 50, path 88 + 12) + WebGoat 1 + VulnerableApp 3 genuine. 46 WebGoat/VulnerableApp alerts without a ground-truth match are *pending* (sheet), not in the manifest. Routing: 102 / 102 / 100. **Pooled rule applies to path traversal**: 12 development false alarms (< 20). Interpretation to confirm: a Juliet "case" is one (file, bad|good) unit; v3.2 §3.3 does not define it.
- Hashes (outside git): `dev/dev_manifest.jsonl` `0d3e886e1c9d09cfd8d0002b77b1d9f7e7080ac66a250ba0ad908171877a0f8a`; `dev/dev_pending.jsonl` `0fe108228489fc0f5448a2f3027db2e571d2e23f56361409707cbced614fbb89`.

### B7 – real-application and AI tracks
- Inventory: 22 human-written + 39 AI RealVuln repos (WebGoat and VulnerableApp left out) + 5 OpenVuln CWE-22 projects = 66. Copies are `repos/java/app-NN`, `gen-NN`, `oss-NN` (real names can reach the model through `Finding.repo_name`, and many carry label hints). Map back to the real names: `exp-data/work/b7/name_map.json`. No `.git` in the copies; `verify` confirms each copy equals its checkout apart from build files.
- Scan: CodeQL 2.27.4, `codeql/java-queries` 1.12.0, `java-security-extended`, `--build-mode=none`, 56 of 58 repos with Java files on the first full pass, the last two (`app-09`, `app-22`) on a retry with 6 GB; **58 of 58 done**. Total CodeQL time about 3.9 h (sum of the last attempt of each repo). The three Kotlin AI repos (`gen-11`, `gen-24`, `gen-37`) have no `.java` files and are listed as excluded with their 7 ground-truth entries counted as "not analysed". Out-of-memory failures at 3-4 GB (`app-03`, `app-05`, `app-06`, `app-09`, `app-12`, `app-22`) were retried one repo at a time with more memory; a SARIF is accepted only for a repo recorded `ok`.
- Context: `functions.csv`, `callers.csv`, `classes.csv` exist for all 63 copies that have Java (checked file by file; `prepare` exits 0 without them). OpenVuln copies use the dataset's own SARIF.
- OpenVuln: the dataset's 29 alerts and labels are used as shipped (`alert_number` = 1-based index into the SARIF). Alerts 1 and 2 of spark are the same sink (same rule, file, line, label) reported with two data-flow paths: merged into one row, the second listed in `mismatch.jsonl` (`same_alert_as`). Result **28 alerts: 22 genuine + 6 false alarm** (plan: 29 = 23 + 6).
- Manifests (outside git, `exp-data/work/b7/`):

| File | Rows | SHA-256 |
| --- | --- | --- |
| `realapp_manifest.jsonl` | 46 (human SQLi genuine 18; OpenVuln path 22 genuine, 6 false alarm) | `17122769404317751feb967a2426cc6ee6a9e655e6057e849eae292b0668d92b` |
| `ai_manifest.jsonl` | 79 (cmdi 36, path 20, SQLi 23; all genuine) | `6ada52e33e56de3147371afa4f48081967324290a74c2fd90b7afd54ac0f8824` |
| `pending_labels.jsonl` | 207 human-written alerts without a ground-truth match (SQLi 132, path 72, cmdi 3) | `27031e9a1b400bd1f47adcb4ed1e956871922e0daeb33c8c7737f692d0f20219` |
| `mismatch.jsonl` | 55 (44 ground-truth entries not flagged, 7 not analysed, 3 repos excluded, 1 OpenVuln merge) | `9da02b76cfc0b063246923026acee5a50df181000ba4fa5d0b1e756309ab2923` |
| `labeling_sheet.csv` | 253 (207 above + 46 development alerts) | `740200e9e18aafd131b14f27e798b1013047c0561721ff5b2f52d71b8cdcd73a` (after the dev rescan; before it `1d015bb7cbb6…`) |
| `labeling_key.csv` | 253 (sheet ID -> alert, source, copy) | `7c13444e07a80e2906834819816c04460fc58e710ae52767a8bb963bf4a5f906` |
| `name_map.json` | 66 repos | `da4b87c49416132bdd1114afb0cc373a097043e2d1906790974fd32b41e15294` |

- **Ground-truth coverage** (entries CodeQL flagged): human-written 18 of 20 (SQLi 18/18; not flagged: easybuggy path, lamp-cloud cmdi); AI 79 of 121 analysable entries (cmdi 36/46, path 20/44, SQLi 23/31) plus 7 not analysed. The AI track therefore keeps 79 of 128 ground-truth entries; report this number with the results. 64 AI alerts match no ground-truth entry and are **not used** (the AI track is wrong-dismissal only, plan §3.3). CodeQL excluded-rule alerts (`java/relative-path-command`): 45; alerts outside the three families: 1801.
- All three tracks pass the adapter: `realapp` 46 and `ai` 79 entries = manifest lines, all with a snippet and complete context, routing 28 path / 18 SQLi and 36 cmdi / 20 path / 23 SQLi.
- Student sheet: columns `sheet_id, family, rule_id, message, location, dataflow, code, label_s1, rationale_s1, label_s2, rationale_s2`; shuffled with a fixed seed; no label, source or copy name; student columns empty; no model output. The words "WebGoat", "fineract" and "VulnerableApp" still appear because they are in the **source code** (package names, annotations); the code is not edited. **Not sent to anyone.**

### Things to state or decide
1. **Build files and network.** CodeQL's Java `--build-mode=none` calls the repository's build tool (`mvnw`, `gradlew`, Gradle scripts) to resolve dependencies. That would run target-controlled code (AGENTS.md), so the build files are removed from the **copies** (never from the checkouts) and `scan` refuses a copy that still has them. Not removed: `build.xml` (Ant is only detected, not run; `app-04`). CodeQL's own standalone extractor still contacts a package repository to fetch dependency JARs (not executed); the scan therefore depends on the state of the Maven repositories on the scan date. **Disclosure:** an earlier first attempt, before this change, let CodeQL's autobuild run the Maven wrapper of `app-03` (its log shows Maven 3.9.16 downloading from Maven Central; about 1-2 minutes) before the scan was stopped; the databases of `app-02` to `app-04` were created in the same attempt but their logs were overwritten by the rescans, so whether Maven also ran there is not verified. Those databases were deleted, every repo was rescanned on stripped copies, and no manifest used the first attempt. I first said no network was needed; that was wrong.
2. **Pending alerts: 253.** Two students labelling 253 alerts from code is a large job (human-written SQLi 132, path 72, cmdi 3 + development 46). Decide whether to sample, and whether the 46 development alerts go to the students too (they are in the same sheet, ordered at random among the rest).
3. **AI track size.** 79 of 128 ground-truth entries are flagged by CodeQL and enter the track; the unflagged entries are in `mismatch.jsonl`. This is a limitation to report.
4. **OpenVuln.** 28 alerts instead of 29; the dataset's alerts come from its own (older) CodeQL run, not from 2.27.4.
5. **Pooled rule** for the development tier now has numbers (path 12 false alarms); Tuannt to confirm.
6. Day-2 scripts have formatting differences (`ruff format`) that were already in PR #2; not touched.

### Checks
Full `tests/` (CodeQL not on PATH): **4148 passed, 2 failed, 214 skipped, 1 collection error** (baseline 3904, same three failures; +244 tests, none failing); `benchmark/tests/`: 58 passed; `ruff check` on the changed files and `mypy src/`: clean; `git diff --check`: clean. New tests: `test_exp_b3c_manifest_adapter.py`, `test_exp_b3c_dev_manifest.py`, `test_exp_b7_match.py`, `test_exp_b7_build.py`, `test_exp_b7_pipeline.py`. Mutation checks: range edges in the matcher, a `source` column in the sheet and the 50-genuine floor in the sampler each fail 2 tests.

### Open at the end of Day 5
1. Student sheet: sampling decision, then Khoa sends it (not sent). 2. Base PRs (#1 docs, #2 day 2, day 3-4) still need Tuannt's review; then rebase `exp/day5-manifests` and open its PR. 3. Temperature, model and key (before day 9). 4. OWASP commit, 488 genuine alerts, pooled rule: unchanged.

### Day 5 audit (second review, same day)
Re-checked the scans and the numbers independently of the pipeline code.

**Scans.** All 58 scannable repos: one toolchain (CodeQL 2.27.4; `java-all` 9.3.4, `java-queries` 1.12.0, `threat-models` 1.1.1), 124 queries each, no `Query failed` / out-of-memory marker in any `codeql_analyze.log` of an accepted repo, no leftover database. Create logs show a build tool only for `app-04` (Ant detected, not run); none shows Maven, Gradle or a download. All 66 checkouts are unmodified and on their pinned commit; `verify` finds no copy that differs from its checkout apart from the removed build files.

**Numbers recomputed from the raw SARIF with separate code.** Human-written 20 ground-truth entries, 18 flagged; AI 121 analysable entries (+7 not analysable), 78 flagged by start line and **79 by overlapping lines**; 207 pending human-written alerts. The pipeline matched all of these.

**Deviations found and fixed.**
1. *Matching rule.* v3.3 §3.2 says "same file, overlapping lines, same family"; the matcher used only the alert's start line. It now uses the alert's region (`696b89b`). Effect: AI manifest 78 -> 79 (one SQLi alert, `gen-05`); human-written manifest, pending list (207), development manifest and student sheet are unchanged (hashes identical).
2. *Wording in this log.* The earlier text said Maven also ran on `app-02` and `app-04`; only `app-03` is confirmed (see the disclosure above).

**Deviations and limits that remain (to state or decide).**
- *Scan conditions differ from v3.3 §3.2.* v3.3 says each repository is scanned at its pinned commit; the copies are scanned **without their build files** (reason above). v3.3 names no such step. Dependency types stay unresolved. Measured effect: `app-03` (35 files, 27 import Spring) yields **0 alerts**, `app-21` (7 files, 5 import Spring) 1 alert. Among ground-truth entries the flag rate does not depend clearly on the framework (AI: Spring files 62% flagged, other 68%), so the loss cannot be attributed to missing dependencies from these counts. A controlled comparison (rescan two or three small Spring repos with dependencies resolved) would need CodeQL to run the repo's Maven/Gradle again; **not done, needs Khoa's decision**.
- *Development copies:* resolved by the rescan below (they used to be scanned with their build tools allowed).
- *Definition choices not in v3.3:* one alert per (file, line, family) for RealVuln (v3.3 says one alert per test case); the two OpenVuln reports of one sink merged (28 alerts instead of 29); Juliet "case" = (file, bad|good) unit.
- *AI track:* 79 of 128 entries; 42 analysable entries not flagged by CodeQL and 7 not analysable. The three Kotlin repos have no context and no manifest rows.
- *First-pass scan errors* (`app-03` paging file, `app-05`, `app-06`, `app-09`, `app-12`, `app-22` out of memory) were retried with more memory; the accepted SARIF of each is the retry's.

### Day 5 – development copies rescanned without build files
Done before the student sheet was sent. `webgoat-java` and `vulnerableapp-java` (copies; the checkouts are untouched) had their build files removed (WebGoat: `.mvn/`, `mvnw`, `mvnw.cmd`, `pom.xml`; VulnerableApp: `build.gradle`, `gradle/wrapper/`, `gradlew`, `gradlew.bat`; list in `exp-data/work/dev/dev_strip.json`) and were scanned again with the same CodeQL 2.27.4 and suite, one repo at a time (340 s and 216 s, no failed query, no build-tool trace in the create logs). WebGoat has one `.java` file less (411 -> 410, `.mvn/wrapper/MavenWrapperDownloader.java`, build tooling). Context was rebuilt from the stripped copies (3 of 3 CSVs each).

Result, compared with the day-2 scans (kept in `exp-data/work/dev/day2_backup/`):
- **No alert changed.** SARIF results are 66 (WebGoat) and 52 (VulnerableApp) in both scans, none lost, none gained (compared by rule, file and line).
- **Development manifest byte-identical** (304 entries, `0d3e886e1c9d09cfd8d0002b77b1d9f7e7080ac66a250ba0ad908171877a0f8a`); routing 100 / 102 / 102; all 304 pass `filter_for_approach` and have a snippet.
- Pending list: the same 46 alerts. Only the **data-flow path of 5 WebGoat path-traversal alerts** differs (CodeQL picked another flow to the same sink in the second run), so `dev_pending.jsonl` (`8f1a925658996e5baac71cb119e7b2df408eb6fbd4cbc74f1aa4a62d1e18215e`) and the sheet column `dataflow` of those 5 rows changed; the student sheet was regenerated (hash above) and **has not been sent**.
- The pooled rule is unchanged (path: 12 development false alarms).
- New SARIF hashes: WebGoat `3b824418db06ce5cf9187784cf9a0c352a46fe94194981c73205117759b4081c`, VulnerableApp `0933024261d9bdcda174e42ed7161bb2c44883fbfa38605457563c5d4ce35c58`.

Consequences. The development tier is now scanned under the same conditions as the test tracks. The day-2 counts of WebGoat and VulnerableApp (31 and 15 pending, 1 + 3 genuine) stay correct. Also seen: two CodeQL runs of the same code can choose different data-flow paths for the same alert, so a manifest records the path of one run; that is one more reason the manifests are frozen with their hashes.
The comparison with dependencies on small Spring repos was **not** run (it would execute the repos' Maven/Gradle; see "Things to state or decide"); it goes to Tuannt as a question.

### Day 5 – student labelling protocol redesigned (not yet sent)
The first sheet (253 alerts, one file for both students) was **replaced before anyone saw it**; the old sheet and key are in `exp-data/work/b7/superseded/`. Defects: no copy name or code (files could not be found), the CodeQL message and rule ID were shown (they read like a verdict and anchor the label), one order for both students, no guide, reason codes, controls or calibration batch, and no script to take the answers back.

New protocol (`scripts/exp/b7_labels.py`, `docs/labeling/guide_vi.md`, branch `exp/day5-manifests`, commit `25dce39`), following plan v3.3 §3.2 and v3.1 §3.5:
- Wave 1 = the 207 human-written test alerts; the 46 development alerts are wave 2 if time allows (decision of Khoa).
- A student sees a neutral question per family, ±30 lines of code and the scanner trace (≤12 steps, file:line and code; no step messages, no message, no rule ID, no source, no repository name). Test and example code is judged on the code as written; a `scope` tag is recorded.
- Two files per student with the same items in a different, seeded order (alerts of one file stay together). 10 known-label control items are mixed in (8 genuine, 2 false alarms; at least 6 from RealVuln ground truth) and a separate 20-alert OpenVuln calibration batch (16 genuine, 4 false alarms) is labelled first. Neither becomes a label.
- Labels genuine / false alarm / undecided with a reason code, confidence, minutes and note. Commands `check`, `agree` (raw agreement and Krippendorff's alpha before discussion, per family, undecided rates, control accuracy, capacity projection), `adjudicate`, `merge` (agreed or adjudicated labels; undecided excluded and counted; the two sensitivity manifests).
- Packets generated on the real data (outside git, `exp-data/work/labeling/wave1/`): 207 main + 10 control items per student, 20 calibration items, code zip of 20 copies (39,740 files; build files kept as text, `.git` left out). Checked: every item's file is in the zip (474 rows, 0 missing); no label or source word in the item, copy, question or location cells; response columns empty.
- Tests: `tests/test_exp_b7_labels.py` (21, synthetic data, including an end-to-end run with simulated students whose merged manifest loads through the `alert-manifest` adapter). Full suite: 4164 passed, 214 skipped, 2 baseline failures (`test_rule_profiles` cpp_custom_dir, `test_stage1_custom_rules` extra_suite) plus the known collection error of `test_recall_1192_services.py` (ignored).
- Not run: the full ingest/agree/merge flow on the real packets (no real labels exist; the synthetic end-to-end test covers the code path). No model was called, nothing was sent.

Open points for Khoa and Tuannt: who the two students are (at least one not an author; consent and credit), whether Tuannt can adjudicate alone, a fallback sampling rule if the capacity gate fails (needs Tuannt's approval; v3.3 says every alert), whether to also report Cohen's kappa, an English guide for the appendix. Effort estimate 35-86 hours per student for 207 alerts at 10-25 minutes each; this is the largest schedule risk. Labels, guide, student files and adjudication file must join the freeze list (config §1.8) before any method runs on the real-app track.


## Day 9 – Fri 27 Nov 2026 – P4 Smoke preparation (run 29–30 Nov, machine clock)

Branch `exp/day9-smoke` (from `exp/day8-b5-freeze`), not yet committed. The smoke itself has **not** been run.

### Model and access (decisions of Khoa, 29–30 Nov)
- Model `deepseek-ai/deepseek-v4.1-flash-1017-maas` on Vertex AI (provider `vertex`), location `global`. Returned model ID in the check calls: the same string. The model is marked Preview by Google.
- Access: Application Default Credentials through `GOOGLE_APPLICATION_CREDENTIALS`. The credentials file lives outside the repository and outside `exp-data`; no code opens, copies or logs it, and neither its path nor the project ID is written in the repository or in this log. The service account cannot list or create endpoints (HTTP 403), so self-deployed models (Qwen 3.x, Foundation-Sec, Gemma 4 12B) are not usable; only managed (MaaS/partner) models are.
- Temperature `none` (not sent; the service default applies). Seed not sent. Plan B6: "repeats rely on natural variation".
- Price (Google partner-model pricing page, checked 29 Nov): $0.30 / $1.20 per million input / output tokens, $0.006 per million cache hits. LiteLLM has no price for this ID, so logged costs read $0; the capacity report takes the prices as arguments.
- Model calls made so far, all outside the harness, prompt "Reply with: OK", no dataset content: 4 DeepSeek calls (10 tokens each), 1 Claude Haiku 5.5 call (19 tokens), plus calls that failed before running (404 for not-offered models, one 429 at `us-east5`).

### Code (day 9)
- `vertex` provider in `llm/client.py`: LiteLLM `vertex_ai/` route, project from `VERTEXAI_PROJECT`, location `VERTEXAI_LOCATION` (default `global`). Retries of transient errors are done by the client, not LiteLLM, so every attempt is one call-log line (`attempt`, `max_attempts`; default 4 retries, `VERTEXAI_NUM_RETRIES`); `Retry-After` honoured up to 300 s. The final error is reduced to type and HTTP status (`VertexCallError`), so results carry no error text; LiteLLM log lines that name an ADC file (the configured path, gcloud's default path, or any path ending in one of those file names) have the whole path replaced, and their tracebacks are dropped. Log text from other libraries is not filtered. `.gitignore` now also excludes `application_default_credentials.json`, `*credentials*.json` and `*service[-_]account*.json`.
- Harness (`run_benchmark.py`): in experiment runs every failed (`ERROR`) run is retried once after the first pass, in a new session (plan §8 "each failed run retried once"); the first attempt is kept in `failed_first_attempts.jsonl`; an unresolved run (`NMD`) is a result and is never retried. Resume retries pending failures on the dataset's own entries and keeps the pair's wall time. `run_config.json` and a per-invocation `invocations.jsonl` record jobs, LLM concurrency and the retry policy.
- `scripts/exp/b9_smoke_sample.py` (smoke list), `b9_smoke_run.py` (run matrix), `b9_capacity.py` (capacity report). B5 loader and instrument check also audit the calls of a replaced first attempt.
- Reviewed three times by an independent agent (Codex); all findings fixed or answered.

### Definitions fixed for the smoke (consistent with plan B2 and §8)
- A run whose model loop ends without a verdict (iteration limit, retrieval budget) is `NMD` (unresolved), never retried and never a dismissal.
- `end_reason = no_verdict` means the engine returned no verdict object at all for the finding; with one finding and no filter that is a software failure, so it is `ERROR` and retried once like every failed run. Report §8 called this "no_verdict is failed while B2 says unresolved"; that sentence mixed up the two cases. If `no_verdict` appears in the smoke it is investigated as a bug before the pilot.
- Retries apply alike to every method; first-attempt and final failures are reported per method. The budget of enforced and prompt-only (C2) is unchanged.

### Smoke list
- `b9_smoke_sample --size 20 --seed 20261130` on `dev_manifest.jsonl` (`0d3e886e…`): 20 Juliet alerts, cmdi 4 genuine / 4 false alarm, path 3 / 3, SQLi 3 / 3.
- `exp-data/work/smoke/smoke_ids.txt`, SHA-256 `a419393d3ca6031ed32657743bc7c426588cd6aa8aa27cefd32baad7ad6cc634`. The same IDs are in `dev_manifest_mc.jsonl` (`25c872da…`). The runner re-draws the list from the seed before it starts and refuses a list that differs.

### Run matrix (plan §5.3, §6)
- Per alert: enforced 3 repeats and prompt-only 3 repeats in each of full, function-only and misleading-comment; no-requirements 1 run in each; single call 1 run at full. 22 runs per alert, **440 runs** for the matrix. Plan §5.3 says "Smoke is 400 runs"; the difference is that both hard-condition candidates run, because the hard condition is chosen on the pilot.
- Throttle probe: the enforced full-context cell, repeat 1, at parallelism 8 and 16, one directory each: 40 runs. Total 480 runs, estimated about $5–6 at the prices above (not measured yet).
- Matrix at parallelism 4 (`-j 4 --llm-concurrency 4`). Repository-method order rotates by condition and level; start and end times of each cell go to `smoke_progress.jsonl`.
- The runner stops after any cell whose checkpoints are not completed, do not hold exactly the 20 alerts, or keep more than 10% failed runs after the retry (the harness exits 0 in all these cases).

### Storage and backup
- Raw results outside git: `exp-data/results/smoke/<UTC date>_matrix_j4`, `…_probe_j8`, `…_probe_j16`; capacity report and smoke list in `exp-data/work/smoke/`. Accepted by Khoa on 30 Nov; plan §9 says Tuannt names the storage, so Tuannt to confirm.
- Each run directory holds its own copy of the plan, `smoke_progress.jsonl` and `SHA256SUMS` (written also after a stop).
- Backup after each phase: copy `exp-data/results` and `exp-data/work/smoke` to a second physical disk (`robocopy … /E /COPY:DAT /DCOPY:T /R:2 /W:5`), check with `python -m scripts.exp.b9_smoke_run --verify <copy>`, and record here the location, date and the SHA-256 of each `SHA256SUMS`. No cloud copy without Tuannt (it would send dataset code and model output to another service).

### Dry run (no model call), 29 Nov
- `b9_smoke_run --execute --dry-run --probe-levels 8 16` into `exp-data/results/smoke-dryrun/` (separate `*_dryrun_*` directories): 12 cells, 24 checkpoints, every one `completed` with exactly the 20 smoke alerts; no call log written; `--verify` passes. `SHA256SUMS` of the matrix directory: `e6e26a7d4d8a0cecb1384dcd19c05911b7dde6611c42082ba4caf92c69ad6c3b`.
- The dry run does not reach the engine, so repository and context were checked separately: `suite-java` and `suite-java-mc` both resolve and have all context CSVs.

### Checks
Full `tests/` (CodeQL not on PATH): **4708 passed, 2 failed, 214 skipped** (the two baseline Windows-path failures; `test_recall_1192_services.py` ignored as before). `benchmark/tests/`: 58 passed. `ruff check` (src, scripts/exp, new tests), `ruff format --check src`, `mypy src`, `git diff --check`: clean; the B904 in `run_benchmark.py` exists at HEAD. Mutation checks: the harness retry, the resumed-retry entry lookup, the instrument audit of first attempts, the projection rounding and the runner's cell check each fail their tests when broken.

### Still open
1. Tuannt: confirm the storage; the `no_verdict` definition above; the 440 + 40 smoke size.
2. Run the smoke (Khoa), then `b9_capacity --run-dir <matrix dir> --smoke-ids … --price-in 0.30 --price-out 1.20`, then the backup.
3. Known limits: `Retry-After` given as an HTTP date is not parsed (falls back to the backoff); `env-check` of the CLI does not know the `vertex` provider; repeats of one cell run back to back, so time effects are balanced by the order rotation, not removed.
