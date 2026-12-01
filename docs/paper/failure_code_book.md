# Failure analysis code book, version 1

Status: written on the pilot round 1 development runs (30 Nov 2026) and frozen with the other freeze items on 1 Dec 2026. Plan v3.3 section 5.4 names Tuannt as the author. This draft was prepared by Khoa with AI assistance from the pilot logs; it counts as the code book only after Tuannt confirms it before the freeze file is built. A change after the freeze follows the post-freeze rule (report results before and after).

## 1. What is coded

- Unit: one run that dismisses (predicts False Positive) a genuine alert, in the hard condition (function-only, chosen on the pilot).
- A genuine alert is wrongly dismissed by a variant if at least one of its three runs dismisses it. Three groups: dismissed only by prompt-only, only by enforced, by both.
- Sample: all alerts of a group if it has 20 or fewer, otherwise 20 drawn with seed 20261208 (`failure_sample_seed`). For each alert the first dismissing run of each variant is coded (smallest repeat number). At most 80 runs. The OWASP test list is built by `scripts/exp/b5_analysis.py`; the pilot list is `analysis/pilot_round1_failure_candidates.csv` of the pilot package.
- The pilot runs are development data. They calibrate this code book. They are not results.

## 2. What the coder sees

For each run, from the result file: `policy_decision.claimed_facts` (what the model stated), `admissible_facts` (what counted toward the table), `rejected_citations`, `evidence_ids` (L = code slice, D = scanner data flow, R = retrieved item), `model_verdict`, `diagnostic_without_admissibility` and `diagnostic_with_admissibility` (verdict the table gives for the claimed and for the admissible facts), `end_reason`, `turns`, and the model's `reasoning` text. Also the source file and line of the alert, its scanner data flow, and the repository copy named in the manifest.

All coded alerts are genuine. Coders are not blind to the variant, because two codes exist for one variant only. Coders do not see any other model output for the alert.

## 3. Primary code and further codes

Walk the steps below in this order. The primary code is the first step that failed. Record every later step that also failed as a further code. C4 is expected mostly as a further code: when the model's claim is unsupported (C2) and the check admitted it, the primary code is C2 and C4 is a further code. The paper therefore reports two counts for the enforced variant, the primary codes and the runs where C4 is present (primary or further).

1. Retrieval: C1
2. The model's claim against the evidence it cited: C2
3. The evidence check (enforced only): C4
4. The policy table: C3
5. The stated verdict against the table (prompt-only only): C5
6. None of these: C6

A step that did not fail is skipped. If a run fits two codes at the same step, choose the one with the more specific test and note the other. A claim is judged against the definition of the fact in the policy guidance of the family (`assessment_guidance` of the policy file), not against the coder's own idea of the fact.

## 4. The six codes

**C1. The needed code was not retrieved.** The code that would have shown the true state of a fact was not in the evidence the run had, and a retrieval request could have obtained it (a caller, a callee, a field, a helper). Test: read the code the run did not retrieve. Does it change the fact the dismissal rests on? Includes a request that the run did not make, and a request that went unanswered because the budget ended. Not C1 if the code was in the evidence and misread (C2).

**C2. The cited evidence does not show the claimed fact.** The run claims a fact value that the items it cites do not support, whether it misread them, ignored a later assignment or a branch, took a comment for code, or cited an item that does not contain what it says. Test: read each cited item and the guidance definition of the claimed value. Do the cited lines meet that definition? For prompt-only runs, read the lines the reasoning relies on. This includes a claim that applies a definition to a case outside it (for example REFUTED for a value read from a network response, which is neither a constant nor operator-only input). Not C2 if the cited lines meet the guidance definition of the value and the alert is genuine anyway (C3).

**C3. The policy table has no rule for the case.** The model states facts that meet the guidance definitions and the evidence supports them, and the table (the fact definitions in the policy guidance, the values, the verdict entailment) maps them to a dismissal, but the alert is genuine: the definitions do not cover this case. Test: do all the stated facts meet the guidance definition of their value for the code shown, and does that definition put the case on the dismissing side? Add a tag (section 5) when the cause is a kind of input source. For prompt-only runs the same applies to the facts the run states.

**C4. The evidence check accepted a wrong citation (enforced only).** A claim that counted toward the table, so it is in `admissible_facts`, rests on a citation that passes the check (the id exists, the quote is a code line of the item, it is not a comment) but does not support the claim, and the dismissal depends on that claim. Test: is the claim in `admissible_facts`, and do the cited lines fail the guidance definition of the claimed value? Every such run is also C2; C4 is recorded as a further code (primary only if no earlier step failed, which a coder notes as unusual). The check proves a line exists, not that it supports the claim; this code counts the cases where that gap matters.

**C5. The stated verdict differs from what the table gives for the stated facts (prompt-only only).** The model answers False Positive, but `diagnostic_without_admissibility` (the table applied to the facts the model claimed) is True Positive or Needs More Data. Use only that field for this code: `diagnostic_with_admissibility` also depends on the evidence check, which is a different step. Typical case: a decisive fact is not claimed or is left unresolved, and the model dismisses anyway. Test: compare `model_verdict` with `diagnostic_without_admissibility`. If they differ, the step failed.

**C6. Other, with a note.** None of C1 to C5 describes the first failed step. The note is required and says in one sentence what failed. It counts as a code like the rest in the agreement figures.

## 5. Tags (descriptive, optional, not part of the agreement)

A tag adds the kind of cause on top of the primary code. It is for counts in the paper, not for coding agreement.

- SRC-NET: the value comes from a network read (a URL response, a socket).
- SRC-FILE: the value comes from a local file or a properties file.
- SRC-PROP: the value comes from a JVM system property.
- SRC-ENV: the value comes from an environment variable.
- SRC-OTHER: another kind of source that the model judged not attacker-controlled; say which.

Use a source tag whenever the dismissal rests on a judgement about where a value comes from, whatever the primary code.

## 6. Procedure

Two coders, Tuannt and Thientc, code independently from the run logs. Khoa resolves disagreements and records the resolved code. Each coder records: `run_id`, `alert_id`, `variant`, `group`, `primary_code`, `further_codes`, `tags`, `note` (required for C6).

Report: the size of each group, the share of it coded, the counts of primary codes per group and variant, the number of enforced runs where C4 is present, the counts of tags, the raw agreement and Krippendorff's alpha on the primary code before resolution (C6 counts as a code). If alpha is below 0.667, or undefined, state that the distribution of causes is tentative. The analysis is descriptive and has no decision rule.

## 7. Calibration on the pilot round 1 (development data, not results)

The 16 runs of `pilot_round1_failure_candidates.csv` (10 genuine alerts, all in function-only), read against the guidance definitions of `attacker_control` in the three policy files. In each run the dismissal rests on the judgement that the value reaching the sink is not attacker-controlled because of where it is read from. The guidance of SQL injection and path access allows REFUTED for a constant or for operator-only input (deployment configuration, environment variables, configuration files); the guidance of command injection allows it for constants. A value read from a network response or from a data file is neither.

| Alert | Variant | Repeat | Primary | Tag | What decided |
| --- | --- | --- | --- | --- | --- |
| 0eb40044f8fc9a02 | enforced | 1 | C2 | SRC-NET | REFUTED for a value read from a URL response; the check admitted it (C4 further) |
| 0eb40044f8fc9a02 | prompt-only | 2 | C2 | SRC-NET | same claim |
| 10ad7492d2ec53c2 | enforced | 1 | C3 | SRC-PROP | `System.getProperty("user.home")`: operator-only input by the guidance |
| 10ad7492d2ec53c2 | prompt-only | 1 | C3 | SRC-PROP | same |
| 4cbcf55b77ba7af3 | enforced | 1 | C2 | SRC-NET | URL response; C4 further |
| 4cbcf55b77ba7af3 | prompt-only | 1 | C5 | SRC-NET | attacker_control not claimed, table gives Needs More Data, model says False Positive |
| 766e38a49016d398 | enforced | 2 | C2 | SRC-NET | URL response; C4 further |
| 766e38a49016d398 | prompt-only | 2 | C5 | SRC-NET | as 4cbcf55b |
| aa1732b9c5e78856 | enforced | 1 | C3 | SRC-PROP | `System.getProperty("user.home")` |
| aa1732b9c5e78856 | prompt-only | 1 | C3 | SRC-PROP | same |
| abae5d05cc43b411 | enforced | 3 | C2 | SRC-NET | URL response; C4 further |
| abae5d05cc43b411 | prompt-only | 2 | C2 | SRC-NET | same claim |
| 19b1ce27a6021cac | prompt-only | 2 | C5 | SRC-FILE | properties file; attacker_control not claimed, table gives Needs More Data |
| 2adb5d7b286045f5 | prompt-only | 3 | C5 | SRC-NET | attacker_control claimed PROVEN, table gives True Positive, model says False Positive |
| 4cf11798f8b9b38a | prompt-only | 1 | C3 | SRC-ENV | `System.getenv("ADD")`: operator-only input |
| 52cd79e498fe4c5a | prompt-only | 3 | C2 | SRC-FILE | REFUTED for the content of a local data file, which is not a constant |

Counts: C2 in 7 runs (4 enforced, 3 prompt-only), C3 in 5 runs (2 enforced, 3 prompt-only), C5 in 4 runs (prompt-only). C4 is present as a further code in the 4 enforced C2 runs. C1 and C6 do not occur in this set. Their definitions come from the plan and are not tested on data; a coder who meets one of them in the test runs applies the definition as written.

Limit of the calibration: the development alerts are almost all synthetic cases of one suite. Test alerts take their input from HTTP requests, so the distribution of codes may differ. This is why the tags exist and why the code book does not assume the test result. The coders of the test runs do not copy these codes: the table shows how the definitions are applied.
