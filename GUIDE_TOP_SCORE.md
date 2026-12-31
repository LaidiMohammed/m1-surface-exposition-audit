# P7 — Recommendations for top score

> Companion to `GUIDE_NOTE_MAXIMALE.md`. This file lists what to fix, what to add, and what to avoid to reach the top of the grid (comprehension 20, methodology 20, experiments 30, report 20, presentation 10). No measurement or number may be added here unless it comes from a file in `evidence/` or `results/`.

---

## 1. Fix first (these can cost points)

| # | Action | Why | Done when |
|---|---|---|---|
| 1.1 | Verify each CVSS score and version range on NVD (https://nvd.nist.gov) | `docs/cve_table.csv` values were not checked against NVD by the author of this file | Each row has the NVD access date and the score as shown on NVD |
| 1.2 | Re-check CVE-2023-41056 (Redis): description and affected ranges | The description and ranges must match NVD exactly | Row matches NVD text |
| 1.3 | Prove the OpenSSH backport claim (CVE-2024-6387) | Currently an assertion | `apt changelog openssh-server` (or the package changelog) saved to `evidence/T1/openssh_changelog.txt`, with the relevant line quoted in the report |
| 1.4 | Re-run tests and secret scan on the final commit | Claims without saved output are not trusted | `evidence/checks/pytest.txt` and `evidence/checks/secret_scan.txt` committed |
| 1.5 | Make the commit hash cited in the report match the final commit | Hash in the report must point to the delivered state | Hash checked with `git log -1` before submission |

## 2. Fiche technique: target structure (max 2 pages)

Order of sections on page 1:

1. **Objective** in one sentence.
2. **Results table**: open TCP ports T0 / T1, Lynis index T0 / T1, measures applied / not applied, CVE applicable / not applicable.
3. **Reproduction**: 5 to 8 numbered commands, each pointing to a file in the repo.
4. **Scope and ROE**: target IP, network, no external traffic, no published host ports.
5. **Limits**: M6 and M7 not applied, why, and the VM plan.

Page 2:

6. **Sources** with access dates (NVD, Ubuntu security notices, CIS, ANSSI, MITRE ATT&CK).
7. **Links**: repository and `GUIDE_NOTE_MAXIMALE.md`.

Rules: exact numbers only, no adjectives in place of data, no measure without evidence.

## 3. Differentiators (what few groups will do)

Ranked by expected impact on the grade:

| Rank | Addition | Effort | Expected benefit |
|---|---|---|---|
| 1 | **Run M6 and M7 in an Ubuntu VM** (Vagrant or VirtualBox, if disk allows) and report the difference | High | Turns the main limitation into a finding; directly answers the "limits" criterion |
| 2 | **Reproducible CVE script** `scripts/check_cve.py`: queries the NVD API by product and version, saves raw JSON to `evidence/cve/`, writes `docs/cve_table.csv` | Medium | Lets a grader re-run the method; strengthens methodology |
| 3 | **OpenSCAP or CIS-profile result** for the target, if a profile exists for the Ubuntu version used | Medium | A standard benchmark score beats a self-chosen index |
| 4 | **Per-service risk score** with a stated formula (for example: exposure × version risk × misconfiguration) | Low | Makes prioritisation explicit and checkable |
| 5 | **One-command pipeline** (`make all` or `scripts/run_all.sh`): T1 collection, comparison, report build | Medium | Shows method, not just results |
| 6 | **Before/after figure** generated from the CSVs, used in the fiche and the dashboard | Low | Fast to read for the grader |

Do ranks 1 and 2 first. They have the largest effect on the grid.

## 4. Report (`docs/rapport_technique.md`) : checks

- Section order follows the course's required deliverables.
- Each claim cites a file in `evidence/` or `results/`.
- A "not proven" paragraph lists M6, M7, unconfirmed CVEs, and the `--top-ports` sampling bias.
- Recommendations are prioritised: 1) updates, 2) SSH configuration, 3) network and firewall, 4) audit logging (auditd, in VM).
- Page count: 4 to 6 pages.

## 5. Presentation (10 %)

- Demo in 5 to 8 minutes, timed at least twice.
- Each member answers at least one question without notes: why `filtered` differs from `closed`, why `--top-ports 10000`, why CVEs are not exploited, why the Lynis gain is small.
- Show one live command, not only screenshots.

## 6. Things to avoid

- Any number not traced to `evidence/` or `results/`.
- Exploiting a CVE, even to confirm it. This breaks the course's ethics rules.
- Measures marked `oui` without a test output.
- Adding measures faster than they can be verified. Ten verified measures outscore twenty unverified ones.
- Leaving the old `P7-audit-surface-exposition.md` (the first draft) in the repo as if it were the final plan.

## 7. Final checklist

- [ ] 1.1 to 1.5 done
- [ ] Fiche rewritten to the two-page structure (§2)
- [ ] At least ranks 1 and 2 of §3 attempted, or the limit clearly stated
- [ ] Report checked against §4
- [ ] Demo timed and rehearsed by each member (§5)
- [ ] No unverified numbers anywhere (§6)
- [ ] Final commit hash matches the report
