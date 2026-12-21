# Pre-public checklist

The repository stays **private** until every box below is ticked by the owner. Nothing here is
done automatically: the visibility flip is a manual, owner-only action.

## A. Automated gates (run locally, also enforced in CI)

```bash
ruff check . && ruff format --check . && mypy
pytest tests/unit tests/adversarial tests/golden tests/e2e
python scripts/make_golden_audit.py && git diff --exit-code fixtures/audit
draftgate audit-verify fixtures/audit/golden.jsonl --pin fixtures/audit/golden.pin --strict
python scripts/check_public_safety.py --require-private-terms   # tree + all history + your private names
python scripts/mutation_check.py               # every mutation must be killed
pip-audit                                      # dependency advisories (optional locally)
```

- [ ] All commands exit 0 on the commit that will go public.
- [ ] CI is green on that commit (`checks` on Python 3.11 and 3.13, and `secret-scan`).
- [ ] `python scripts/check_public_safety.py` was run on a **fresh clone** (not only the working
      copy), so untracked local files cannot hide anything.

## B. Owner decisions and settings (cannot be automated)

- [ ] **License holder.** `LICENSE` is MIT with `Copyright (c) 2026 TashiAI`. Confirm the name
      (a person or an organisation) or edit it.
- [ ] **Commit identity.** Every commit uses a no-reply address (the safety script checks this).
      Confirm that is the public identity you want attached to the history.
- [ ] **Private names list.** Put your private project/ticket/tooling names, one case-insensitive
      regex per line, in `.private-terms` (git-ignored) or `$DRAFTGATE_PRIVATE_TERMS_FILE`, and run
      the safety script with `--require-private-terms`. The repo itself contains none of them.
- [ ] **Publish from a fresh, squashed repository.** Milestone 1 history (commit `5c98956`) contains
      the old obfuscated private-name patterns and a local username in a test. Do not make that
      history public and do not rewrite it in place: create a new repository from one squashed
      commit of the final tree, then run the safety script on the fresh clone.
- [ ] **GitHub secret scanning + push protection.** Not available on a private repo without
      GitHub Advanced Security. Enable both under Settings, Code security, right after the flip
      (gitleaks in CI covers the private period).
- [ ] **Private vulnerability reporting.** Enable it (Settings, Code security) so the
      `SECURITY.md` reporting route works.
- [ ] **Branch protection on `main`.** Require the `checks` and `secret-scan` jobs and a pull
      request before merging.
- [ ] **Read once more:** `README.md`, `docs/phase1-plan.md`, `SECURITY.md`. They must make no
      claim the code does not back (the README results table is generated from real runs).
- [ ] **Audit pin habit.** Decide where you will store `draftgate audit-pin --out` (a place the
      agent and the data directory cannot write) and how often you will refresh it.

## C. The flip

1. Re-run section A on the final commit.
2. Settings, General, Danger Zone, **Change visibility**, Public.
3. Immediately enable secret scanning + push protection and private vulnerability reporting.
4. Check the Actions run triggered by the visibility change is green.

## D. If something is found after the flip

Rotate anything that looked like a credential, then make the repository private again while
you investigate. Deleting a commit does not un-publish it.
