# Recovery archive workflow 403: investigation and ready patch

Live state 2026-12-17 (main 1a1f98f, #198-#201 merged): the
`recovered-source` job in `.github/workflows/recovery-validation.yml`
validates fine, but its four publishing steps are gated
`if: github.event_name != 'pull_request'`, so every push to main
runs `peter-evans/create-pull-request`, which fails HTTP 403:
the repository setting "Allow GitHub Actions to create and approve
pull requests" is off, and the workflow `permissions:` block
(contents/pull-requests write) cannot override that setting.
#195 (still open, stale base) already diagnosed this and carries
the same fix as a patch; it is not on main.

Fix: publishing becomes explicit opt-in. The four steps run only
on `workflow_dispatch` with input `publish_recovery_pr=true`
(default false); push/PR runs are validation-only and cannot 403
on PR creation. Ready patch: `docs/recovery-workflow-403-fix.patch`
(regenerated against current main; hunk line numbers verified,
4 condition replacements + dispatch input).

Why it is a patch, not a commit: applying it edits
`.github/workflows/*`, which requires the GitHub App `workflows`
permission. The connector does not have it (#195 verified both
push paths return 403 "Resource not accessible by integration").
No bypass was attempted (no alternate token, no renaming tricks).

To apply (Lucas or GPT with web access, one minute):
1. `git apply docs/recovery-workflow-403-fix.patch`, commit, push
   from an account with workflows permission; or paste the same
   edits in the GitHub web editor.
2. Or grant the Muse GitHub App the `workflows` permission and
   ask for the commit to be made directly.
3. Optionally enable "Allow GitHub Actions to create and approve
   pull requests" (Settings > Actions > General) if publishing
   recovery PRs is actually wanted; with the patch it is only
   needed for manual opt-in runs.

Guard test: `experiments/native-dataplane/test_recovery_workflow_patch.py`
fails if the patch no longer matches the workflow's four publish
conditions, so the patch cannot silently rot before it is applied.
Once applied, delete the patch and this note in the same commit.
