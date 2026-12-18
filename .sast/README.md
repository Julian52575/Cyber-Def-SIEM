# `.sast/`: Static Application Security Testing

[`ci-sast.yml`](../.github/workflows/ci-sast.yml) runs CodeQL and Semgrep on every ready PR and
push to `main`. Drafts and fork PRs are skipped. CodeQL is set up in the workflow itself;
Semgrep runs through [`bin/semgrep.py`](bin/semgrep.py), in CI and locally.

## Semgrep

```sh
just check-sast          # scan the worktree, save the report and print it
just check-sast podman   # the same, with podman
just check-sast-report   # print the last report, and whether it is still current
```

- **Rules**: the `p/default` registry pack, downloaded at each scan, so a new rule can report
  code that did not change. The image is pinned in the script.
- **Files**: all of the repo except what git ignores and what Semgrep skips by default,
  which includes `tests/`. Jinja2 templates are only partly parsed.
- **Gate**: an error fails the scan, a warning is only reported.
- **Report**: in `.sast/local/semgrep/` (git-ignored); in CI, in the run summary and the
  `semgrep-results` artifact.

To make SAST block merges, add `ci-sast-required` to `required_status_checks` in
`.github/rulesets/main.json`.

## False positives

Fix the code when the finding is real. Otherwise silence that rule on that line, and say why:

```python
# The my_siem group must enter the folder to read the flogs.
# nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
os.chmod(p, 0o750)
```

A rule that can never apply to the project goes in `EXCLUDED_RULES`, in the script.
