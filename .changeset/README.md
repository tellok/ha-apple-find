# Changesets

For user-visible changes, run `npm ci --ignore-scripts` and `npm exec -- changeset`.
Select `ha-apple-find`, choose the bump, and describe the change in
English. Include the generated Markdown file in your PR. CI and documentation
changes that do not affect users can omit a Changeset.

## Release workflow

Set the repository Actions secret `VERSION_PR_TOKEN` to a fine-grained
personal access token scoped to this repository with Contents and Pull
requests read/write permissions. After Changesets reach `main`, **Prepare
version PR** maintains the `release/version-update` PR. Review the version,
CHANGELOG and consumption record before merging it.

**Validate** checks the test merge for pull requests. Target-branch pushes
schedule fresh checks for same-repository PRs against the exact new base.
If the refreshed merge changes the validation workflow relative to the
default branch, trigger a native PR run to use the merged workflow.
Fork PRs use GitHub's native Actions approval. When their base moves without
a source update, they need a fresh native PR event so GitHub can apply that
approval policy. On a managed version PR, `[skip prettier]` in the head
commit message skips only the formatting check for that commit.

The workflow checks the PR identity before testing and again before reporting.
If the PR closes or its source or target changes, a separate job cancels
the superseded run in this repository. It has no checkout and can only
request cancellation of its own run ID. Fork runs have read-only tokens
and discard obsolete results without requesting cancellation.
API errors, conflicts and unverifiable merge parents fail validation.
A branch push alone does not validate a PR merge.

Run `node --test .github/scripts/pr.test.cjs` to check these rules locally.
Ordinary integration checks run HACS, hassfest and the Python test suite
using `.github/actions/integration-check/Dockerfile`. **Release integration** scans each normal push
to `main` for a change to `.changeset/release.json` on the first-parent
history. If the record is unchanged, release checks and publishing are
skipped. Otherwise, the workflow verifies the managed version PR and runs
the same checks on its exact merge commit before publishing
`v<version>` with `apple_find.zip`.

To recover the same release, run **Release integration** from `main` with
the original version PR number and full merge SHA. If a published ZIP has
different bytes, the workflow stops and preserves it.

The GitHub release and version PR actions are pinned to
`tellok/actions` main at `9df224593aad286a012adc6760fa7de7cb175e22`,
verified on 2026-12-13 against the
[release skill](https://github.com/tellok/dotfiles/blob/fab2cbfd22ceeca541af6946c5ead460fdedcd2a/HOME/.agents/skills/design-pr-versionization/SKILL.md).
