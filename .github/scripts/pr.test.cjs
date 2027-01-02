const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const test = require("node:test");
const { resolvePR, dispatchRefreshes } = require("./pr.cjs");
const { staticGeneration } = require("./item-polling-base.cjs");

const base = "a".repeat(40), head = "b".repeat(40), merge = "c".repeat(40), next = "d".repeat(40);

function fixture(refresh = false) {
  const repo = { full_name: "owner/project", default_branch: "main" };
  const pr = {
    number: 46, state: "open", mergeable: true, merge_commit_sha: merge,
    base: { repo, ref: "main", sha: base }, head: { repo, ref: "fix", sha: head },
  };
  const context = {
    repo: { owner: "owner", repo: "project" }, sha: refresh ? base : merge,
    eventName: refresh ? "workflow_dispatch" : "pull_request", ref: "refs/heads/main",
    payload: { repository: repo, pull_request: structuredClone(pr),
      inputs: { pr: "46", head, base, target: "main" } },
  };
  const outputs = {};
  const core = { info() {}, notice() {}, setOutput(k, v) { outputs[k] = v; } };
  const rest = {
    pulls: { get: async () => ({ data: pr }) },
    git: {
      getRef: async () => ({ data: { object: { sha: pr.base.sha } } }),
      getCommit: async () => ({ data: { parents: [{ sha: base }, { sha: head }] } }),
    },
  };
  const github = { rest };
  return { pr, rest, context, outputs, github, core, resolve: () => resolvePR(github, context, core) };
}

for (const refresh of [false, true]) {
  const entry = refresh ? "refresh" : "native";
  test(entry + " validates both merge parents and requests full checks", async () => {
    const f = fixture(refresh);
    assert.equal(await f.resolve(), merge);
    assert.deepEqual(f.outputs, { merge, version: false, base, head });
  });

  test(entry + " discards a late run without a merge or permission to publish", async () => {
    for (const move of [
      pr => { pr.head.sha = next; }, pr => { pr.base.sha = next; },
      pr => { pr.base.ref = "other"; }, pr => { pr.state = "closed"; },
    ]) {
      const f = fixture(refresh);
      move(f.pr);
      f.rest.git.getCommit = assert.fail;
      assert.equal(await f.resolve(), null);
      assert.deepEqual(f.outputs, { stale: "true" });
    }
  });

  test(entry + " rechecks after validation and rejects a superseded result", async () => {
    const f = fixture(refresh);
    assert.equal(await f.resolve(), merge);
    f.pr.head.sha = next;
    assert.equal(await f.resolve(), null);
    assert.equal(f.outputs.stale, "true");
  });

  test(entry + " keeps real errors visible", async () => {
    const f = fixture(refresh);
    f.pr.mergeable = false;
    await assert.rejects(f.resolve, /merge commit/);
    f.pr.mergeable = true;
    f.rest.git.getRef = async () => { throw new Error("API unavailable"); };
    await assert.rejects(f.resolve, /API unavailable/);
    assert.deepEqual(f.outputs, {});
  });
}

test("a bad merge or unauthorized refresh never counts as stale", async () => {
  const native = fixture();
  native.rest.git.getCommit = async () => ({ data: { parents: [{ sha: head }, { sha: base }] } });
  await assert.rejects(native.resolve, /merge commit/);
  const f = fixture(true);
  f.pr.head.repo = { full_name: "another/fork" };
  await assert.rejects(f.resolve, /Fork PRs/);
  f.context.payload.inputs.base = "bad";
  await assert.rejects(f.resolve, /Invalid PR/);
  assert.deepEqual(f.outputs, {});
});

test("resolve rejects zero and noncanonical SHAs without publishing identity outputs", async () => {
  const native = fixture();
  native.context.sha = "0".repeat(40);
  native.rest.git.getCommit = assert.fail;
  await assert.rejects(native.resolve, /Invalid PR merge SHA/);
  const refresh = fixture(true);
  refresh.context.payload.inputs.base = `${base}\n`;
  refresh.rest.pulls.get = assert.fail;
  await assert.rejects(refresh.resolve, /Invalid PR validation identity/);
  assert.deepEqual(native.outputs, {});
  assert.deepEqual(refresh.outputs, {});
});

test("only a successful check on the current merge can suppress a target refresh", async () => {
  for (const conclusion of [null, "failure", "skipped", "cancelled", "stale", "success"]) {
    const f = fixture(true);
    const sent = [];
    f.rest.checks = { listForRef() {} };
    f.rest.actions = { createWorkflowDispatch(request) { sent.push(request.inputs); } };
    f.github.paginate = async (_, args) => args.ref
      ? [{ app: { slug: "github-actions" }, conclusion }] : [f.pr];
    await dispatchRefreshes(f.github, f.context, f.core);
    assert.deepEqual(sent, conclusion === "success" ? [] : [f.context.payload.inputs]);
  }
});

test("native fork approvals stay native and managed versions require the marker and the same repository", async () => {
  const fields = f => {
    f.pr.head.ref = "release/version-update";
    f.pr.body = "<!-- ci-toolkit:version-pr -->";
  };
  const version = fixture();
  fields(version);
  assert.equal(await version.resolve(), merge);
  assert.equal(version.outputs.version, true);
  const ordinary = fixture();
  fields(ordinary);
  ordinary.pr.body = "ordinary change";
  assert.equal(await ordinary.resolve(), merge);
  assert.equal(ordinary.outputs.version, false);
  const fork = fixture();
  fields(fork);
  fork.pr.head.repo = { full_name: "another/fork" };
  assert.equal(await fork.resolve(), merge);
  assert.equal(fork.outputs.version, false);
  const refresh = fixture(true);
  refresh.context.ref = "refs/heads/another-branch";
  refresh.rest.pulls.get = assert.fail;
  await assert.rejects(refresh.resolve, /default branch/);
});

test("refresh does not dispatch for a fork, a superseded target, or a check on an old merge", async () => {
  for (const kind of ["fork", "superseded", "old-merge"]) {
    const f = fixture(true);
    if (kind === "fork") f.pr.head.repo = { full_name: "another/fork" };
    const targetTip = kind === "superseded" ? next : base;
    f.rest.git.getRef = async () => ({ data: { object: { sha: targetTip } } });
    if (kind === "old-merge") f.pr.base.sha = next;
    f.core.warning = () => {};
    f.github.paginate = async (_, args) => {
      assert.ok(!args.ref);
      return [f.pr];
    };
    const dispatched = [];
    f.rest.actions = { createWorkflowDispatch: async request => { dispatched.push(request.inputs); } };
    await dispatchRefreshes(f.github, f.context, f.core);
    assert.deepEqual(dispatched, kind === "old-merge" ? [f.context.payload.inputs] : []);
  }
});

function workflowJob(name) {
  const workflow = readFileSync(join(__dirname, "../workflows/validate.yml"), "utf8");
  const job = workflow.match(new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z-]+:\\s*$|(?![\\s\\S]))`, "m"));
  assert.ok(job, `missing ${name} job`);
  return job[1];
}

function jobScript(job, ...params) {
  const script = job.match(/^          script: \|\n((?: {12}.*\n)+)/m);
  assert.ok(script, "missing inline control script");
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  return new AsyncFunction(...params, script[1]);
}

test("the isolated status job publishes only the current verified merge and requires actual success", async () => {
  const job = workflowJob("report");
  assert.match(job, /!cancelled\(\)/);
  assert.match(job, /needs\.validate\.result != 'cancelled'/);
  assert.ok(job.includes("ref: ${{ github.workflow_sha }}"));
  assert.ok(job.includes("VALIDATION_RESULT: ${{ needs.validate.result }}"));
  assert.match(job, /statuses: write/);
  const report = jobScript(job, "require", "github", "context", "core", "process");
  const workflowRequire = createRequire(join(__dirname, "../../package.json"));
  for (const kind of ["success", "failure", "skipped", "stale", "different-merge", "api-error"]) {
    const f = fixture(true);
    const statuses = [];
    const failures = [];
    f.core.setFailed = message => { failures.push(message); };
    f.rest.repos = { createCommitStatus: async status => { statuses.push(status); } };
    if (kind === "stale") f.pr.head.sha = next;
    if (kind === "api-error") f.rest.git.getRef = async () => { throw new Error("API unavailable"); };
    const run = () => report(workflowRequire, f.github, f.context, f.core, {
      env: { VERIFIED_MERGE: kind === "different-merge" ? next : merge, VALIDATION_RESULT: kind },
    });
    if (kind === "different-merge" || kind === "api-error") {
      await assert.rejects(run, /Merge identity changed|API unavailable/);
    } else {
      await run();
    }
    if (["success", "failure", "skipped"].includes(kind)) {
      assert.equal(statuses.length, 1);
      assert.equal(statuses[0].sha, merge);
      assert.equal(statuses[0].context, "Validate / target refresh");
      assert.equal(statuses[0].state, kind === "success" ? "success" : "failure");
      assert.equal(failures.length, kind === "success" ? 0 : 1);
    } else {
      assert.deepEqual(statuses, []);
      assert.deepEqual(failures, []);
    }
  }
});

test("stale handling rechecks failed native validation and can cancel only its own eligible run", async () => {
  const validate = workflowJob("validate");
  assert.match(validate, /id: current\s+if: "!cancelled\(\) && github\.event_name == 'pull_request'"/);
  assert.match(validate, /if: github\.event_name == 'workflow_dispatch' && inputs\.pr != ''/);
  assert.match(validate, /dispatched_blob.*GITHUB_WORKFLOW_SHA/);
  assert.match(validate, /merged_blob.*HEAD:/);
  assert.match(validate, /if \[\[ "\$dispatched_blob" != "\$merged_blob" \]\]; then[\s\S]*?exit 1/);

  const job = workflowJob("cancel-stale");
  assert.match(job, /!cancelled\(\)/);
  for (const name of ["resolve", "validate", "report"]) {
    assert.ok(job.includes(`needs.${name}.outputs.stale == 'true'`));
  }
  assert.match(job, /github\.event_name == 'workflow_dispatch' \|\| github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
  assert.doesNotMatch(job, /^\s+.*uses: actions\/checkout@/m);
  const cancel = jobScript(job, "github", "context", "core", "setTimeout");
  const calls = [];
  const failures = [];
  const github = { rest: { actions: { cancelWorkflowRun: async request => { calls.push(request); } } } };
  const context = { repo: { owner: "owner", repo: "project" }, runId: 41, payload: { run_id: 92 } };
  await cancel(github, context, { setFailed: reason => { failures.push(reason); } }, resolve => resolve());
  assert.deepEqual(calls, [{ owner: "owner", repo: "project", run_id: 41 }]);
  assert.deepEqual(failures, ["Timed out waiting for cancellation"]);
});

const rootPath = "custom_components/apple_find/backend";
const cliPath = join(__dirname, "item-polling-base.cjs");
const zero = "0".repeat(40);

function gitFixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), "item-polling-git-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
  git("init", "--quiet", "--object-format=sha1", "--initial-branch=main");
  git("config", "user.name", "CI fixture");
  git("config", "user.email", "ci-fixture@example.invalid");
  git("config", "commit.gpgsign", "false");
  mkdirSync(join(cwd, rootPath, "item_findmy"), { recursive: true });
  writeFileSync(join(cwd, rootPath, "native_items.py"), "async def _poll_once():\n    pass\n");
  const accessory = join(cwd, rootPath, "item_findmy/accessory.py");
  writeFileSync(accessory, [
    "class FindMyAccessory:", "    def keypair_for(self):", "        pass", "",
    "class _AccessoryKeyGenerator:", "    def __init__(self):", "        self._hash_cache: dict = {}", "",
  ].join("\n"));
  git("add", "--", rootPath);
  const tree = git("write-tree");
  const eventFile = join(cwd, "event.json");
  let serial = 0;
  const commitWithTree = (commitTree, ...parents) =>
    git("commit-tree", commitTree, ...parents.flatMap(parent => ["-p", parent]), "-m", `Fixture ${++serial}`);
  function run(name, sha, event, env = {}) {
    writeFileSync(eventFile, JSON.stringify(event));
    return spawnSync(process.execPath, [cliPath], {
      cwd, encoding: "utf8", env: {
        ...process.env, GITHUB_EVENT_PATH: eventFile, GITHUB_EVENT_NAME: name, GITHUB_SHA: sha,
        GITHUB_REF: event.ref ?? "refs/heads/main",
        RESOLVED_BASE: "", RESOLVED_HEAD: "", RESOLVED_MERGE: "", RESOLVED_VERSION: "", ...env,
      },
    });
  }
  return {
    git, accessory, commitWithTree, cwd,
    commit: (...parents) => commitWithTree(tree, ...parents),
    checkout: sha => git("update-ref", "HEAD", sha),
    setDefault: sha => git("update-ref", "refs/remotes/origin/main", sha),
    run,
    push: (before, after, updates = {}) => run("push", after, {
      before, after, ref: "refs/heads/topic", deleted: false, created: false, forced: false,
      repository: { default_branch: "main" }, ...updates,
    }),
  };
}

function selected(run) {
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stderr, "");
  const result = JSON.parse(run.stdout);
  assert.equal(result.status, "SELECTED");
  return result;
}

function invalid(run, reason) {
  assert.equal(run.status, 1);
  assert.equal(run.stdout, "");
  assert.match(run.stderr, /^INVALID_BASELINE: /);
  assert.match(run.stderr, reason);
}

test("push uses the full before-to-after range even when before is older than the first parent", t => {
  const f = gitFixture(t);
  const first = f.commit();
  const middle = f.commit(first);
  const candidate = f.commit(middle);
  f.checkout(candidate);
  writeFileSync(f.accessory, "broken contents in the worktree\n");
  for (const forced of [false, true]) {
    const result = selected(f.push(first, candidate, { forced }));
    assert.equal(result.event_base, first);
    assert.equal(result.perf_base, first);
    assert.equal(result.candidate, candidate);
    assert.equal(result.coverage, "whole-push");
    assert.equal(result.generation_reason, "current-structure");
    assert.equal(result.transition_sha, null);
    assert.deepEqual(result.push, { before: first, created: false, forced, fallback_reason: null, default_sha: null });
  }
});

test("created and rewritten development branches use the unique fork point fixed from the default ref", t => {
  const f = gitFixture(t);
  const forkPoint = f.commit();
  const previous = f.commit(forkPoint);
  const defaultSha = f.commit(forkPoint);
  const candidate = f.commit(f.commit(forkPoint));
  f.setDefault(defaultSha);
  f.checkout(candidate);
  for (const [before, flags, reason] of [
    [zero, { created: true }, "branch-created"],
    [previous, { forced: true }, "forced-before-not-ancestor"],
    ["c".repeat(40), { forced: true }, "forced-before-missing"],
  ]) {
    const result = selected(f.push(before, candidate, flags));
    assert.equal(result.event_base, forkPoint);
    assert.equal(result.candidate, candidate);
    assert.equal(result.coverage, "development-branch");
    assert.equal(result.push.fallback_reason, reason);
    assert.equal(result.push.default_sha, defaultSha);
    assert.equal(result.push.before, before);
  }
});

test("fallback explicitly covers the last commit if the default fork point is not unique and distinct", t => {
  const f = gitFixture(t);
  const root = f.commit();
  const left = f.commit(root);
  const right = f.commit(root);
  const candidate = f.commit(left, right);
  f.checkout(candidate);
  const cases = [
    [null, "refs/heads/topic", "default-branch-missing"],
    [f.commit(), "refs/heads/topic", "no-merge-base"],
    [f.commit(right, left), "refs/heads/topic", "multiple-merge-bases"],
    [f.commit(candidate), "refs/heads/topic", "merge-base-is-candidate"],
    [root, "refs/heads/main", "default-branch-push"],
  ];
  // A nested ref must never substitute for the missing exact remote-tracking ref.
  f.git("update-ref", "refs/remotes/origin/main/nested", root);
  for (const [defaultSha, ref, reason] of cases) {
    if (defaultSha) f.setDefault(defaultSha);
    const result = selected(f.push(zero, candidate, { created: true, ref }));
    assert.equal(result.event_base, left);
    assert.equal(result.reason, reason);
    assert.equal(result.source, "first-parent");
    assert.equal(result.coverage, "last-commit");
    assert.equal(result.push.default_sha, ref === "refs/heads/main" ? null : defaultSha);
    if (!defaultSha) f.git("update-ref", "-d", "refs/remotes/origin/main/nested");
  }
});

test("push rejects forged identities, noncommits, missing normal before, and invalid fallbacks", t => {
  const f = gitFixture(t);
  const first = f.commit();
  const candidate = f.commit(first);
  f.checkout(candidate);
  const tree = f.git("rev-parse", `${first}^{tree}`);
  for (const before of [undefined, zero, "e".repeat(39), `${first}\n`, first.toUpperCase(), `${first}^`]) {
    invalid(f.push(before, candidate, { forced: true }), /Invalid push identity/);
  }
  invalid(f.push(candidate, candidate), /equals candidate/);
  invalid(f.push(tree, candidate, { forced: true }), /not the requested commit/);
  invalid(f.push("c".repeat(40), candidate), /Normal push before/);
  invalid(f.push(f.commit(), candidate), /Normal push before/);
  invalid(f.push(first, candidate, { after: first }), /Invalid push identity/);
  invalid(f.push(first, first, { before: candidate }), /Checkout HEAD/);
  invalid(f.push(first, candidate, { repository: { default_branch: "main; git status" } }), /Invalid push branch/);
  invalid(f.push(first, candidate, { ref: "refs/heads/../invalid" }), /Invalid push branch/);
  invalid(f.push(first, candidate, { created: true }), /Invalid push identity/);
  f.checkout(first);
  invalid(f.push(zero, first, { created: true }), /No distinct commit baseline/);
  const deleted = f.push(first, zero, { deleted: true });
  assert.equal(deleted.status, 0, deleted.stderr);
  assert.deepEqual(JSON.parse(deleted.stdout), { status: "SKIPPED", reason: "deleted-branch" });
});

test("native PR and target refresh use the verified ordered merge, independent of dispatch SHA", t => {
  const f = gitFixture(t);
  const a = f.commit();
  const h = f.commit(a);
  const b = f.commit(a, h);
  const dispatch = f.commit(a);
  f.checkout(b);
  const env = { RESOLVED_BASE: a, RESOLVED_HEAD: h, RESOLVED_MERGE: b, RESOLVED_VERSION: "false" };
  const repository = { default_branch: "main" };
  const native = { repository, pull_request: { base: { sha: a }, head: { sha: h } } };
  const refresh = { repository, inputs: { pr: "19", head: h, base: a, target: "main" } };
  for (const [name, sha, event] of [["pull_request", b, native], ["workflow_dispatch", dispatch, refresh]]) {
    const result = selected(f.run(name, sha, event, env));
    assert.equal(result.event_base, a);
    assert.equal(result.candidate, b);
    assert.equal(result.source, "pr-base");
  }
  invalid(f.run("pull_request", h, native, env), /Native PR event/);
  invalid(f.run("workflow_dispatch", dispatch, refresh, { ...env, GITHUB_REF: "refs/heads/topic" }), /target refresh identity/);
  invalid(f.run("workflow_dispatch", dispatch, refresh, { ...env, RESOLVED_MERGE: zero }), /resolved PR identity/);
  const reversed = f.commit(h, a);
  f.checkout(reversed);
  invalid(f.run("pull_request", reversed, native, { ...env, RESOLVED_MERGE: reversed }), /merge parents/);
  const extra = f.commit(a, h, dispatch);
  f.checkout(extra);
  invalid(f.run("workflow_dispatch", dispatch, refresh, { ...env, RESOLVED_MERGE: extra }), /merge parents/);
  f.checkout(b);
  const version = f.run("workflow_dispatch", dispatch, refresh, { ...env, RESOLVED_VERSION: "true" });
  assert.equal(version.status, 0, version.stderr);
  assert.deepEqual(JSON.parse(version.stdout), { status: "SKIPPED", reason: "managed-version-pr" });
});

test("manual validation uses the selected first parent and rejects partial refresh inputs", t => {
  const f = gitFixture(t);
  const parent = f.commit();
  const candidate = f.commit(parent, f.commit());
  f.checkout(candidate);
  const result = selected(f.run("workflow_dispatch", candidate, { inputs: { pr: "", head: "", base: "", target: "" } }));
  assert.equal(result.event_base, parent);
  assert.equal(result.candidate, candidate);
  assert.equal(result.reason, "manual-validation");
  for (const key of ["head", "base", "target"]) {
    invalid(f.run("workflow_dispatch", candidate, { inputs: { [key]: parent } }), /Partial target refresh/);
  }
  invalid(f.run("workflow_dispatch", candidate, {}, { RESOLVED_BASE: parent }), /Partial target refresh/);
  f.checkout(parent);
  invalid(f.run("workflow_dispatch", parent, {}), /No distinct commit baseline/);
});

test("generation requires the exact five-path snapshot or fixed anchor before considering ancestry", () => {
  const oldSha = "4e7cd8ce97bc81fde4a4e9542b767aafc3df0852";
  const currentSha = "5fe5c80111170170799cf32388f3af9888901d3b";
  const oldEntries = [
    ["100644 blob bec278f2afa79ef468af18636d73245f889e015e", "item_attributes.py"],
    ["040000 tree fb1431182b5ce3dbe33c09946a8f53869a8271a7", "item_findmy"],
    ["100644 blob 5170fac255681cf299a28ec12daabde2be2a608a", "item_reports.py"],
    ["100644 blob 0e12ff02f3210b7e63a5973d74313b2696bf5ee9", "item_state.py"],
    ["100644 blob 135f582178e46deb8e42a39f9c32ca4684b0c823", "native_items.py"],
  ];
  const currentEntries = oldEntries.map(([object, path]) => [({
    item_findmy: "040000 tree 0916015f62c220356a3dc2a8f7d4bda98a4d615f",
    "item_reports.py": "100644 blob 7db9f77aade32356c247e76e0dec15f0f99a0876",
    "native_items.py": "100644 blob 17c9810271c368c84b17abee2a8a9bd374eda554",
  })[path] ?? object, path]);
  const lsTree = entries => entries.map(([object, path]) => `${object}\t${rootPath}/${path}\n`).join("");
  assert.deepEqual(staticGeneration(oldSha, ""), { transition: true, reason: "old-anchor" });
  assert.deepEqual(staticGeneration(currentSha, ""), { transition: false, reason: "current-anchor" });
  assert.deepEqual(staticGeneration(base, lsTree(oldEntries)), { transition: true, reason: "old-five-paths" });
  assert.deepEqual(staticGeneration(base, lsTree(currentEntries)), { transition: false, reason: "current-five-paths" });
  assert.equal(staticGeneration(base, lsTree(oldEntries.slice(1))), null);
  assert.equal(staticGeneration(base, lsTree([oldEntries[0], ...currentEntries.slice(1, 4), oldEntries[4]])), null);
});

test("a shallow checkout is rejected before making a fallback decision", t => {
  const f = gitFixture(t);
  const root = f.commit();
  const candidate = f.commit(root);
  f.checkout(candidate);
  writeFileSync(join(f.cwd, ".git/shallow"), `${candidate}\n`);
  invalid(f.push(root, candidate), /requires a full-history checkout/);
});

test("all three markers must belong to the required declarations in the Git snapshot", t => {
  const f = gitFixture(t);
  const native = join(f.cwd, rootPath, "native_items.py");
  const accessorySource = readFileSync(f.accessory, "utf8");
  const nativeSource = readFileSync(native, "utf8");
  for (const [file, content] of [
    [native, "class Unrelated:\n    async def _poll_once(self):\n        pass\n"],
    [f.accessory, accessorySource.replace("class FindMyAccessory:", "class Unrelated:")],
    [f.accessory, accessorySource.replace("self._hash_cache: dict = {}", "example = 'self._hash_cache = {}'")],
  ]) {
    writeFileSync(f.accessory, accessorySource);
    writeFileSync(native, nativeSource);
    writeFileSync(file, content);
    f.git("add", "--", rootPath);
    const unrelated = f.commitWithTree(f.git("write-tree"));
    const candidate = f.commit(unrelated);
    f.checkout(candidate);
    invalid(f.push(unrelated, candidate), /Baseline generation is unknown/);
  }
});
