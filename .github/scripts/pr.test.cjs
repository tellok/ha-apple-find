const assert = require("node:assert/strict");
const test = require("node:test");
const { resolvePR, dispatchRefreshes } = require("./pr.cjs");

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
