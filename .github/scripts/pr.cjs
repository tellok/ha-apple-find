const VERSION_BRANCH = "release/version-update";
const MARKER = "<!-- ci-toolkit:version-pr -->";
const SHA = /^[a-f0-9]{40}$/;
const ZERO_SHA = "0".repeat(40);

function isCommitSHA(value) {
  return typeof value === "string" && value.length === 40 && SHA.test(value) && value !== ZERO_SHA;
}

function sameRepository(pr, repository) {
  return pr.head.repo?.full_name === repository && pr.base.repo?.full_name === repository;
}

function managed(pr, repository, defaultBranch) {
  return sameRepository(pr, repository)
    && pr.head.ref === VERSION_BRANCH
    && pr.base.ref === defaultBranch
    && pr.body?.includes(MARKER);
}

async function resolvePR(github, context, core) {
  const fresh = context.eventName === "workflow_dispatch";
  const event = context.payload;
  const request = fresh ? event.inputs : {
    pr: String(event.pull_request.number),
    head: event.pull_request.head.sha,
    base: event.pull_request.base.sha,
    target: event.pull_request.base.ref,
  };
  if (!/^[1-9][0-9]*$/.test(request.pr) || !request.target
    || !isCommitSHA(request.head) || !isCommitSHA(request.base)) {
    throw new Error("Invalid PR validation identity");
  }

  const repository = event.repository.full_name;
  const repo = context.repo;
  if (fresh && context.ref !== `refs/heads/${event.repository.default_branch}`) {
    throw new Error("Target refreshes must run from the default branch");
  }
  for (let attempt = 0; attempt < (fresh ? 12 : 1); attempt++) {
    const { data: pr } = await github.rest.pulls.get({ ...repo, pull_number: Number(request.pr) });
    if (pr.base.repo.full_name !== repository || (fresh && !sameRepository(pr, repository))) {
      throw new Error("Fork PRs must run under GitHub's native workflow approval");
    }
    if (!isCommitSHA(pr.head.sha) || !["open", "closed"].includes(pr.state)) {
      throw new Error("Incomplete PR identity");
    }
    const stale = reason => {
      core.notice(`PR #${request.pr} superseded (${reason}). Discarding this run.`);
      core.setOutput("stale", "true");
      return null;
    };
    if (pr.state === "closed") return stale("closed");
    if (pr.base.ref !== request.target) return stale("retargeted");
    if (pr.head.sha !== request.head) return stale("source advanced");
    const { data: ref } = await github.rest.git.getRef({ ...repo, ref: `heads/${pr.base.ref}` });
    if (!isCommitSHA(ref.object.sha)) throw new Error("Invalid target SHA");
    if (ref.object.sha !== request.base) return stale("target advanced");
    const merge = fresh ? pr.merge_commit_sha : context.sha;
    if (merge && !isCommitSHA(merge)) throw new Error("Invalid PR merge SHA");
    if (merge && pr.mergeable !== false) {
      const { data: commit } = await github.rest.git.getCommit({ ...repo, commit_sha: merge });
      if (commit.parents.length === 2
        && commit.parents[0].sha === request.base
        && commit.parents[1].sha === request.head) {
        const version = Boolean(managed(pr, repository, event.repository.default_branch));
        core.info(`PR #${request.pr} head=${request.head} base=${request.base} merge=${merge}`);
        for (const [key, value] of Object.entries({ merge, version, head: request.head, base: request.base })) {
          core.setOutput(key, value);
        }
        return merge;
      }
    }
    if (fresh && pr.mergeable !== false) await new Promise(resolve => setTimeout(resolve, 5000));
    else break;
  }
  throw new Error("GitHub did not provide a merge commit for the current PR source and target");
}

async function dispatchRefreshes(github, context, core) {
  const repository = context.payload.repository;
  const target = context.ref.slice("refs/heads/".length);
  const repo = context.repo;
  const prs = await github.paginate(github.rest.pulls.list, {
    ...repo, state: "open", base: target, per_page: 100,
  });
  for (const pr of prs) {
    if (!sameRepository(pr, repository.full_name)) {
      core.warning(`PR #${pr.number} requires a native pull_request run for the new target. Fork approval is not transferable.`);
      continue;
    }
    const { data: ref } = await github.rest.git.getRef({ ...repo, ref: `heads/${target}` });
    if (ref.object.sha !== context.sha) return;
    if (pr.merge_commit_sha && pr.base.sha === context.sha) {
      const checks = await github.paginate(github.rest.checks.listForRef, {
        ...repo, ref: pr.merge_commit_sha, check_name: "Validate integration", per_page: 100,
      });
      if (checks.some(check => check.app?.slug === "github-actions"
        && check.conclusion === "success")) continue;
    }
    await github.rest.actions.createWorkflowDispatch({
      ...repo, workflow_id: "validate.yml", ref: repository.default_branch,
      inputs: { pr: String(pr.number), head: pr.head.sha, base: context.sha, target },
    });
  }
}

async function releasePR(github, context, core, pushSource) {
  const event = context.payload;
  const manual = context.eventName === "workflow_dispatch";
  const source = manual ? event.inputs.source : pushSource;
  let number = manual ? String(event.inputs.pr) : "";
  if (!SHA.test(source)) throw new Error("Expected the full release merge commit SHA");

  if (!manual) {
    const prs = await github.paginate(github.rest.repos.listPullRequestsAssociatedWithCommit, {
      ...context.repo, commit_sha: source, per_page: 100,
    });
    const pr = prs.find(pr => pr.merged_at && pr.merge_commit_sha === source
      && managed(pr, event.repository.full_name, event.repository.default_branch));
    if (!pr) throw new Error(`No merged managed version PR matches ${source}`);
    number = String(pr.number);
  }
  if (!/^[1-9][0-9]*$/.test(number)) {
    throw new Error("Expected the merged version PR number");
  }
  const { data: pr } = await github.rest.pulls.get({ ...context.repo, pull_number: Number(number) });
  if (!pr.merged || pr.merge_commit_sha !== source
    || !managed(pr, event.repository.full_name, event.repository.default_branch)
    || !SHA.test(pr.head.sha)) {
    throw new Error("The source is not the merge of a managed version PR into the default branch");
  }
  core.setOutput("source", source);
  core.setOutput("head", pr.head.sha);
  core.setOutput("number", number);
}

function itemPollingRequest({ eventName, event, githubSha, githubRef, resolved = {} }) {
  if (!event || typeof event !== "object" || Array.isArray(event)) {
    throw new Error("Invalid GitHub event payload");
  }
  if (eventName === "push" && event.deleted === true) return { skip: "deleted-branch" };
  if (!["pull_request", "workflow_dispatch", "push"].includes(eventName) || !isCommitSHA(githubSha)) {
    throw new Error("Invalid GitHub event or SHA");
  }

  if (eventName === "push") {
    const defaultBranch = event.repository?.default_branch;
    if (typeof defaultBranch !== "string" || !defaultBranch
      || typeof githubRef !== "string" || !githubRef.startsWith("refs/heads/") || event.ref !== githubRef
      || typeof event.created !== "boolean" || typeof event.forced !== "boolean" || event.after !== githubSha
      || (event.created ? event.before !== ZERO_SHA : !isCommitSHA(event.before))) {
      throw new Error("Invalid push identity");
    }
    if (event.before === githubSha) throw new Error("Push before equals candidate");
    return {
      kind: "push", candidate: githubSha, branch: githubRef.slice("refs/heads/".length), defaultBranch,
      before: event.before, created: event.created, forced: event.forced,
    };
  }

  const refresh = eventName === "workflow_dispatch";
  const input = event.inputs ?? {};
  const supplied = value => value !== undefined && value !== "";
  const hasResolved = Object.values(resolved).some(supplied);
  if (refresh && !supplied(input.pr)) {
    if (hasResolved || [input.head, input.base, input.target].some(supplied)) {
      throw new Error("Partial target refresh identity in manual validation");
    }
    return { kind: "manual", candidate: githubSha };
  }

  if (![resolved.base, resolved.head, resolved.merge].every(isCommitSHA)
    || resolved.base === resolved.merge || !["true", "false"].includes(resolved.version)) {
    throw new Error("Invalid resolved PR identity");
  }
  if (refresh) {
    const defaultBranch = event.repository?.default_branch;
    if (typeof defaultBranch !== "string" || !defaultBranch || githubRef !== `refs/heads/${defaultBranch}`
      || typeof input.pr !== "string" || !/^[1-9][0-9]*$/.test(input.pr)
      || typeof input.target !== "string" || !input.target
      || input.base !== resolved.base || input.head !== resolved.head) {
      throw new Error("Invalid target refresh identity");
    }
  } else if (githubSha !== resolved.merge || event.pull_request?.base?.sha !== resolved.base
    || event.pull_request?.head?.sha !== resolved.head) {
    throw new Error("Native PR event does not match the resolved merge identity");
  }
  return {
    kind: refresh ? "target-refresh" : "native-pr", candidate: resolved.merge,
    base: resolved.base, head: resolved.head, version: resolved.version === "true",
  };
}

function pushItemPollingFallback(request, beforeIsAncestor) {
  if (request.created) return "branch-created";
  if (beforeIsAncestor === true) return null;
  if (!request.forced) throw new Error("Normal push before is unavailable or is not an ancestor");
  return beforeIsAncestor === null ? "forced-before-missing" : "forced-before-not-ancestor";
}

function selectItemPollingBase(request, { checkedOut, parents, beforeIsAncestor, defaultSha, mergeBases = [] }) {
  if (request.skip) return { status: "SKIPPED", reason: request.skip };
  const { kind, candidate } = request;
  if (candidate !== checkedOut) throw new Error("Checkout HEAD differs from the candidate");
  const result = (eventBase, source, coverage, reason, push) => {
    if (!isCommitSHA(eventBase) || eventBase === candidate) throw new Error("No distinct commit baseline");
    return {
      status: "SELECTED", event: kind, event_base: eventBase, candidate, source, coverage, reason,
      ...(push && { push }),
    };
  };
  if (kind === "native-pr" || kind === "target-refresh") {
    if (parents.length !== 2 || parents[0] !== request.base || parents[1] !== request.head) {
      throw new Error("PR merge parents differ from resolved base and head");
    }
    if (request.version) return { status: "SKIPPED", reason: "managed-version-pr" };
    return result(request.base, "pr-base", "pr-merge", "resolved-merge-parents");
  }
  if (kind === "manual") return result(parents[0], "first-parent", "last-commit", "manual-validation");

  const fallback = pushItemPollingFallback(request, beforeIsAncestor);
  const push = {
    before: request.before, created: request.created, forced: request.forced,
    fallback_reason: fallback, default_sha: defaultSha ?? null,
  };
  if (!fallback) return result(request.before, "push-before", "whole-push", "before-is-ancestor", push);

  let reason;
  if (request.branch === request.defaultBranch) reason = "default-branch-push";
  else if (!defaultSha) reason = "default-branch-missing";
  else if (mergeBases.length === 0) reason = "no-merge-base";
  else if (mergeBases.length > 1) reason = "multiple-merge-bases";
  else if (mergeBases[0] === candidate) reason = "merge-base-is-candidate";
  else return result(mergeBases[0], "default-branch-merge-base", "development-branch", "unique-merge-base", push);
  return result(parents[0], "first-parent", "last-commit", reason, push);
}

module.exports = {
  resolvePR, dispatchRefreshes, releasePR, isCommitSHA, itemPollingRequest,
  pushItemPollingFallback, selectItemPollingBase,
};
