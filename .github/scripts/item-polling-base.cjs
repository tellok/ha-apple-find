const { spawnSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const {
  isCommitSHA, itemPollingRequest, pushItemPollingFallback, selectItemPollingBase,
} = require("./pr.cjs");

const O = "4e7cd8ce97bc81fde4a4e9542b767aafc3df0852";
const P = "5fe5c80111170170799cf32388f3af9888901d3b";
const BACKEND = "custom_components/apple_find/backend";
const GENERATION_PATHS = [
  "item_attributes.py", "item_findmy", "item_reports.py", "item_state.py", "native_items.py",
].map(name => `${BACKEND}/${name}`);

// git ls-tree entries from the fixed O and P, in path order. This permits
// classification even when the checkout does not contain the reference commits.
const OLD_ENTRIES = [
  "100644 blob bec278f2afa79ef468af18636d73245f889e015e",
  "040000 tree fb1431182b5ce3dbe33c09946a8f53869a8271a7",
  "100644 blob 5170fac255681cf299a28ec12daabde2be2a608a",
  "100644 blob 0e12ff02f3210b7e63a5973d74313b2696bf5ee9",
  "100644 blob 135f582178e46deb8e42a39f9c32ca4684b0c823",
];
const CURRENT_ENTRIES = [
  "100644 blob bec278f2afa79ef468af18636d73245f889e015e",
  "040000 tree 0916015f62c220356a3dc2a8f7d4bda98a4d615f",
  "100644 blob 7db9f77aade32356c247e76e0dec15f0f99a0876",
  "100644 blob 0e12ff02f3210b7e63a5973d74313b2696bf5ee9",
  "100644 blob 17c9810271c368c84b17abee2a8a9bd374eda554",
];

const CHECK_STRUCTURES = `
import ast
import json
import sys

def named(nodes, name, types):
    return next((node for node in nodes if isinstance(node, types) and node.name == name), None)

def assigns_hash_cache(node):
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        targets = [node.target]
    else:
        return False
    return any(isinstance(target, ast.Attribute) and target.attr == '_hash_cache'
               and isinstance(target.value, ast.Name) and target.value.id == 'self'
               for target in targets)

def matches(native, accessory):
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    native = ast.parse(native)
    accessory = ast.parse(accessory)
    item = named(accessory.body, 'FindMyAccessory', ast.ClassDef)
    generator = named(accessory.body, '_AccessoryKeyGenerator', ast.ClassDef)
    initializer = generator and named(generator.body, '__init__', functions)
    return (named(native.body, '_poll_once', functions) and item and initializer
            and named(item.body, 'keypair_for', functions)
            and any(assigns_hash_cache(node) for node in initializer.body))

try:
    print('match' if matches(*json.load(sys.stdin)) else 'no-match')
except SyntaxError:
    print('no-match')
`;

function run(command, args, { input, allowed = [0], env, label = command } = {}) {
  const result = spawnSync(command, args, { input, env, encoding: "utf8", timeout: 30000 });
  if (result.error || !allowed.includes(result.status)) throw new Error(`${label} failed`);
  return result;
}

function git(args, options = {}) {
  return run("git", ["--no-replace-objects", ...args], {
    ...options, label: `git ${args[0]}`, env: { ...process.env, GIT_NO_LAZY_FETCH: "1", GIT_OPTIONAL_LOCKS: "0" },
  });
}

function hasCommit(sha) {
  if (!isCommitSHA(sha)) throw new Error("Invalid commit SHA");
  const result = git(["cat-file", "--batch-check=%(objectname) %(objecttype)"], { input: `${sha}\n` }).stdout.trim();
  if (result === `${sha} missing`) return false;
  if (result !== `${sha} commit`) throw new Error("Object identity is not the requested commit");
  return true;
}

function requireCommit(sha) {
  if (!hasCommit(sha)) throw new Error("Required commit object is unavailable");
  return sha;
}

function isAncestor(base, candidate) {
  return git(["merge-base", "--is-ancestor", base, candidate], { allowed: [0, 1] }).status === 0;
}

function checkBranch(branch) {
  if (git(["check-ref-format", `refs/heads/${branch}`], { allowed: [0, 1] }).status !== 0) {
    throw new Error("Invalid push branch ref");
  }
}

function pushFacts(request) {
  checkBranch(request.branch);
  checkBranch(request.defaultBranch);
  const beforeIsAncestor = !request.created && hasCommit(request.before)
    ? isAncestor(request.before, request.candidate) : null;
  const fallback = pushItemPollingFallback(request, beforeIsAncestor);
  if (!fallback || request.branch === request.defaultBranch) return { beforeIsAncestor };

  const ref = `refs/remotes/origin/${request.defaultBranch}`;
  const refs = git(["for-each-ref", "--format=%(refname)%09%(objectname)", "--", ref]).stdout;
  const exactRef = refs.split("\n").find(line => line.startsWith(`${ref}\t`));
  if (!exactRef) return { beforeIsAncestor };
  const defaultSha = requireCommit(exactRef.slice(ref.length + 1));
  const { stdout } = git(["merge-base", "--all", request.candidate, defaultSha], { allowed: [0, 1] });
  const mergeBases = stdout.trim().split(/\s+/).filter(Boolean).map(requireCommit);
  return { beforeIsAncestor, defaultSha, mergeBases };
}

function staticGeneration(base, tree) {
  if (base === O) return { transition: true, reason: "old-anchor" };
  const matches = entries => tree === entries.map((entry, index) => `${entry}\t${GENERATION_PATHS[index]}\n`).join("");
  if (matches(OLD_ENTRIES)) return { transition: true, reason: "old-five-paths" };
  if (base === P) return { transition: false, reason: "current-anchor" };
  if (matches(CURRENT_ENTRIES)) return { transition: false, reason: "current-five-paths" };
  return null;
}

function generation(base) {
  const fixed = staticGeneration(base, git(["ls-tree", base, "--", ...GENERATION_PATHS]).stdout);
  if (fixed) return fixed;
  if (hasCommit(P) && isAncestor(P, base)) return { transition: false, reason: "current-ancestor" };

  const sourcePaths = [`${BACKEND}/native_items.py`, `${BACKEND}/item_findmy/accessory.py`];
  const markers = git(["ls-tree", "-r", base, "--", ...sourcePaths]).stdout.split("\n");
  if (sourcePaths.every(path => markers.some(line => /^100(?:644|755) blob /.test(line)
    && line.endsWith(`\t${path}`)))) {
    const sources = sourcePaths.map(path => git(["cat-file", "blob", `${base}:${path}`]).stdout);
    const { stdout } = run("python3", ["-I", "-c", CHECK_STRUCTURES], { input: JSON.stringify(sources) });
    if (stdout.trim() === "match") return { transition: false, reason: "current-structure" };
  }
  throw new Error("Baseline generation is unknown");
}

function eventPayload(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new Error("Cannot read GitHub event payload");
  }
}

function main(env) {
  const request = itemPollingRequest({
    eventName: env.GITHUB_EVENT_NAME,
    event: eventPayload(env.GITHUB_EVENT_PATH),
    githubSha: env.GITHUB_SHA,
    githubRef: env.GITHUB_REF,
    resolved: {
      base: env.RESOLVED_BASE, head: env.RESOLVED_HEAD, merge: env.RESOLVED_MERGE, version: env.RESOLVED_VERSION,
    },
  });
  if (request.skip) return selectItemPollingBase(request, {});

  const checkedOut = requireCommit(git(["rev-parse", "--verify", "HEAD"]).stdout.trim());
  if (request.candidate !== checkedOut) throw new Error("Checkout HEAD differs from the candidate");
  if (git(["rev-parse", "--is-shallow-repository"]).stdout.trim() !== "false") {
    throw new Error("Baseline selection requires a full-history checkout");
  }
  const headers = git(["cat-file", "commit", checkedOut]).stdout.split("\n\n", 1)[0];
  const parents = headers.split("\n").filter(line => line.startsWith("parent ")).map(line => line.slice(7));
  const facts = request.kind === "push" ? pushFacts(request) : {};
  const selection = selectItemPollingBase(request, { checkedOut, parents, ...facts });
  if (request.head) requireCommit(request.head);
  if (selection.status === "SKIPPED") {
    requireCommit(request.base);
    return selection;
  }

  const eventBase = requireCommit(selection.event_base);
  const { transition, reason } = generation(eventBase);
  if (transition && checkedOut === P) throw new Error("Transition baseline equals the candidate");
  return {
    ...selection,
    generation: transition ? "old-transition" : "same-generation",
    generation_reason: reason,
    perf_base: transition ? P : eventBase,
    transition_sha: transition ? P : null,
    perf_base_present: !transition || hasCommit(P),
  };
}

if (require.main === module) {
  try {
    if (process.argv.length !== 2) throw new Error("Expected GitHub event and resolve outputs in environment");
    console.log(JSON.stringify(main(process.env)));
  } catch (error) {
    console.error(`INVALID_BASELINE: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { staticGeneration };
