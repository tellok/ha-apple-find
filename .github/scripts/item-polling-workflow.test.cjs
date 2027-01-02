const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");

const workflow = readFileSync(join(__dirname, "../workflows/validate.yml"), "utf8");
const validate = workflow.split("\n  validate:\n")[1].split("\n  report:\n")[0];
const [job, ...steps] = validate.split(/^      - /m);

function step(marker) {
  const matches = steps.filter(value => value.includes(marker));
  assert.equal(matches.length, 1, marker);
  return matches[0];
}

const checks = step("uses: ./.github/actions/integration-check");
const run = step("id: polling");
const collect = step("item_polling_ci.py collect");
const upload = step("uses: actions/upload-artifact@");

test("ordinary validation runs the gate after required checks and before the PR recheck", () => {
  assert.match(job, /name: Validate integration\n/);
  assert.ok(job.includes("timeout-minutes: ${{ needs.resolve.outputs.version == 'true' && 15 || 25 }}"));
  assert.doesNotMatch(validate, /continue-on-error|: write\b/);
  const checkout = step("uses: actions/checkout@");
  assert.ok(checkout.includes("ref: ${{ needs.resolve.outputs.merge || github.sha }}"));
  assert.match(checkout, /fetch-depth: 0\s+persist-credentials: false/);
  const node = step("node --test .github/scripts/pr.test.cjs .github/scripts/item-polling-workflow.test.cjs");
  const order = [checkout, node, checks, run, collect, upload, step("id: current")];
  assert.deepEqual(steps.filter(value => order.includes(value)), order);
  for (const value of [node, checks, run]) {
    assert.match(value, /^        if: needs\.resolve\.outputs\.version != 'true'$/m);
  }
  assert.match(checks, /require-item-polling: 'true'/);
  assert.match(run, /timeout-minutes: 14\n/);
  for (const field of ["base", "head", "merge", "version"]) {
    assert.ok(run.includes("RESOLVED_" + field.toUpperCase() + ": ${{ needs.resolve.outputs." + field + " }}"));
  }
});

test("failure and step timeout still collect and upload, even if collection fails", () => {
  // No pipeline or success command may replace the exit status of either entry point.
  for (const [value, command] of [[run, "run"], [collect, "collect"]]) {
    assert.equal(value.split("        run: ")[1].trim(), "python3 -B .github/scripts/item_polling_ci.py " + command);
  }
  for (const value of [collect, upload]) {
    assert.equal(value.match(/^        if: (.+)$/m)[1],
      `"!cancelled() && (steps.polling.outcome == 'success' || steps.polling.outcome == 'failure')"`);
  }
  assert.match(upload, /uses: actions\/upload-artifact@[a-f0-9]{40}\s/);
  assert.ok(upload.includes("name: item-polling-${{ github.run_id }}-${{ github.run_attempt }}"));
  assert.match(upload, /^          if-no-files-found: error$/m);
  assert.match(upload, /^          retention-days: 7$/m);
  const paths = upload.match(/^          path: \|\n((?: {12}.+\n)+)/m)[1];
  assert.deepEqual(paths.trim().split(/\n +/), ["result.json", "regression.json", "summary.md"]
    .map(name => "${{ runner.temp }}/item-polling-upload/" + name));
});

test("release quality retains the default shallow integration check", () => {
  const release = readFileSync(join(__dirname, "../workflows/release.yml"), "utf8");
  const quality = release.split("\n  quality:\n")[1].split("\n  publish:\n")[0];
  assert.match(quality, /uses: actions\/checkout@/);
  assert.match(quality, /uses: \.\/\.github\/actions\/integration-check/);
  assert.doesNotMatch(quality, /fetch-depth|item[-_]polling/);
  const action = readFileSync(join(__dirname, "../actions/integration-check/action.yml"), "utf8");
  assert.match(action, /require-item-polling:\n(?:    .*\n)*?    default: 'false'/);
});
