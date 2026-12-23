import assert from "node:assert/strict";
import test from "node:test";

import {
  archeryIcon,
  ciStatePill,
  jobStatusBadge,
  renderJobStepperHtml,
  riskBadge,
} from "../../frontend/modules/badges.js";
import {
  compareLooseSemver,
  defaultVexExpiryIso,
  escapeHtml,
  formatDeployTag,
  groupVulnerabilitiesByComponent,
  inferEcosystemFromLockfile,
  isAutoBumpEcosystem,
  isDeployableContract,
  parseVulnPkgAndVersion,
  pickHighestFixedVersion,
  safeExternalUrl,
} from "../../frontend/modules/format.js";
import {
  computeJobStepperSteps,
  findOpenPrJobForDep,
  hasWatchablePrJobs,
  jobIsFinished,
  jobNeedsAttention,
  selectJobsNeedingPrCiPoll,
} from "../../frontend/modules/jobs-logic.js";

test("format helpers escape XSS, parse transitive vulns, and normalize deploy tags", () => {
  assert.equal(escapeHtml('<img src=x onerror="alert(1)">'), "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  assert.equal(safeExternalUrl("javascript:alert(1)"), "");
  assert.equal(safeExternalUrl("data:text/html,<script>alert(1)</script>"), "");
  assert.equal(safeExternalUrl("vbscript:msgbox(1)"), "");
  assert.equal(safeExternalUrl("https://github.com/org/repo/pull/1"), "https://github.com/org/repo/pull/1");
  assert.equal(isAutoBumpEcosystem("GitHub Actions"), true);
  assert.equal(isAutoBumpEcosystem("Unknown"), false);

  assert.deepEqual(parseVulnPkgAndVersion({ affected_component: "urllib3@2.2.0" }), {
    pkg: "urllib3",
    ver: "2.2.0",
  });
  assert.equal(inferEcosystemFromLockfile("frontend/package-lock.json"), "npm");
  assert.equal(inferEcosystemFromLockfile("uv.lock"), "PyPI");
  assert.equal(inferEcosystemFromLockfile("Cargo.lock"), "Cargo");
  assert.equal(defaultVexExpiryIso(10, Date.UTC(2026, 11, 22)), "2027-01-01");

  const dockerLoadContract = {
    deploy: { method: "ssh_docker_load", strip_tag_prefix: true },
    release: { tag_prefix: "v" },
  };
  assert.equal(isDeployableContract(dockerLoadContract), true);
  assert.equal(formatDeployTag("v0.1.9", dockerLoadContract), "0.1.9");
  assert.equal(formatDeployTag("v0.1.9", { deploy: { method: "github_release", strip_tag_prefix: true } }), "v0.1.9");
});

test("background PR CI polling selects pending, fresh no_checks, and post-merge builds without touching deployed", () => {
  const now = Date.UTC(2026, 11, 22, 12, 0, 0);
  const deployable = { deploy: { method: "ssh_compose", target: "prod" } };
  const nonDeployable = { deploy: { method: "none" } };

  const jobs = [
    { id: "j-pending", status: "pr_opened", pr_url: "https://github.com/o/r/pull/1", created_at: new Date(now - 600000).toISOString() },
    { id: "j-fresh", status: "pr_opened", pr_url: "https://github.com/o/r/pull/2", created_at: new Date(now - 30000).toISOString() },
    { id: "j-settled-recent", status: "pr_opened", pr_url: "https://github.com/o/r/pull/3", created_at: new Date(now - 600000).toISOString() },
    { id: "j-settled-stale", status: "pr_opened", pr_url: "https://github.com/o/r/pull/4", created_at: new Date(now - 600000).toISOString() },
    { id: "j-merged-ci", status: "merged", pr_url: "https://github.com/o/r/pull/5", created_at: new Date(now - 60000).toISOString() },
    { id: "j-merged-nodp", status: "merged", deploy_not_needed: true, pr_url: "https://github.com/o/r/pull/6", created_at: new Date(now - 60000).toISOString() },
    { id: "j-deployed", status: "deployed", pr_url: "https://github.com/o/r/pull/7", created_at: new Date(now - 60000).toISOString() },
  ];

  const prStatusByJob = {
    "j-pending": { ci_state: "pending", _fetchedAt: now - 5000 },
    "j-fresh": { ci_state: "no_checks", _fetchedAt: now - 5000 },
    "j-settled-recent": { ci_state: "passed", can_merge: true, _fetchedAt: now - 10000 },
    "j-settled-stale": { ci_state: "failed", _fetchedAt: now - 50000 },
    "j-merged-ci": { pr_state: "MERGED", post_merge_ci: { state: "pending" }, _fetchedAt: now - 5000 },
  };

  const picked = selectJobsNeedingPrCiPoll({
    jobs,
    prStatusByJob,
    findContract: (j) => (j.id === "j-merged-nodp" ? nonDeployable : deployable),
    forceRefresh: false,
    nowMs: now,
  }).map((j) => j.id);

  assert.deepEqual(picked, ["j-pending", "j-fresh", "j-settled-stale", "j-merged-ci"]);
  assert.equal(
    hasWatchablePrJobs({ jobs: [jobs[5], jobs[6]], prStatusByJob, findContract: () => deployable, nowMs: now }),
    false
  );

  // Regression: merged job still holding pre-merge OPEN prStatus MUST be re-polled immediately
  const staleMerged = { id: "j-stale-m", status: "merged", pr_url: "https://github.com/o/r/pull/8", created_at: new Date(now - 5000).toISOString() };
  const staleMap = { "j-stale-m": { pr_state: "OPEN", ci_state: "passed", post_merge_ci: null, _fetchedAt: now - 1000 } };
  assert.equal(
    selectJobsNeedingPrCiPoll({ jobs: [staleMerged], prStatusByJob: staleMap, findContract: () => deployable, nowMs: now }).length,
    1
  );
  assert.equal(
    hasWatchablePrJobs({ jobs: [staleMerged], prStatusByJob: staleMap, findContract: () => deployable, nowMs: now }),
    true
  );
  assert.match(jobStatusBadge("pr_opened", null, jobs[0], deployable), /Verificando CI/);
});

test("jobNeedsAttention, jobIsFinished, and badges reflect brand purple and Finalizado states", () => {
  const deployable = { deploy: { method: "ssh_compose", target: "prod" } };
  const nonDeployable = { deploy: { method: "none" } };

  const prReady = { id: "1", kind: "update_dep", status: "pr_opened", pr_url: "https://github.com/o/r/pull/1" };
  assert.equal(jobNeedsAttention(prReady, { ci_state: "passed", can_merge: true }, deployable), true);
  assert.equal(jobNeedsAttention(prReady, { ci_state: "pending", can_merge: false }, deployable), false);
  assert.match(jobStatusBadge("pr_opened", { ci_state: "passed", can_merge: true }, prReady, deployable), /pill-brand.*Listo p\/ merge/);
  assert.match(jobStatusBadge("pr_opened", { ci_state: "pending" }, prReady, deployable), /Esperando CI/);
  assert.match(jobStatusBadge("pr_opened", { ci_state: "failed" }, prReady, deployable), /pill-vuln.*CI falló/);

  const mergedNoDeploy = { id: "2", kind: "update_dep", status: "merged", deploy_not_needed: true, pr_url: "https://github.com/o/r/pull/2" };
  assert.equal(jobNeedsAttention(mergedNoDeploy, null, deployable), false);
  assert.equal(jobIsFinished(mergedNoDeploy, deployable), true);
  assert.match(jobStatusBadge("merged", null, mergedNoDeploy, deployable), /Finalizado/);

  const mergedNonDepRepo = { id: "3", kind: "update_dep", status: "merged", pr_url: "https://github.com/o/r/pull/3" };
  assert.equal(jobIsFinished(mergedNonDepRepo, nonDeployable), true);
  assert.match(jobStatusBadge("merged", null, mergedNonDepRepo, nonDeployable), /Finalizado/);

  assert.match(ciStatePill("passed", "CONFLICTING"), /Conflictos de merge/);
  assert.match(riskBadge("outdated", "ALTO"), /Major · ALTO/);
  assert.match(archeryIcon("deploy"), /ico-arch-deploy/);
});

test("computeJobStepperSteps builds accurate lifecycle steps for updates, no-deploy, and rollbacks", () => {
  const deployable = { deploy: { method: "ssh_compose", target: "prod" } };

  const stepsPr = computeJobStepperSteps(
    { id: "j1", kind: "update_dep", status: "pr_opened", pr_url: "https://github.com/o/r/pull/1" },
    { ci_state: "passed", can_merge: true },
    deployable
  );
  assert.deepEqual(
    stepsPr.map((s) => [s.label, s.state]),
    [
      ["Prueba local", "done"],
      ["Pull Request", "done"],
      ["GitHub CI", "done"],
      ["Merge", "active"],
      ["Despliegue", "pending"],
    ]
  );

  const stepsFinal = computeJobStepperSteps(
    { id: "j2", kind: "update_dep", status: "merged", deploy_not_needed: true },
    null,
    deployable
  );
  assert.equal(stepsFinal[4].label, "Finalizado");
  assert.equal(stepsFinal[4].state, "done");

  const stepsRollback = computeJobStepperSteps(
    { id: "j3", kind: "deploy", is_rollback: true, status: "deploying", deploy_target: "prod" },
    null,
    deployable
  );
  assert.equal(stepsRollback[1].label, "Rollback");
  assert.equal(stepsRollback[1].state, "active");

  const html = renderJobStepperHtml({ id: "j3", kind: "deploy", is_rollback: true, status: "deployed", deploy_target: "prod" }, null, deployable);
  assert.match(html, /job-stepper/);
  assert.match(html, /Rollback/);
});

test("findOpenPrJobForDep matches single and batch open PRs without crossing subprojects", () => {
  const jobs = [
    {
      id: "j-batch",
      project: "monorepo",
      subproject: "frontend",
      kind: "update_batch",
      status: "pr_opened",
      pr_url: "https://github.com/o/r/pull/9",
      batch_items: [{ component: "vite" }, { component: "lucide-react" }],
    },
  ];
  const hit = findOpenPrJobForDep(jobs, "monorepo", {
    name: "lucide-react",
    occurrences: [{ subproject: "frontend" }],
  });
  assert.equal(hit && hit.id, "j-batch");

  const miss = findOpenPrJobForDep(jobs, "monorepo", {
    name: "lucide-react",
    occurrences: [{ subproject: "backend" }],
  });
  assert.equal(miss, null);
});

test("groupVulnerabilitiesByComponent merges same-component CVEs and picks highest fixed version", () => {
  assert.equal(compareLooseSemver("7.1.1", "7.1.0"), 1);
  assert.equal(compareLooseSemver("7.10.0", "7.2.0"), 1);

  const vulns = [
    {
      id: "CVE-2026-137199",
      severity: "MEDIUM",
      cvss_score: 5.3,
      affected_component: "cross-spawn@7.0.6",
      fixed_version: "7.1.0",
      is_transitive: true,
      manifest_file: "api/package-lock.json",
      subproject: "portal",
    },
    {
      id: "CVE-2026-137197",
      severity: "HIGH",
      cvss_score: 7.5,
      affected_component: "cross-spawn@7.0.6",
      fixed_version: "7.1.1",
      is_transitive: true,
      manifest_file: "api/package-lock.json",
      subproject: "portal",
    },
    {
      id: "CVE-2026-137198",
      severity: "HIGH",
      cvss_score: 7.1,
      affected_component: "cross-spawn@7.0.6",
      fixed_version: "7.1.0",
      is_transitive: true,
      manifest_file: "api/package-lock.json",
      subproject: "portal",
    },
    {
      id: "CVE-2026-137201",
      severity: "MEDIUM",
      cvss_score: 5.0,
      affected_component: "semver@6.3.1",
      fixed_version: "5.7.3", // stale backport lower than installed -> must be ignored
      is_transitive: true,
      manifest_file: "web/package-lock.json",
      subproject: "portal",
    },
  ];

  const grouped = groupVulnerabilitiesByComponent(vulns);
  assert.equal(grouped.length, 2);
  assert.equal(grouped[0].affected_component, "cross-spawn@7.0.6");
  assert.equal(grouped[0].vulns.length, 3);
  assert.equal(grouped[0].topSeverity, "HIGH");
  assert.equal(grouped[0].highestFixedVersion, "7.1.1");
  assert.equal(grouped[0].vulns[0].id, "CVE-2026-137197");

  // Stale fixed version 5.7.3 <= 6.3.1 is rejected
  assert.equal(grouped[1].affected_component, "semver@6.3.1");
  assert.equal(grouped[1].highestFixedVersion, null);
  assert.equal(pickHighestFixedVersion([{ fixed_version: "5.7.3" }, { fixed_version: "6.3.2" }], "6.3.1"), "6.3.2");
});
