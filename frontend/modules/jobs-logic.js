/* Pure job lifecycle, attention, stepper, and background PR CI polling logic */

import { isDeployableContract } from "./format.js";

export function isActiveJobStatus(status) {
  return status === "running" || status === "deploying";
}

export function isQueuedJobStatus(status) {
  return status === "queued" || status === "deploy_queued";
}

export function isFailedJobStatus(status) {
  return status === "failed" || status === "deploy_failed";
}

export function jobNeedsAttention(job, prSt = null, contract = null) {
  if (!job) return false;
  if (isFailedJobStatus(job.status)) return true;
  if (job.kind !== "test_only" && job.kind !== "deploy" && job.kind !== "release") {
    if (job.status === "passed" || job.status === "committed") return true;
  }
  if (job.kind === "deploy" && job.status === "passed" && job.dry_run) return true;
  if (job.kind === "release" && job.status === "passed") {
    if (isDeployableContract(contract) && contract.deploy.method !== "github_release") return true;
  }
  if (job.status === "pr_opened" && prSt && !prSt._loading && !prSt._error) {
    if (prSt.can_merge || prSt.ci_state === "failed" || prSt.mergeable === "CONFLICTING") {
      return true;
    }
  }
  if (job.status === "merged" && !job.deploy_not_needed && job.pr_url) {
    if (contract && !isDeployableContract(contract)) return false;
    const pm = prSt && prSt.post_merge_ci ? prSt.post_merge_ci : null;
    if (pm && pm.state === "pending") return false;
    return true;
  }
  return false;
}

export function jobIsFinished(job, contract = null) {
  if (!job) return false;
  if (job.status === "deployed" || job.status === "discarded") return true;
  if (job.kind === "test_only" && job.status === "passed") return true;
  if (job.status === "merged") {
    if (job.deploy_not_needed || (contract && !isDeployableContract(contract))) return true;
  }
  return false;
}

export function isRecentJob(job, maxAgeMs, nowMs = Date.now()) {
  const ts = Date.parse(job.finished_at || job.started_at || job.created_at || "");
  if (!Number.isFinite(ts)) return true;
  return nowMs - ts <= maxAgeMs;
}

export function selectJobsNeedingPrCiPoll({
  jobs,
  prStatusByJob,
  findContract,
  forceRefresh = false,
  nowMs = Date.now(),
}) {
  const SETTLED_PR_RECHECK_MS = 45000;
  const FRESH_PR_WINDOW_MS = 120000;
  const RECENT_MERGED_WINDOW_MS = 24 * 60 * 60 * 1000;

  return (jobs || []).filter((j) => {
    if (!j.pr_url) return false;
    const st = prStatusByJob[j.id];
    if (j.status === "pr_opened") {
      if (forceRefresh || !st || st._loading) return true;
      const ageSinceFetch = nowMs - (st._fetchedAt || 0);
      if (st._error) return ageSinceFetch >= SETTLED_PR_RECHECK_MS;
      if (st.ci_state === "pending") return true;
      if (st.ci_state === "no_checks" && isRecentJob(j, FRESH_PR_WINDOW_MS, nowMs)) return true;
      return ageSinceFetch >= SETTLED_PR_RECHECK_MS;
    }
    if (j.status === "merged" && !j.deploy_not_needed) {
      if (st && st.pr_state && st.pr_state !== "MERGED") return true;
      if (st && st.post_merge_ci && st.post_merge_ci.state === "pending") return true;
      if (!st && isRecentJob(j, RECENT_MERGED_WINDOW_MS, nowMs)) {
        const c = findContract ? findContract(j) : null;
        if (!c || isDeployableContract(c)) return true;
      }
    }
    return false;
  });
}

export function hasWatchablePrJobs({ jobs, prStatusByJob, findContract, nowMs = Date.now() }) {
  const RECENT_MERGED_WINDOW_MS = 24 * 60 * 60 * 1000;
  return (jobs || []).some((j) => {
    if (!j.pr_url) return false;
    if (j.status === "pr_opened") return true;
    if (j.status === "merged" && !j.deploy_not_needed) {
      const st = prStatusByJob[j.id];
      if (st && st.pr_state && st.pr_state !== "MERGED") return true;
      if (st && st.post_merge_ci && st.post_merge_ci.state === "pending") return true;
      if (!st && isRecentJob(j, RECENT_MERGED_WINDOW_MS, nowMs)) {
        const c = findContract ? findContract(j) : null;
        if (!c || isDeployableContract(c)) return true;
      }
    }
    return false;
  });
}

export function findOpenPrJobForDep(jobs, projName, grp) {
  const nameL = String((grp && grp.name) || "").toLowerCase();
  const subs = new Set(((grp && grp.occurrences) || []).map((o) => o.subproject || null));
  for (const j of jobs || []) {
    if (j.project !== projName || j.status !== "pr_opened" || !j.pr_url) continue;
    if (j.subproject && !subs.has(j.subproject) && !subs.has(null)) continue;
    if (j.kind === "update_dep" && String(j.component || "").toLowerCase() === nameL) return j;
    if (
      j.kind === "update_batch" &&
      Array.isArray(j.batch_items) &&
      j.batch_items.some((it) => String(it.component || "").toLowerCase() === nameL)
    ) {
      return j;
    }
  }
  return null;
}

export function computeJobStepperSteps(job, prSt = null, contract = null) {
  const st = job.status;
  const deployable = !job.deploy_not_needed && isDeployableContract(contract);
  const steps = [];

  if (job.kind === "test_only") {
    steps.push(
      { label: "En cola", state: st === "queued" ? "active" : "done", sub: "" },
      {
        label: "Verificación",
        state: st === "running" ? "active" : st === "queued" ? "pending" : st === "failed" ? "failed" : "done",
        sub: "",
      },
      {
        label: "Resultado",
        state: st === "passed" ? "done" : st === "failed" ? "failed" : "pending",
        sub: st === "passed" ? "Aprobado" : st === "failed" ? "Falló" : "",
      }
    );
    return steps;
  }

  if (job.kind === "deploy") {
    const depDone = st === "deployed" || (st === "passed" && job.dry_run);
    const depFail = st === "deploy_failed" || st === "failed";
    steps.push(
      { label: "En cola", state: isQueuedJobStatus(st) ? "active" : "done", sub: "" },
      {
        label: job.is_rollback ? "Rollback" : job.dry_run ? "Simulación" : "Despliegue",
        state: isActiveJobStatus(st) ? "active" : depDone ? "done" : depFail ? "failed" : "pending",
        sub: job.deploy_target || "",
      },
      {
        label: "Verificación",
        state: depDone ? "done" : depFail ? "failed" : "pending",
        sub: depDone ? (job.dry_run ? "Simulación OK" : "En producción") : "",
      }
    );
    return steps;
  }

  if (job.kind === "release") {
    steps.push(
      { label: "Tag & Push", state: isQueuedJobStatus(st) ? "active" : "done", sub: job.deploy_tag || "" },
      {
        label: "Workflow CI",
        state: isActiveJobStatus(st) ? "active" : st === "passed" ? "done" : st === "failed" ? "failed" : "pending",
        sub: "",
      },
      { label: "Publicado", state: st === "passed" ? "done" : st === "failed" ? "failed" : "pending", sub: "" }
    );
    return steps;
  }

  const afterTest = [
    "passed",
    "committed",
    "pr_opened",
    "merged",
    "deploy_queued",
    "deploying",
    "deployed",
    "deploy_failed",
  ].includes(st);
  const afterPr = [
    "pr_opened",
    "merged",
    "deploy_queued",
    "deploying",
    "deployed",
    "deploy_failed",
  ].includes(st);
  const afterMerge = ["merged", "deploy_queued", "deploying", "deployed", "deploy_failed"].includes(st);

  const s1 =
    isQueuedJobStatus(st) || st === "running"
      ? "active"
      : st === "failed"
        ? "failed"
        : afterTest
          ? "done"
          : "pending";
  const s2 = afterPr
    ? "done"
    : st === "passed" || st === "committed"
      ? "active"
      : "pending";

  let s3 = "pending";
  let s3Sub = "";
  if (afterMerge) {
    s3 = "done";
    s3Sub = "OK";
  } else if (st === "pr_opened") {
    if (!prSt || prSt._loading || prSt.ci_state === "pending") {
      s3 = "active";
      s3Sub = "Corriendo";
    } else if (prSt.ci_state === "failed" || prSt.mergeable === "CONFLICTING") {
      s3 = "failed";
      s3Sub = prSt.mergeable === "CONFLICTING" ? "Conflicto" : "Falló";
    } else {
      s3 = "done";
      s3Sub = "En verde";
    }
  }

  const s4 = afterMerge
    ? "done"
    : st === "pr_opened" && prSt && prSt.can_merge
      ? "active"
      : "pending";

  steps.push(
    { label: "Prueba local", state: s1, sub: s1 === "active" ? "Ejecutando" : s1 === "done" ? "OK" : "" },
    { label: "Pull Request", state: s2, sub: s2 === "active" ? "Listo p/ abrir" : afterPr ? "Abierto" : "" },
    { label: "GitHub CI", state: s3, sub: s3Sub },
    { label: "Merge", state: s4, sub: s4 === "active" ? "Listo p/ merge" : afterMerge ? "En main" : "" }
  );

  if (deployable) {
    const pm = prSt && prSt.post_merge_ci ? prSt.post_merge_ci : null;
    let s5 = "pending";
    let s5Sub = (contract && contract.deploy && contract.deploy.target) || "";
    if (st === "deployed") {
      s5 = "done";
      s5Sub = job.deploy_target || "Desplegado";
    } else if (st === "deploy_failed") {
      s5 = "failed";
      s5Sub = "Falló";
    } else if (st === "deploy_queued" || st === "deploying") {
      s5 = "active";
      s5Sub = st === "deploy_queued" ? "En cola" : "Desplegando";
    } else if (st === "merged") {
      if (pm && pm.state === "failed") {
        s5 = "failed";
        s5Sub = "Build falló";
      } else {
        s5 = "active";
        s5Sub = pm && pm.state === "pending" ? "Build main" : "Listo";
      }
    }
    steps.push({ label: "Despliegue", state: s5, sub: s5Sub });
  } else {
    steps.push({
      label: "Finalizado",
      state: afterMerge ? "done" : "pending",
      sub: afterMerge ? "Sin deploy" : "",
    });
  }

  return steps;
}
