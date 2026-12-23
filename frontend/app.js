/* Hawkeye frontend — real-time SSE monitor, official CVE reader, isolated worktree updater & test runner */

import {
  archeryIcon,
  checkStatePill,
  ciStatePill,
  doctorStatusPill,
  jobStatusBadge as _jobStatusBadge,
  renderJobStepperHtml as _renderJobStepperHtml,
  riskBadge,
} from "./modules/badges.js";
import {
  PATCHABLE_TRANSITIVE_LOCKFILES,
  SAFE_TAG_RE,
  defaultVexExpiryIso as _defaultVexExpiryIso,
  escapeHtml,
  formatDate,
  formatDay,
  formatDeployTag,
  groupVulnerabilitiesByComponent,
  inferEcosystemFromLockfile as _inferEcosystemFromLockfile,
  isAutoBumpEcosystem,
  isDeployableContract,
  lockfileBasename as _lockfileBasename,
  parseVulnPkgAndVersion as _parseVulnPkgAndVersion,
  safeExternalUrl,
} from "./modules/format.js";
import {
  findOpenPrJobForDep as _findOpenPrJobForDep,
  hasWatchablePrJobs,
  isActiveJobStatus,
  isFailedJobStatus,
  isQueuedJobStatus,
  jobIsFinished as _jobIsFinished,
  jobNeedsAttention as _jobNeedsAttention,
  selectJobsNeedingPrCiPoll,
} from "./modules/jobs-logic.js";
import {
  closeActiveModal,
  isModalOpen,
  openModal,
  showToast,
  uiConfirm,
  uiPrompt,
} from "./modules/modal.js";
import { playIntro } from "./modules/intro.js";

/* Attach per-session local CSRF token to all mutating same-origin /api/* calls */
const _nativeFetch = window.fetch.bind(window);
const _csrfTokenMeta = document.querySelector('meta[name="hawkeye-csrf-token"]');
const _SESSION_CSRF_TOKEN = (_csrfTokenMeta && _csrfTokenMeta.getAttribute("content")) || "";

window.fetch = function hawkeyeSecureFetch(input, init) {
  const urlStr = typeof input === "string" ? input : (input && input.url) || "";
  if (_SESSION_CSRF_TOKEN && (urlStr.startsWith("/api/") || urlStr.startsWith(`${window.location.origin}/api/`))) {
    const nextInit = Object.assign({}, init || {});
    const headers = new Headers(nextInit.headers || (typeof input !== "string" && input ? input.headers : undefined) || {});
    if (!headers.has("X-Hawkeye-Token")) {
      headers.set("X-Hawkeye-Token", _SESSION_CSRF_TOKEN);
    }
    nextInit.headers = headers;
    return _nativeFetch(input, nextInit);
  }
  return _nativeFetch(input, init);
};

const state = {
  projectsRoot: "~/Projects",
  projectsRootLabel: "~/Projects",
  settings: null,
  doctor: null,
  projects: [],
  summary: null,
  activity: [],
  jobs: [],
  contractsByProject: {},
  deployStatusByKey: {}, // "project::subproject" -> deploy-status payload or {_loading}
  prStatusByJob: {},
  prPollTimer: null,
  bgPrPollTimer: null,
  bgPrPollRunning: false,
  filter: "all",
  overviewTab: "repos", // repos | inbox
  inboxFilter: "all", // all | cves | patches | prs | deploys
  search: "",
  selectedProject: null,
  selectedSubproject: "ALL",
  activeTab: "docker",
  onlyOutdatedDeps: false,
  onlyOutdatedDocker: false,
  vulnScopeFilter: "all", // all | direct | transitive
  selectedBatch: new Map(), // key -> payload(s) for batch update
  targetVersionOverrides: new Map(), // key -> chosen target version/tag
  pendingJobAction: new Map(), // job_id -> "pr" | "commit" | "discard"
  showAllActivity: false,
  jobsDockOpen: false,
  jobsDockScope: "all", // all | project
  jobsDockFilter: "all", // all | attention | active | failed | done
  jobsDockShowAll: false,
  sseConnected: false,
  browserOnline: typeof navigator !== "undefined" ? navigator.onLine !== false : true,
  statusStripDismissed: false,
  desktopNotifsEnabled:
    typeof window !== "undefined" && window.localStorage
      ? window.localStorage.getItem("hawkeye.desktopNotifs") === "1"
      : false,
  notifiedKeys: new Set(),
  drawerMode: null, // "cve" | "job" | "oci_os" | "changelog" | "settings" | null
  drawerReturnJobId: null,
  currentCveId: null,
  currentJobId: null,
  activeJobPollTimer: null,
};

const $ = (id) => document.getElementById(id);

function jobNeedsAttention(job, prSt = null) {
  return _jobNeedsAttention(job, prSt, job ? findContractForJob(job) : null);
}

function jobIsFinished(job) {
  return _jobIsFinished(job, job ? findContractForJob(job) : null);
}

function jobStatusBadge(status, prStatus = null, job = null) {
  return _jobStatusBadge(status, prStatus, job, job ? findContractForJob(job) : null);
}

function sendDesktopNotification(dedupeKey, title, body, jobId = null) {
  if (!state.desktopNotifsEnabled) return;
  if (typeof window === "undefined" || !("Notification" in window)) return;
  if (Notification.permission !== "granted") return;
  if (!document.hidden) return;
  if (state.notifiedKeys.has(dedupeKey)) return;
  state.notifiedKeys.add(dedupeKey);
  try {
    const n = new Notification(title, {
      body,
      icon: "/static/assets/hawkeye-logo.png",
      tag: dedupeKey,
    });
    n.onclick = () => {
      window.focus();
      if (jobId) openJobDrawer(jobId);
      n.close();
    };
  } catch {
    // Ignore restricted Notification environments
  }
}

async function fetchRepoTags(project, subproject = null) {
  try {
    const qs = subproject ? `?subproject=${encodeURIComponent(subproject)}` : "";
    const resp = await fetch(`/api/projects/${encodeURIComponent(project)}/tags${qs}`);
    if (resp.ok) return await resp.json();
  } catch {
    // Non-blocking fallback
  }
  return { latest: null, recent: [], prefix: "v", commits_since_latest: 0, next: { patch: "v0.1.0", minor: "v0.2.0", major: "v1.0.0" } };
}

function updateLiveIndicator() {
  const dot = $("liveDot");
  const text = $("liveText");
  const btnAll = $("btnScanAll");
  const btnProj = $("btnScanProject");
  const s = state.summary;
  const runningJob = state.jobs.find((j) => isActiveJobStatus(j.status));

  const isScanning = Boolean(s && s.scanning);
  btnAll.classList.toggle("is-scanning", isScanning);
  if (btnProj) btnProj.classList.toggle("is-scanning", isScanning);

  dot.classList.remove("is-connected", "is-scanning");
  if (runningJob) {
    dot.classList.add("is-scanning");
    text.textContent =
      runningJob.status === "deploying"
        ? `Desplegando ${runningJob.subproject || runningJob.project} en ${runningJob.deploy_target || "servidor"}…`
        : `Probando ${runningJob.component} en worktree…`;
    btnAll.disabled = Boolean(s && s.scanning);
    if (btnProj) btnProj.disabled = Boolean(s && s.scanning);
  } else if (s && s.scanning) {
    dot.classList.add("is-scanning");
    text.textContent = s.scanning_target
      ? `Escaneando ${s.scanning_target}…`
      : "Escaneando repositorios…";
    btnAll.disabled = true;
    if (btnProj) btnProj.disabled = true;
  } else if (state.sseConnected) {
    dot.classList.add("is-connected");
    text.textContent = "En vivo · observando cambios";
    btnAll.disabled = false;
    if (btnProj) btnProj.disabled = false;
  } else {
    text.textContent = "Reconectando flujo en vivo…";
    btnAll.disabled = false;
    if (btnProj) btnProj.disabled = false;
  }
}

function renderLedger() {
  const s = state.summary;
  if (!s) return;
  $("projectsRootLabel").textContent = state.projectsRootLabel || state.projectsRoot;
  $("metricRepos").textContent = String(s.total_projects ?? 0);
  $("metricDocker").textContent = String(s.outdated_docker_total ?? 0);
  $("metricDeps").textContent = String(s.outdated_deps_total ?? 0);

  const vulnEl = $("metricVulns");
  vulnEl.textContent = String(s.vuln_total ?? 0);
  vulnEl.classList.toggle("has-alert", (s.vuln_total ?? 0) > 0);

  $("lastScanNote").textContent = s.last_full_scan
    ? `Último escaneo: ${formatDate(s.last_full_scan)}`
    : "Escaneo inicial en progreso…";

  updateLiveIndicator();
  renderStatusStrip();
}

function renderStatusStrip() {
  const strip = $("statusStrip");
  const label = $("statusStripLabel");
  const text = $("statusStripText");
  const track = $("statusProgressTrack");
  const fill = $("statusProgressFill");
  const btnDismiss = $("btnDismissStatusStrip");
  if (!strip || !label || !text) return;

  if (!state.browserOnline) {
    strip.classList.remove("is-hidden");
    strip.classList.add("is-warn");
    label.textContent = "SIN CONEXIÓN";
    text.textContent = "Navegador offline — mostrando última instantánea en caché local.";
    if (track) track.classList.add("is-hidden");
    if (btnDismiss) btnDismiss.classList.add("is-hidden");
    return;
  }

  const s = state.summary || {};
  if (s.scanning) {
    const cur = Number(s.scan_current || 0);
    const tot = Number(s.scan_total || 0);
    strip.classList.remove("is-hidden", "is-warn");
    label.textContent = tot > 0 ? `ESCANEANDO ${cur}/${tot}` : "ESCANEANDO";
    text.textContent = s.scanning_target
      ? `Analizando ${s.scanning_target}…`
      : "Consultando registros, dependencias y CVEs…";
    if (track && fill) {
      if (tot > 0) {
        const pct = Math.max(4, Math.min(100, Math.round((cur / tot) * 100)));
        track.classList.remove("is-hidden");
        fill.style.width = `${pct}%`;
      } else {
        track.classList.add("is-hidden");
      }
    }
    if (btnDismiss) btnDismiss.classList.add("is-hidden");
    return;
  }

  const errs = Array.isArray(s.scan_errors) ? s.scan_errors : [];
  if (errs.length > 0 && !state.statusStripDismissed) {
    strip.classList.remove("is-hidden");
    strip.classList.add("is-warn");
    label.textContent = `AVISO DE ESCANEO (${errs.length})`;
    text.textContent = errs[0];
    if (track) track.classList.add("is-hidden");
    if (btnDismiss) btnDismiss.classList.remove("is-hidden");
    return;
  }

  strip.classList.add("is-hidden");
}

function projectMatchesQuery(proj, query) {
  if (!query) return true;
  const q = query.toLowerCase();
  if (proj.name.toLowerCase().includes(q)) return true;
  if (proj.subprojects.some((sp) => sp.toLowerCase().includes(q))) return true;
  if (proj.dependencies.some((d) => d.name.toLowerCase().includes(q))) return true;
  if (proj.docker_images.some((i) => i.image.toLowerCase().includes(q) || i.service.toLowerCase().includes(q))) {
    return true;
  }
  if (proj.vulnerabilities.some((v) => v.id.toLowerCase().includes(q))) return true;
  return false;
}

function renderReposTable() {
  const tbody = $("reposTbody");
  const filtered = state.projects.filter((p) => {
    if (state.filter === "vulns" && p.vuln_count === 0) return false;
    if (state.filter === "docker" && p.docker_images.length === 0) return false;
    if (state.filter === "outdated" && p.outdated_deps_count + p.outdated_docker_count === 0) {
      return false;
    }
    return projectMatchesQuery(p, state.search);
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No hay repositorios que coincidan con el filtro actual.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((p) => {
      const subLabel = p.is_composite
        ? `Stack compuesto · ${p.subprojects.length} sub-repos`
        : p.git_branch
          ? `rama ${p.git_branch}`
          : "directorio local";

      const stackHtml =
        p.ecosystems.length > 0
          ? `<div class="stack-tags">${p.ecosystems
              .map((e) => `<span class="tag-mono">${escapeHtml(e)}</span>`)
              .join("")}</div>`
          : `<span class="repo-submeta">Sin manifiestos</span>`;

      const dockerCell =
        p.docker_images.length === 0
          ? `<span class="repo-submeta">—</span>`
          : p.outdated_docker_count > 0
            ? `<span class="pill pill-update">${p.outdated_docker_count} / ${p.docker_images.length}</span>`
            : `<span class="pill pill-ok">0 / ${p.docker_images.length}</span>`;

      const depsCell =
        p.dependencies.length === 0
          ? `<span class="repo-submeta">—</span>`
          : p.outdated_deps_count > 0
            ? `<span class="pill pill-minor">${p.outdated_deps_count} / ${p.dependencies.length}</span>`
            : `<span class="pill pill-ok">0 / ${p.dependencies.length}</span>`;

      const vulnCell =
        p.vuln_count > 0
          ? `<span class="pill pill-vuln">${p.vuln_count} CVE</span>`
          : `<span class="pill pill-ok">0</span>`;

      const commitCell = p.git_last_commit_date
        ? `${escapeHtml(p.git_last_commit || "")}<br><span class="repo-submeta">${formatDay(p.git_last_commit_date)}</span>`
        : "—";

      return `
        <tr class="repo-row" data-repo="${escapeHtml(p.name)}" tabindex="0">
          <td>
            <span class="repo-name">${escapeHtml(p.name)}</span>
            <span class="repo-submeta">${escapeHtml(subLabel)}</span>
          </td>
          <td>${stackHtml}</td>
          <td class="num">${dockerCell}</td>
          <td class="num">${depsCell}</td>
          <td class="num">${vulnCell}</td>
          <td class="col-commit">${commitCell}</td>
        </tr>
      `;
    })
    .join("");
}

function _lastLogLine(job) {
  if (!job || !job.logs || job.logs.length === 0) return "";
  for (let i = job.logs.length - 1; i >= 0; i--) {
    const ln = String(job.logs[i] || "").trim();
    if (ln) return ln;
  }
  return "";
}

function updateJobsDockLiveTail(jobId, line) {
  const clean = String(line || "").trim();
  if (!clean) return;
  const dockTail = $("jobsDockTail");
  const running = (state.jobs || []).find((j) => isActiveJobStatus(j.status));
  if (dockTail && running && running.id === jobId) {
    dockTail.textContent = clean;
    dockTail.classList.remove("is-hidden");
  }
  const rowTail = document.querySelector(`[data-dock-tail="${CSS.escape(jobId)}"]`);
  if (rowTail) rowTail.textContent = clean;
}

function renderGlobalJobs() {
  const dock = $("jobsDock");
  const textEl = $("jobsDockText");
  const tailEl = $("jobsDockTail");
  const toggleBtn = $("btnJobsDockToggle");
  const toggleLabel = $("jobsDockToggleLabel");
  const activeBtn = $("btnJobsDockActive");
  const attentionBtn = $("btnJobsDockAttention");
  const body = $("jobsDockBody");
  const container = $("globalJobsList");
  if (!dock || !container) return;

  const jobs = state.jobs || [];
  const running = jobs.filter((j) => isActiveJobStatus(j.status));
  const queued = jobs.filter((j) => isQueuedJobStatus(j.status));
  const waitingCi = jobs.filter((j) => {
    const st = state.prStatusByJob[j.id];
    if (j.status === "pr_opened" && st && st.ci_state === "pending") return true;
    if (j.status === "merged" && st && st.post_merge_ci && st.post_merge_ci.state === "pending") return true;
    return false;
  });
  const attentionAll = jobs.filter((j) => jobNeedsAttention(j, state.prStatusByJob[j.id] || null));
  const activeCount = running.length + queued.length;

  dock.classList.toggle("has-active", activeCount > 0 || waitingCi.length > 0);
  dock.classList.toggle("is-open", state.jobsDockOpen);
  body.classList.toggle("is-hidden", !state.jobsDockOpen);
  if (toggleBtn) toggleBtn.setAttribute("aria-expanded", String(state.jobsDockOpen));

  if (attentionBtn) {
    if (attentionAll.length > 0) {
      attentionBtn.textContent =
        attentionAll.length === 1 ? "1 requiere acción" : `${attentionAll.length} requieren acción`;
      attentionBtn.classList.remove("is-hidden");
    } else {
      attentionBtn.classList.add("is-hidden");
    }
  }

  if (running.length > 0) {
    const cur = running[0];
    const target = `${cur.subproject || cur.project} · ${cur.component}${cur.to_version ? ` → ${cur.to_version}` : ""}`;
    const qSuffix = queued.length > 0 ? ` (+${queued.length} en cola)` : "";
    textEl.textContent = `1 en curso${qSuffix} — ${target}`;
    const tail = _lastLogLine(cur);
    if (tail) {
      tailEl.textContent = tail;
      tailEl.classList.remove("is-hidden");
    } else {
      tailEl.classList.add("is-hidden");
    }
    if (activeBtn) {
      activeBtn.dataset.job = cur.id;
      activeBtn.classList.remove("is-hidden");
    }
  } else if (queued.length > 0) {
    const next = queued[0];
    textEl.textContent = `${queued.length} en cola — esperando turno (${next.subproject || next.project})`;
    tailEl.classList.add("is-hidden");
    if (activeBtn) {
      activeBtn.dataset.job = next.id;
      activeBtn.classList.remove("is-hidden");
    }
  } else if (waitingCi.length > 0) {
    const ciJob = waitingCi[0];
    textEl.textContent = `${waitingCi.length} esperando CI — ${ciJob.subproject || ciJob.project} (${ciJob.component})`;
    tailEl.classList.add("is-hidden");
    if (activeBtn) {
      activeBtn.dataset.job = ciJob.id;
      activeBtn.classList.remove("is-hidden");
    }
  } else if (jobs.length > 0) {
    const last = jobs[0];
    textEl.textContent = `Sin hilos activos · último: ${last.subproject || last.project} (${last.component})`;
    tailEl.classList.add("is-hidden");
    if (activeBtn) activeBtn.classList.add("is-hidden");
  } else {
    textEl.textContent = "Sin hilos activos · cola inactiva";
    tailEl.classList.add("is-hidden");
    if (activeBtn) activeBtn.classList.add("is-hidden");
  }

  if (toggleLabel) {
    toggleLabel.textContent = state.jobsDockOpen
      ? "Ocultar cola"
      : activeCount > 0
        ? `Ver cola (${activeCount} activos)`
        : `Ver cola (${jobs.length})`;
  }

  const showToolbar = Boolean(state.selectedProject);
  const scope = state.selectedProject ? state.jobsDockScope : "all";
  const scopedJobs =
    scope === "project" && state.selectedProject
      ? jobs.filter((j) => j.project === state.selectedProject)
      : jobs;

  const cntAttention = scopedJobs.filter((j) => jobNeedsAttention(j, state.prStatusByJob[j.id] || null)).length;
  const cntActive = scopedJobs.filter((j) => {
    if (isActiveJobStatus(j.status) || isQueuedJobStatus(j.status)) return true;
    const st = state.prStatusByJob[j.id];
    if (j.status === "pr_opened" && (!st || st.ci_state === "pending")) return true;
    if (j.status === "merged" && st && st.post_merge_ci && st.post_merge_ci.state === "pending") return true;
    return false;
  }).length;
  const cntFailed = scopedJobs.filter((j) => isFailedJobStatus(j.status)).length;
  const cntDone = scopedJobs.filter((j) => jobIsFinished(j)).length;

  const filterDefs = [
    { id: "all", label: `Todos (${scopedJobs.length})` },
    { id: "attention", label: `Requieren acción (${cntAttention})` },
    { id: "active", label: `Activos (${cntActive})` },
    { id: "failed", label: `Fallidos (${cntFailed})` },
    { id: "done", label: `Finalizados (${cntDone})` },
  ];

  const scopeHtml = showToolbar
    ? `<div class="jobs-dock-scope">
         <button type="button" class="jobs-dock-scope-btn ${scope === "all" ? "is-active" : ""}" data-dock-scope="all">Todos</button>
         <button type="button" class="jobs-dock-scope-btn ${scope === "project" ? "is-active" : ""}" data-dock-scope="project">Solo ${escapeHtml(state.selectedProject)}</button>
       </div>`
    : "";

  const toolbarHtml = `<div class="jobs-dock-toolbar">
       <div class="jobs-dock-filters">
         ${filterDefs
           .map(
             (f) =>
               `<button type="button" class="jobs-dock-scope-btn ${state.jobsDockFilter === f.id ? "is-active" : ""}" data-dock-filter="${f.id}">${f.label}</button>`
           )
           .join("")}
       </div>
       ${scopeHtml}
     </div>`;

  const visibleJobs = scopedJobs.filter((j) => {
    const st = state.prStatusByJob[j.id] || null;
    if (state.jobsDockFilter === "attention") return jobNeedsAttention(j, st);
    if (state.jobsDockFilter === "active") {
      if (isActiveJobStatus(j.status) || isQueuedJobStatus(j.status)) return true;
      if (j.status === "pr_opened" && (!st || st.ci_state === "pending")) return true;
      if (j.status === "merged" && st && st.post_merge_ci && st.post_merge_ci.state === "pending") return true;
      return false;
    }
    if (state.jobsDockFilter === "failed") return isFailedJobStatus(j.status);
    if (state.jobsDockFilter === "done") return jobIsFinished(j);
    return true;
  });

  const restLimit = state.jobsDockShowAll ? visibleJobs.length : 25;
  const restJobs = visibleJobs.filter((j) => !isActiveJobStatus(j.status) && !isQueuedJobStatus(j.status));
  const ordered = [
    ...visibleJobs.filter((j) => isActiveJobStatus(j.status)),
    ...visibleJobs.filter((j) => isQueuedJobStatus(j.status)),
    ...restJobs.slice(0, restLimit),
  ];

  const rowsHtml =
    ordered.length === 0
      ? `<p class="muted-line" style="margin:4px 0;">Sin hilos para este filtro${scope === "project" && state.selectedProject ? ` en ${escapeHtml(state.selectedProject)}` : ""}.</p>`
      : ordered
          .map((j) => {
            const prSt = state.prStatusByJob[j.id] || null;
            const cls = isActiveJobStatus(j.status)
              ? "is-running"
              : isFailedJobStatus(j.status)
                ? "is-failed"
                : jobNeedsAttention(j, prSt)
                  ? "is-attention"
                  : "";
            const tail = isActiveJobStatus(j.status) ? _lastLogLine(j) : "";
            const ver = j.to_version
              ? j.from_version
                ? ` · ${escapeHtml(j.from_version)} → ${escapeHtml(j.to_version)}`
                : ` · ${escapeHtml(j.to_version)}`
              : "";
            const targetNote =
              j.status === "deployed" && j.deploy_target
                ? ` · ${escapeHtml(j.deploy_target)}${j.deploy_tag ? ` (${escapeHtml(j.deploy_tag)})` : ""}`
                : "";
            return `
              <button type="button" class="jobs-dock-row ${cls}" data-job="${escapeHtml(j.id)}">
                <span class="jobs-dock-row-main">
                  <span class="jobs-dock-row-top">
                    <span class="jobs-dock-row-comp">${escapeHtml(j.component)}</span>
                    <span class="jobs-dock-row-meta">${escapeHtml(j.subproject || j.project)}${ver}${targetNote}</span>
                  </span>
                  ${
                    isActiveJobStatus(j.status)
                      ? `<span class="jobs-dock-row-tail" data-dock-tail="${escapeHtml(j.id)}">${escapeHtml(tail || "Iniciando…")}</span>`
                      : j.error && isFailedJobStatus(j.status)
                        ? `<span class="jobs-dock-row-tail">${escapeHtml(j.error)}</span>`
                        : ""
                  }
                </span>
                <span class="jobs-dock-row-right">
                  <span class="jobs-dock-row-time">${formatDate(j.started_at || j.created_at)}</span>
                  ${jobStatusBadge(j.status, prSt, j)}
                </span>
              </button>
            `;
          })
          .join("");

  const moreHtml =
    restJobs.length > 25
      ? `<div class="jobs-dock-more-wrap">
           <button type="button" class="text-toggle" id="btnJobsDockMore">
             ${state.jobsDockShowAll ? "Mostrar menos" : `Mostrar todos (${visibleJobs.length})`}
           </button>
         </div>`
      : "";

  container.innerHTML = toolbarHtml + rowsHtml + moreHtml;

  container.querySelectorAll("[data-dock-scope]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.jobsDockScope = btn.dataset.dockScope;
      renderGlobalJobs();
    });
  });
  container.querySelectorAll("[data-dock-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.jobsDockFilter = btn.dataset.dockFilter;
      renderGlobalJobs();
    });
  });
  const btnMore = $("btnJobsDockMore");
  if (btnMore) {
    btnMore.addEventListener("click", () => {
      state.jobsDockShowAll = !state.jobsDockShowAll;
      renderGlobalJobs();
    });
  }
}

function renderGlobalVulns() {
  const container = $("globalVulnsList");
  const grouped = [];
  for (const p of state.projects) {
    for (const grp of groupVulnerabilitiesByComponent(p.vulnerabilities || [])) {
      grouped.push({ ...grp, projectName: p.name });
    }
  }

  if (grouped.length === 0) {
    container.innerHTML = `<p class="muted-line">Sin CVEs activos en las versiones actualmente fijadas.</p>`;
    return;
  }

  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
  grouped.sort(
    (a, b) =>
      (sevOrder[a.topSeverity] ?? 4) - (sevOrder[b.topSeverity] ?? 4) ||
      (b.maxCvss ?? 0) - (a.maxCvss ?? 0)
  );

  container.innerHTML = grouped
    .slice(0, 8)
    .map((g) => {
      const top = g.vulns[0];
      const extraCnt = g.vulns.length > 1 ? ` (+${g.vulns.length - 1} más)` : "";
      return `
      <button type="button" class="vuln-row-card" data-cve="${escapeHtml(top.id)}">
        <span class="vuln-row-top">
          <span class="vuln-id">${escapeHtml(top.id)}${escapeHtml(extraCnt)}</span>
          <span class="vuln-sev">${escapeHtml(g.topSeverity)}${g.maxCvss ? ` · ${g.maxCvss}` : ""}</span>
        </span>
        <span class="vuln-comp">${escapeHtml(g.affected_component)}${g.is_transitive ? " · transitiva" : ""}${g.highestFixedVersion ? ` → ${escapeHtml(g.highestFixedVersion)}` : ""}</span>
        <span class="vuln-proj">${escapeHtml(g.projectName)}${g.subproject ? ` / ${escapeHtml(g.subproject)}` : ""}</span>
      </button>
    `;
    })
    .join("");
}

function renderActivity() {
  const ul = $("activityList");
  const toggleBtn = $("btnToggleActivity");
  const list = state.activity || [];

  if (list.length === 0) {
    ul.innerHTML = `<li class="activity-item"><span class="muted-line">Sin eventos registrados.</span></li>`;
    toggleBtn.classList.add("is-hidden");
    return;
  }

  const limit = state.showAllActivity ? list.length : 6;
  ul.innerHTML = list
    .slice(0, limit)
    .map(
      (ev) => `
      <li class="activity-item">
        <span class="activity-time">${formatDate(ev.ts)}</span>
        <span>${escapeHtml(ev.message)}</span>
      </li>
    `
    )
    .join("");

  if (list.length > 6) {
    toggleBtn.classList.remove("is-hidden");
    toggleBtn.textContent = state.showAllActivity
      ? "Ocultar historial anterior"
      : `Mostrar historial completo (${list.length})`;
  } else {
    toggleBtn.classList.add("is-hidden");
  }
}

/* ---------- Project Inspector ---------- */

async function loadProjectContracts(name) {
  try {
    const resp = await fetch(`/api/projects/${encodeURIComponent(name)}/contracts`);
    if (resp.ok) {
      const data = await resp.json();
      state.contractsByProject[name] = data.contracts || [];
      if (state.selectedProject === name) renderProjectDetail();
      renderGlobalJobs();
      if (state.drawerMode === "job" && state.currentJobId) {
        const curJob = state.jobs.find((j) => j.id === state.currentJobId);
        if (curJob && curJob.project === name) renderJobDrawer(curJob, { skipPrFetch: true });
      }
    }
  } catch {
    // Non-blocking
  }
}

function openProject(name) {
  const proj = state.projects.find((p) => p.name === name);
  if (!proj) return;
  state.selectedProject = name;
  const firstSub =
    proj.is_composite && proj.subprojects.length > 0 ? proj.subprojects[0] : "ALL";
  state.selectedSubproject = firstSub;
  state.vulnScopeFilter = "all";
  state.selectedBatch.clear();
  const inSub = (item) => firstSub === "ALL" || item.subproject === firstSub;
  if (proj.vulnerabilities.some(inSub)) {
    state.activeTab = "vulns";
  } else if (proj.docker_images.some(inSub)) {
    state.activeTab = "docker";
  } else if (proj.dependencies.some(inSub)) {
    state.activeTab = "deps";
  } else {
    state.activeTab = "ops";
  }

  if (window.location.hash !== `#/project/${encodeURIComponent(name)}`) {
    window.location.hash = `#/project/${encodeURIComponent(name)}`;
  }

  $("mastheadSection").classList.add("is-hidden");
  $("overviewView").classList.add("is-hidden");
  $("projectView").classList.remove("is-hidden");
  renderProjectDetail();
  loadProjectContracts(name);
  window.scrollTo({ top: 0 });
}

function closeProject() {
  state.selectedProject = null;
  renderGlobalJobs();
  if (window.location.hash && window.location.hash !== "#/") {
    window.location.hash = "#/";
  }
  $("projectView").classList.add("is-hidden");
  $("mastheadSection").classList.remove("is-hidden");
  $("overviewView").classList.remove("is-hidden");
}

function renderProjectDetail() {
  if (!state.selectedProject) return;
  const proj = state.projects.find((p) => p.name === state.selectedProject);
  if (!proj) return;

  const metaParts = [];
  if (proj.is_composite) metaParts.push(`STACK COMPUESTO (${proj.subprojects.length} SUB-REPOS)`);
  if (proj.git_branch) metaParts.push(`RAMA ${proj.git_branch.toUpperCase()}`);
  if (proj.last_scanned) metaParts.push(`ESCANEADO ${formatDate(proj.last_scanned).toUpperCase()}`);

  $("detailMetaKicker").textContent = metaParts.join(" · ") || "REPOSITORIO LOCAL";
  $("detailTitle").textContent = proj.name;
  $("detailPath").textContent = proj.path;

  $("detailStats").innerHTML = `
    <div class="stat-inline">
      <span class="stat-inline-label">Docker nuevos</span>
      <span class="stat-inline-val">${proj.outdated_docker_count} / ${proj.docker_images.length}</span>
    </div>
    <div class="stat-inline">
      <span class="stat-inline-label">Librerías</span>
      <span class="stat-inline-val">${proj.outdated_deps_count} / ${proj.dependencies.length}</span>
    </div>
    <div class="stat-inline">
      <span class="stat-inline-label">CVEs</span>
      <span class="stat-inline-val ${proj.vuln_count > 0 ? "is-accent" : ""}">${proj.vuln_count}</span>
    </div>
  `;

  const subBar = $("subprojectBar");
  if (proj.is_composite && proj.subprojects.length > 0) {
    if (!proj.subprojects.includes(state.selectedSubproject)) {
      state.selectedSubproject = proj.subprojects[0];
    }
    subBar.classList.remove("is-hidden");
    $("subprojectChips").innerHTML = proj.subprojects
      .map(
        (sp) => `
        <button
          type="button"
          class="filter-chip ${state.selectedSubproject === sp ? "is-active" : ""}"
          data-subproject="${escapeHtml(sp)}"
        >${escapeHtml(sp)}</button>
      `
      )
      .join("");
  } else {
    state.selectedSubproject = "ALL";
    subBar.classList.add("is-hidden");
  }

  const filterSub = (item) =>
    state.selectedSubproject === "ALL" || item.subproject === state.selectedSubproject;

  const dockerItems = proj.docker_images.filter(filterSub);
  const depItems = proj.dependencies.filter(filterSub);
  const vulnItems = proj.vulnerabilities.filter(filterSub);
  const projJobs = state.jobs.filter((j) => j.project === proj.name && filterSub(j));

  const groupedDocker = groupDockerItems(dockerItems);
  const groupedDeps = groupDepItems(depItems);

  const updatableDocker = groupedDocker.filter(
    (i) => i.status === "outdated" && Boolean(i.latest_tag) && !isMigrationBlocked(proj.name, i)
  );
  const skippedMigrationDocker = groupedDocker.filter(
    (i) => i.status === "outdated" && Boolean(i.latest_tag) && isMigrationBlocked(proj.name, i)
  );
  const updatableDeps = groupedDeps.filter(
    (d) =>
      d.status === "outdated" &&
      Boolean(d.latest_version) &&
      !d.peer_blocked &&
      isAutoBumpEcosystem(d.ecosystem)
  );
  const skippedPeerDeps = groupedDeps.filter(
    (d) =>
      d.status === "outdated" &&
      Boolean(d.latest_version) &&
      Boolean(d.peer_blocked)
  );
  const totalUpdatable = updatableDocker.length + updatableDeps.length;
  const btnAllUpd = $("btnTestAllUpdates");
  if (btnAllUpd) {
    if (totalUpdatable > 0) {
      btnAllUpd.classList.remove("is-hidden");
      const scopeLabel =
        state.selectedSubproject !== "ALL" ? ` en ${state.selectedSubproject}` : "";
      btnAllUpd.textContent = `Probar todas (${totalUpdatable})${scopeLabel}`;
      const skipParts = [];
      if (skippedMigrationDocker.length > 0) {
        skipParts.push(`${skippedMigrationDocker.length} imagen(es) Docker que requieren migración manual`);
      }
      if (skippedPeerDeps.length > 0) {
        skipParts.push(`${skippedPeerDeps.length} librería(s) bloqueadas por conflicto de peerDependencies`);
      }
      btnAllUpd.title = skipParts.length > 0 ? `Excluye ${skipParts.join(" y ")}.` : "";
    } else {
      btnAllUpd.classList.add("is-hidden");
    }
  }

  $("tabCountDocker").textContent = String(groupedDocker.length);
  $("tabCountDeps").textContent = String(groupedDeps.length);
  const tabVulnsEl = $("tabCountVulns");
  tabVulnsEl.textContent = String(vulnItems.length);
  tabVulnsEl.classList.toggle("has-alert", vulnItems.length > 0);

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const isAct = btn.dataset.tab === state.activeTab;
    btn.classList.toggle("is-active", isAct);
    btn.setAttribute("aria-selected", String(isAct));
  });
  $("tabPanelDocker").classList.toggle("is-hidden", state.activeTab !== "docker");
  $("tabPanelDeps").classList.toggle("is-hidden", state.activeTab !== "deps");
  $("tabPanelVulns").classList.toggle("is-hidden", state.activeTab !== "vulns");
  $("tabPanelOps").classList.toggle("is-hidden", state.activeTab !== "ops");

  renderDriftBanner(proj);
  renderDockerPanel(proj, groupedDocker, dockerItems.length);
  renderDepsPanel(proj, groupedDeps, depItems.length);
  renderProjectVulnsPanel(proj, vulnItems);
  renderOpsPanel(proj, projJobs);
  renderGlobalJobs();
}

function renderDriftBanner(proj) {
  const container = $("driftSection");
  const drifts = proj.version_drifts || [];
  if (drifts.length === 0) {
    container.classList.add("is-hidden");
    container.innerHTML = "";
    return;
  }
  container.classList.remove("is-hidden");
  container.innerHTML = `
    <details class="drift-fold">
      <summary>Desfase de versiones entre subproyectos (${drifts.length} ${drifts.length === 1 ? "componente" : "componentes"} con versiones distintas)</summary>
      <div class="drift-fold-body">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Componente</th>
              <th scope="col">Ecosistema</th>
              <th scope="col">Versiones encontradas</th>
              <th scope="col">Detalle por subproyecto</th>
            </tr>
          </thead>
          <tbody>
            ${drifts
              .map(
                (dr) => `
                <tr>
                  <td><strong>${escapeHtml(dr.component)}</strong></td>
                  <td><span class="tag-mono">${escapeHtml(dr.ecosystem)}</span></td>
                  <td>
                    <div class="stack-tags">
                      ${dr.versions.map((v) => `<span class="tag-mono">${escapeHtml(v)}</span>`).join("")}
                    </div>
                  </td>
                  <td>
                    <span class="source-meta">${escapeHtml(
                      dr.occurrences
                        .map((o) => `${o.subproject || o.source_file}: ${o.version}`)
                        .join(" · ")
                    )}</span>
                  </td>
                </tr>
              `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </details>
  `;
}

function renderEolTag(img) {
  if (!img.eol_date && !img.is_eol) return "";
  const days = img.eol_days_left;
  const isUrgent = Boolean(img.is_eol) || (days !== null && days !== undefined && days <= 10);
  if (!isUrgent) return "";

  const badge = img.is_eol
    ? `<span class="pill pill-vuln">EOL vencido (${escapeHtml(img.eol_date || "")})</span>`
    : `<span class="pill pill-vuln">EOL en ${days}d (${escapeHtml(img.eol_date || "")})</span>`;
  const link = img.eol_url
    ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(img.eol_url))}" target="_blank" rel="noopener noreferrer">endoflife.date</a>`
    : "";
  return `<div class="eol-meta">${badge}${link}</div>`;
}

function renderDockerEolSummary(grouped) {
  const withEol = grouped
    .filter((i) => Boolean(i.eol_date || i.is_eol))
    .slice()
    .sort((a, b) => {
      const da = a.eol_days_left ?? 999999;
      const db = b.eol_days_left ?? 999999;
      return da - db;
    });
  if (withEol.length === 0) return "";
  const urgentCount = withEol.filter(
    (i) => i.is_eol || (i.eol_days_left !== null && i.eol_days_left !== undefined && i.eol_days_left <= 10)
  ).length;
  const urgentSuffix = urgentCount > 0 ? ` · ${urgentCount} en alerta` : "";
  return `
    <details class="drift-box" style="margin-top:16px;">
      <summary>
        <span>Ciclo de vida y fechas EOL (${withEol.length} ${withEol.length === 1 ? "imagen" : "imágenes"}${urgentSuffix})</span>
      </summary>
      <div class="table-frame" style="margin-top:10px;">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Imagen</th>
              <th scope="col">Tag</th>
              <th scope="col">Fecha EOL</th>
              <th scope="col">Soporte</th>
            </tr>
          </thead>
          <tbody>
            ${withEol
              .map((img) => {
                const lts = img.is_lts ? `<span class="tag-mono" style="margin-right:6px;">LTS</span>` : "";
                const statusTxt = img.is_eol
                  ? `<span class="pill pill-vuln">Vencido</span>`
                  : img.eol_days_left !== null && img.eol_days_left !== undefined
                    ? img.eol_days_left <= 10
                      ? `<span class="pill pill-vuln">Quedan ${img.eol_days_left}d</span>`
                      : `<span class="source-meta">Quedan ${img.eol_days_left}d</span>`
                    : `<span class="source-meta">Activo</span>`;
                const srcLink = img.eol_url
                  ? ` <a class="ext-link" href="${escapeHtml(safeExternalUrl(img.eol_url))}" target="_blank" rel="noopener noreferrer">endoflife.date</a>`
                  : "";
                return `
                  <tr>
                    <td><strong>${escapeHtml(img.image)}</strong></td>
                    <td><span class="ver-mono">${escapeHtml(img.current_tag)}</span></td>
                    <td>${lts}<span class="ver-mono">${escapeHtml(img.eol_date || "—")}</span></td>
                    <td>${statusTxt}${srcLink}</td>
                  </tr>
                `;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    </details>
  `;
}

function renderBatchBarHtml(projName) {
  const count = state.selectedBatch.size;
  if (count === 0) return "";
  return `
    <div class="batch-bar" role="region" aria-label="Actualización en lote">
      <span class="batch-bar-label">${count} ${count === 1 ? "actualización seleccionada" : "actualizaciones seleccionadas"} para probar juntas</span>
      <div class="batch-bar-actions">
        <button type="button" class="btn-primary" data-run-batch="${escapeHtml(projName)}">Probar lote en worktree</button>
        <button type="button" class="btn-link-muted" data-clear-batch>Limpiar selección</button>
      </div>
    </div>
  `;
}

function wireBatchBar(panel, projName) {
  const btnRun = panel.querySelector("[data-run-batch]");
  if (btnRun) {
    btnRun.addEventListener("click", async () => {
      btnRun.disabled = true;
      const flatItems = [];
      for (const payloads of state.selectedBatch.values()) {
        for (const p of payloads) flatItems.push(p);
      }
      const resp = await fetch("/api/jobs/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project: projName, items: flatItems }),
      });
      if (resp.ok) {
        const data = await resp.json();
        state.selectedBatch.clear();
        const jobs = data.jobs || [];
        for (const j of jobs) upsertJob(j);
        if (jobs.length === 1) {
          openJobDrawer(jobs[0].id);
        } else if (jobs.length > 1) {
          closeDrawer();
          state.activeTab = "ops";
          renderProjectDetail();
        }
      } else {
        btnRun.disabled = false;
      }
    });
  }
  const btnClear = panel.querySelector("[data-clear-batch]");
  if (btnClear) {
    btnClear.addEventListener("click", () => {
      state.selectedBatch.clear();
      renderProjectDetail();
    });
  }
}

async function handlePinToggle(projName, subproject, kind, component, currentlyPinned, suggestedReason) {
  if (currentlyPinned) {
    await fetch("/api/pins", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ project: projName, subproject: subproject || null, kind, component }),
    });
    return;
  }
  const reason = await uiPrompt({
    kicker: "FIJAR VERSIÓN",
    title: `Fijar ${component}`,
    body: "Dejará de marcarse como actualización pendiente, pero Hawkeye seguirá escaneando sus CVEs.",
    label: "Motivo",
    value: suggestedReason || "Fijado por compatibilidad / LTS",
    confirmLabel: "Fijar versión",
  });
  if (reason === null) return;
  await fetch("/api/pins", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      project: projName,
      subproject: subproject || null,
      kind,
      component,
      reason: reason.trim() || "Fijado a propósito",
    }),
  });
}

function mergeVulns(items) {
  const byId = new Map();
  for (const it of items) {
    for (const v of it.vulnerabilities || []) {
      if (!byId.has(v.id)) byId.set(v.id, v);
    }
  }
  return Array.from(byId.values());
}

function groupDockerItems(items) {
  const map = new Map();
  for (const img of items) {
    const key = `${img.image.toLowerCase()}::${img.current_tag}`;
    if (!map.has(key)) {
      map.set(key, {
        ...img,
        occurrences: [img],
      });
    } else {
      map.get(key).occurrences.push(img);
    }
  }
  return Array.from(map.values()).map((g) => ({
    ...g,
    requires_migration: g.occurrences.some((o) => Boolean(o.requires_migration)),
    migration_reason: g.occurrences.find((o) => o.migration_reason)?.migration_reason || null,
    migration_strategy: g.occurrences.find((o) => o.migration_strategy)?.migration_strategy || null,
    migration_testable: g.occurrences.some((o) => Boolean(o.migration_testable)),
    migration_runbook: g.occurrences.find((o) => o.migration_runbook)?.migration_runbook || null,
    cooldown_skipped_tag: g.occurrences.find((o) => o.cooldown_skipped_tag)?.cooldown_skipped_tag || null,
    cooldown_days_applied: g.occurrences.find((o) => o.cooldown_days_applied)?.cooldown_days_applied || 0,
    is_dev_service: g.occurrences.every((o) => Boolean(o.is_dev_service)),
    compose_profiles: Array.from(new Set(g.occurrences.flatMap((o) => o.compose_profiles || []))),
    vulnerabilities: mergeVulns(g.occurrences),
  }));
}

function groupDepItems(items) {
  const map = new Map();
  for (const d of items) {
    const key = `${d.ecosystem}::${d.name.toLowerCase()}::${d.current_version}`;
    if (!map.has(key)) {
      map.set(key, {
        ...d,
        occurrences: [d],
      });
    } else {
      map.get(key).occurrences.push(d);
    }
  }
  return Array.from(map.values()).map((g) => ({
    ...g,
    is_dev: g.occurrences.every((o) => o.is_dev),
    peer_blocked: g.occurrences.some((o) => Boolean(o.peer_blocked)),
    peer_blocker: g.occurrences.find((o) => o.peer_blocker)?.peer_blocker || null,
    newer_versions: g.occurrences.find((o) => o.newer_versions && o.newer_versions.length)?.newer_versions || g.newer_versions || [],
    cooldown_skipped_version: g.occurrences.find((o) => o.cooldown_skipped_version)?.cooldown_skipped_version || null,
    cooldown_days_applied: g.occurrences.find((o) => o.cooldown_days_applied)?.cooldown_days_applied || 0,
    vulnerabilities: mergeVulns(g.occurrences),
  }));
}

function dockerTargetKey(projName, grp) {
  return `docker::${projName}::${grp.image.toLowerCase()}::${grp.current_tag}`;
}

function chosenDockerTarget(projName, grp) {
  const saved = state.targetVersionOverrides.get(dockerTargetKey(projName, grp));
  if (saved && Array.isArray(grp.newer_tags) && grp.newer_tags.includes(saved)) {
    return saved;
  }
  return grp.latest_tag;
}

function depTargetKey(projName, grp) {
  return `dep::${projName}::${grp.ecosystem}::${grp.name.toLowerCase()}::${grp.current_version}`;
}

function chosenDepTarget(projName, grp) {
  const saved = state.targetVersionOverrides.get(depTargetKey(projName, grp));
  if (saved && Array.isArray(grp.newer_versions) && grp.newer_versions.includes(saved)) {
    return saved;
  }
  return grp.latest_version;
}

function findDockerJobState(projectName, img) {
  if (!img || !img.latest_tag) {
    return { verifiedJob: null, activeJob: null, migrationVerified: false };
  }
  const singleSub =
    img.occurrences && img.occurrences.length === 1 ? img.subproject || null : null;
  const matching = state.jobs.filter((j) => {
    if (j.project !== projectName || j.kind !== "update_docker") return false;
    if (j.component !== img.image) return false;
    if (j.from_version !== img.current_tag || j.to_version !== img.latest_tag) return false;
    if (singleSub !== null && (j.subproject || null) !== singleSub) return false;
    return true;
  });
  const verifiedJob =
    matching.find(
      (j) =>
        j.status === "passed" ||
        j.status === "committed" ||
        j.status === "pr_opened" ||
        j.status === "merged" ||
        j.status === "deploying" ||
        j.status === "deployed" ||
        j.status === "deploy_failed" ||
        (j.status === "discarded" && j.exit_code === 0)
    ) || null;
  const activeJob =
    matching.find(
      (j) => j.status === "passed" || j.status === "committed" || j.status === "pr_opened"
    ) || null;
  return {
    verifiedJob,
    activeJob,
    migrationVerified: Boolean(img.requires_migration && verifiedJob),
  };
}

function isMigrationBlocked(projectName, img) {
  return Boolean(img.requires_migration) && !findDockerJobState(projectName, img).migrationVerified;
}

function renderDockerPanel(proj, grouped, rawTotal) {
  const panel = $("tabPanelDocker");
  const filtered = state.onlyOutdatedDocker
    ? grouped.filter((i) => i.status === "outdated" || i.vulnerabilities.length > 0)
    : grouped;

  if (grouped.length === 0) {
    panel.innerHTML = `<p class="muted-line">Este proyecto no declara imágenes Docker en compose ni Dockerfiles.</p>`;
    return;
  }

  const rowsHtml =
    filtered.length === 0
      ? `<tr><td colspan="6" class="empty-cell">Todas las imágenes Docker comparables están al día.</td></tr>`
      : filtered
          .map((img, idx) => {
            const occ = img.occurrences;
            const isGrouped = occ.length > 1;
            const isPinned = Boolean(img.pinned || img.status === "pinned");
            const canBump = img.status === "outdated" && Boolean(img.latest_tag);
            const jobSt = findDockerJobState(proj.name, img);
            const migrationBlocked = Boolean(img.requires_migration) && !jobSt.migrationVerified;
            const canAutoBatch = canBump && !migrationBlocked;
            const batchKey = `docker::${img.image.toLowerCase()}::${img.current_tag}`;
            const isChecked = state.selectedBatch.has(batchKey);
            const targetTag = chosenDockerTarget(proj.name, img);
            const hasMultiTags = canBump && Array.isArray(img.newer_tags) && img.newer_tags.length > 1;

            const verCol =
              hasMultiTags
                ? `<span class="ver-mono">${escapeHtml(img.current_tag)}</span><span class="ver-arrow">→</span><select class="ver-select" data-target-docker="${idx}" aria-label="Versión destino para ${escapeHtml(img.image)}">${img.newer_tags
                    .map(
                      (t) =>
                        `<option value="${escapeHtml(t)}" ${t === targetTag ? "selected" : ""}>${escapeHtml(t)}</option>`
                    )
                    .join("")}</select>`
                : (img.status === "outdated" || isPinned) && targetTag && targetTag !== img.current_tag
                  ? `<span class="ver-mono">${escapeHtml(img.current_tag)}</span><span class="ver-arrow">→</span><span class="ver-new">${escapeHtml(targetTag)}</span>`
                  : `<span class="ver-mono">${escapeHtml(img.current_tag)}</span>`;

            const extraReleases =
              img.newer_tags && img.newer_tags.length > 1 && !isPinned
                ? `<details class="fold-tags">
                     <summary>Ver ${img.newer_tags.length} releases publicados</summary>
                     <div class="fold-tags-list">
                       ${img.newer_tags.map((t) => `<span class="tag-mono">${escapeHtml(t)}</span>`).join("")}
                     </div>
                   </details>`
                : "";

            const vulnsHtml =
              img.vulnerabilities.length > 0
                ? `<div class="stack-tags" style="margin-top:6px;">
                     ${img.vulnerabilities
                       .map(
                         (v) =>
                           `<button type="button" class="pill-vuln-btn" data-cve="${escapeHtml(v.id)}">${escapeHtml(v.id)}</button>`
                       )
                       .join("")}
                   </div>`
                : "";

            const subSummary = isGrouped
              ? occ
                  .map((o) => (o.subproject ? `${o.subproject} (${o.service})` : o.service))
                  .join(" · ")
              : `Servicio: ${img.service}${img.subproject ? ` · ${img.subproject}` : ""}`;

            const sourceSummary = isGrouped
              ? occ.map((o) => o.version_source || o.source_file).join(" · ")
              : img.version_source || img.source_file;

            const pinBtn =
              canBump || isPinned
                ? `<button type="button" class="btn-link-muted" data-pin-docker="${idx}">${
                    isPinned ? "Desfijar" : "Fijar versión"
                  }</button>`
                : "";

            const changelogBtn =
              (canBump || isPinned) && img.latest_tag && img.latest_tag !== img.current_tag
                ? `<button type="button" class="btn-link-muted" data-changelog-docker="${idx}">Ver cambios</button>`
                : "";

            const ociScanBtn =
              img.status !== "internal" && img.registry !== "local"
                ? `<button type="button" class="btn-link-muted" data-oci-scan="${idx}">Capas OS</button>`
                : "";

            const retestLink =
              canBump && jobSt.activeJob
                ? `<button type="button" class="btn-link-muted" data-update-docker="${idx}">Re-probar</button>`
                : "";

            let primaryBtnHtml = "";
            if (canBump && jobSt.activeJob) {
              const aj = jobSt.activeJob;
              const label =
                aj.status === "pr_opened"
                  ? "Ver PR y CI"
                  : aj.status === "committed"
                    ? "Abrir PR"
                    : jobSt.migrationVerified
                      ? "Ver ensayo / abrir PR"
                      : "Ver prueba / abrir PR";
              primaryBtnHtml = `<button type="button" class="btn-inline" data-open-job="${escapeHtml(aj.id)}">${label}</button>`;
            } else if (canBump) {
              const label =
                migrationBlocked && img.migration_testable
                  ? "Ensayar migración"
                  : migrationBlocked
                    ? "Probar con precaución"
                    : isGrouped
                      ? `Probar en todos (${occ.length})`
                      : "Probar actualización";
              primaryBtnHtml = `<button type="button" class="btn-inline" data-update-docker="${idx}">${label}</button>`;
            }

            const actionHtml = canBump
              ? `<div class="action-cell">
                   ${primaryBtnHtml}
                   <div class="action-links">${retestLink}${ociScanBtn}${changelogBtn}${pinBtn}</div>
                 </div>`
              : isPinned
                ? `<div class="action-cell"><div class="action-links">${ociScanBtn}${changelogBtn}${pinBtn}</div></div>`
                : ociScanBtn
                  ? `<div class="action-cell"><div class="action-links">${ociScanBtn}</div></div>`
                  : `<span class="source-meta">${escapeHtml(img.note || img.registry)}</span>`;

            return `
              <tr>
                <td class="col-check">
                  ${
                    canAutoBatch
                      ? `<input type="checkbox" class="row-check" data-batch-docker="${idx}" ${isChecked ? "checked" : ""} aria-label="Seleccionar ${escapeHtml(img.image)} para lote" />`
                      : ""
                  }
                </td>
                <td>
                  <strong>${escapeHtml(img.image)}</strong>
                  ${isGrouped ? `<span class="tag-mono" style="margin-left:6px;">×${occ.length}</span>` : ""}
                  ${img.group_name ? `<span class="tag-mono" style="margin-left:6px;">Grupo: ${escapeHtml(img.group_name)}</span>` : ""}
                  ${img.is_dev_service ? `<span class="tag-mono" style="margin-left:6px;">solo dev</span>` : ""}
                  <span class="source-meta">${escapeHtml(subSummary)}</span>
                  ${vulnsHtml}
                </td>
                <td>
                  ${verCol}
                  ${extraReleases}
                </td>
                <td>
                  ${riskBadge(img.status, img.risk)}
                  ${
                    img.requires_migration && !isPinned
                      ? jobSt.migrationVerified
                        ? `<div class="eol-meta"><span class="pill pill-ok">Migración ensayada (OK)</span>${
                            img.migration_strategy
                              ? `<span class="tag-mono">${escapeHtml(img.migration_strategy)}</span>`
                              : ""
                          }</div>
                           <span class="pin-reason">Ensayo ${escapeHtml(img.current_tag)} → ${escapeHtml(img.latest_tag)} aprobado. Recordá respaldar datos y revisar el runbook antes de aplicar en producción.${
                             img.migration_runbook ? ` · Runbook: ${escapeHtml(img.migration_runbook)}` : ""
                           }</span>`
                        : `<div class="eol-meta"><span class="pill pill-vuln">${
                            img.migration_testable ? "Migración ensayable" : "Requiere migración"
                          }</span>${
                            img.migration_strategy
                              ? `<span class="tag-mono">${escapeHtml(img.migration_strategy)}</span>`
                              : ""
                          }</div>
                           <span class="pin-reason">${escapeHtml(img.migration_reason || "")}${
                             img.migration_runbook ? ` · Runbook: ${escapeHtml(img.migration_runbook)}` : ""
                           }</span>`
                      : ""
                  }
                  ${renderEolTag(img)}
                  ${img.cooldown_skipped_tag && !isPinned ? `<span class="pin-reason">${escapeHtml(img.cooldown_skipped_tag)} en cooldown (${img.cooldown_days_applied}d)</span>` : ""}
                  ${isPinned && img.pin_reason ? `<span class="pin-reason">${escapeHtml(img.pin_reason)}</span>` : ""}
                </td>
                <td>
                  <span class="ver-mono">${escapeHtml(sourceSummary)}</span>
                  ${
                    img.registry_url
                      ? `<span class="source-meta"><a class="ext-link" href="${escapeHtml(safeExternalUrl(img.registry_url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(img.registry)}</a></span>`
                      : ""
                  }
                </td>
                <td>${actionHtml}</td>
              </tr>
            `;
          })
          .join("");

  const groupedNote =
    rawTotal > grouped.length
      ? `Mostrando ${grouped.length} entradas agrupadas (${rawTotal} referencias totales con igual versión). `
      : "";
  const migrationCount = grouped.filter(
    (i) => i.status === "outdated" && isMigrationBlocked(proj.name, i)
  ).length;
  const migrationNote =
    migrationCount > 0
      ? ` ${migrationCount} ${migrationCount === 1 ? "imagen requiere migración manual y queda excluida" : "imágenes requieren migración manual y quedan excluidas"} de «Probar todas».`
      : "";

  panel.innerHTML = `
    <div class="panel-toolbar">
      <p class="panel-summary">${groupedNote}Solo compara releases publicados en Docker. Marcá varias filas para probar en un mismo worktree.${migrationNote}</p>
      <label class="check-inline">
        <input type="checkbox" id="chkOutdatedDocker" ${state.onlyOutdatedDocker ? "checked" : ""} />
        <span>Solo con actualización o CVE</span>
      </label>
    </div>
    ${renderBatchBarHtml(proj.name)}
    <div class="table-frame">
      <table class="data-table">
        <thead>
          <tr>
            <th scope="col" class="col-check" aria-label="Selección lote"></th>
            <th scope="col">Imagen y servicio</th>
            <th scope="col">Tag fijado / Release Docker</th>
            <th scope="col">Estado</th>
            <th scope="col">Origen de versión</th>
            <th scope="col">Acción</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
    ${renderDockerEolSummary(grouped)}
  `;

  wireBatchBar(panel, proj.name);

  const chk = $("chkOutdatedDocker");
  if (chk) {
    chk.addEventListener("change", () => {
      state.onlyOutdatedDocker = chk.checked;
      renderProjectDetail();
    });
  }

  panel.querySelectorAll("[data-target-docker]").forEach((sel) => {
    sel.addEventListener("change", () => {
      const grp = filtered[Number(sel.dataset.targetDocker)];
      if (!grp) return;
      const chosen = sel.value;
      state.targetVersionOverrides.set(dockerTargetKey(proj.name, grp), chosen);
      const batchKey = `docker::${grp.image.toLowerCase()}::${grp.current_tag}`;
      if (state.selectedBatch.has(batchKey)) {
        const payloads = grp.occurrences.map((img) => ({
          kind: "update_docker",
          project: proj.name,
          subproject: img.subproject || null,
          component: img.image,
          service: img.service,
          ecosystem: "Docker",
          source_file: img.source_file,
          version_source: img.version_source || null,
          from_version: img.current_tag,
          to_version: chosen,
        }));
        state.selectedBatch.set(batchKey, payloads);
      }
    });
  });

  panel.querySelectorAll("[data-batch-docker]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const grp = filtered[Number(cb.dataset.batchDocker)];
      if (!grp) return;
      const batchKey = `docker::${grp.image.toLowerCase()}::${grp.current_tag}`;
      const chosen = chosenDockerTarget(proj.name, grp);
      if (cb.checked) {
        const payloads = grp.occurrences.map((img) => ({
          kind: "update_docker",
          project: proj.name,
          subproject: img.subproject || null,
          component: img.image,
          service: img.service,
          ecosystem: "Docker",
          source_file: img.source_file,
          version_source: img.version_source || null,
          from_version: img.current_tag,
          to_version: chosen,
        }));
        state.selectedBatch.set(batchKey, payloads);
      } else {
        state.selectedBatch.delete(batchKey);
      }
      renderProjectDetail();
    });
  });

  panel.querySelectorAll("[data-oci-scan]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const grp = filtered[Number(btn.dataset.ociScan)];
      if (!grp) return;
      openOciOsDrawer(grp, false);
    });
  });

  panel.querySelectorAll("[data-changelog-docker]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const grp = filtered[Number(btn.dataset.changelogDocker)];
      if (!grp) return;
      openChangelogDrawer("Docker", grp.image, grp.current_tag, chosenDockerTarget(proj.name, grp));
    });
  });

  panel.querySelectorAll("[data-pin-docker]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = filtered[Number(btn.dataset.pinDocker)];
      if (!grp) return;
      const isPinned = Boolean(grp.pinned || grp.status === "pinned");
      const sub = grp.occurrences.length === 1 ? grp.subproject || null : null;
      const ltsHint = /node|python|postgres|redis/i.test(grp.image)
        ? `Rama LTS / estable (${grp.current_tag})`
        : "Fijado por compatibilidad del stack";
      await handlePinToggle(proj.name, sub, "docker", grp.image, isPinned, ltsHint);
    });
  });

  panel.querySelectorAll("[data-open-job]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openJobDrawer(btn.dataset.openJob);
    });
  });

  panel.querySelectorAll("[data-update-docker]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = filtered[Number(btn.dataset.updateDocker)];
      if (!grp) return;
      const targetTag = chosenDockerTarget(proj.name, grp);
      if (isMigrationBlocked(proj.name, grp)) {
        const rbHint = grp.migration_runbook ? ` Runbook: ${grp.migration_runbook}.` : "";
        const modeHint = grp.migration_testable
          ? `Se ejecutará el ensayo aislado (${grp.migration_strategy || "custom"}) en git worktree sin tocar datos de producción.${rbHint}`
          : `No hay ensayo automático de migración para esta imagen. Hawkeye probará la actualización en un git worktree aislado (compose/build/tests) sin tocar datos de producción; si abrís PR, aplicá backup/runbook antes de desplegar.${rbHint}`;
        const proceed = await uiConfirm({
          kicker: grp.migration_testable ? "MIGRACIÓN STATEFUL" : "MIGRACIÓN MANUAL · WORKTREE AISLADO",
          title: grp.migration_testable
            ? `Ensayar ${grp.image} → ${targetTag}`
            : `Probar ${grp.image} → ${targetTag} con precaución`,
          body: grp.migration_reason || "Cambio con riesgo de compatibilidad en datos existentes.",
          note: modeHint,
          confirmLabel: grp.migration_testable ? "Ejecutar ensayo aislado" : "Probar en worktree aislado",
          danger: true,
        });
        if (!proceed) return;
      }
      for (const img of grp.occurrences) {
        await triggerUpdateJob({
          kind: "update_docker",
          project: proj.name,
          subproject: img.subproject || null,
          component: img.image,
          service: img.service,
          ecosystem: "Docker",
          source_file: img.source_file,
          version_source: img.version_source || null,
          from_version: img.current_tag,
          to_version: targetTag,
        });
      }
    });
  });
}

function buildDepPayloadsForGroup(projName, grp, targetOverride = null) {
  const targetVer = targetOverride || chosenDepTarget(projName, grp);
  const bySub = new Map();
  for (const o of grp.occurrences) {
    const key = o.subproject || "__ROOT__";
    if (!bySub.has(key)) bySub.set(key, []);
    bySub.get(key).push(o);
  }
  const payloads = [];
  for (const [, list] of bySub) {
    const first = list[0];
    payloads.push({
      kind: "update_dep",
      project: projName,
      subproject: first.subproject || null,
      component: first.name,
      ecosystem: first.ecosystem,
      source_file: first.manifest_file,
      extra_source_files: list.slice(1).map((x) => x.manifest_file),
      from_version: first.current_version,
      to_version: targetVer,
    });
  }
  return payloads;
}

function findOpenPrJobForDep(projName, grp) {
  return _findOpenPrJobForDep(state.jobs, projName, grp);
}

function renderDepsPanel(proj, grouped, rawTotal) {
  const panel = $("tabPanelDeps");
  const filtered = state.onlyOutdatedDeps
    ? grouped.filter((d) => d.status === "outdated" || d.vulnerabilities.length > 0)
    : grouped;

  if (grouped.length === 0) {
    panel.innerHTML = `<p class="muted-line">No se detectaron dependencias declaradas (npm, PyPI, Go, Cargo o GitHub Actions) en este proyecto.</p>`;
    return;
  }

  const rowsHtml =
    filtered.length === 0
      ? `<tr><td colspan="6" class="empty-cell">Todas las librerías están en su última versión estable.</td></tr>`
      : filtered
          .map((d, idx) => {
            const occ = d.occurrences;
            const isGrouped = occ.length > 1;
            const isPinned = Boolean(d.pinned || d.status === "pinned");
            const isPeerBlocked = Boolean(d.peer_blocked && !isPinned);
            const canAutoBump =
              d.status === "outdated" &&
              Boolean(d.latest_version) &&
              !isPeerBlocked &&
              isAutoBumpEcosystem(d.ecosystem);
            const batchKey = `dep::${d.ecosystem}::${d.name.toLowerCase()}::${d.current_version}`;
            const isChecked = state.selectedBatch.has(batchKey);
            const targetVer = chosenDepTarget(proj.name, d);
            const hasMultiVers =
              canAutoBump && Array.isArray(d.newer_versions) && d.newer_versions.length > 1;

            const verCol =
              hasMultiVers
                ? `<span class="ver-mono">${escapeHtml(d.current_version)}</span><span class="ver-arrow">→</span><select class="ver-select" data-target-dep="${idx}" aria-label="Versión destino para ${escapeHtml(d.name)}">${d.newer_versions
                    .map(
                      (v) =>
                        `<option value="${escapeHtml(v)}" ${v === targetVer ? "selected" : ""}>${escapeHtml(v)}</option>`
                    )
                    .join("")}</select>`
                : (d.status === "outdated" || isPinned) && targetVer && targetVer !== d.current_version
                  ? `<span class="ver-mono">${escapeHtml(d.current_version)}</span><span class="ver-arrow">→</span><span class="ver-new">${escapeHtml(targetVer)}</span>`
                  : `<span class="ver-mono">${escapeHtml(d.current_version)}</span>`;

            const vulnsHtml =
              d.vulnerabilities.length > 0
                ? `<div class="stack-tags" style="margin-top:6px;">
                     ${d.vulnerabilities
                       .map(
                         (v) =>
                           `<button type="button" class="pill-vuln-btn" data-cve="${escapeHtml(v.id)}">${escapeHtml(v.id)}</button>`
                       )
                       .join("")}
                   </div>`
                : "";

            const uniqueSubs = Array.from(
              new Set(occ.map((o) => o.subproject || o.manifest_file))
            );
            const manifestSummary = isGrouped
              ? occ.map((o) => o.manifest_file).join(" · ")
              : d.manifest_file;

            const pinBtn =
              canAutoBump || isPinned || isPeerBlocked
                ? `<button type="button" class="btn-link-muted" data-pin-dep="${idx}">${
                    isPinned ? "Desfijar" : "Fijar versión"
                  }</button>`
                : "";

            const changelogBtn =
              (canAutoBump || isPinned || isPeerBlocked) && d.latest_version && d.latest_version !== d.current_version
                ? `<button type="button" class="btn-link-muted" data-changelog-dep="${idx}">Ver cambios</button>`
                : "";

            const openPrJob = canAutoBump ? findOpenPrJobForDep(proj.name, d) : null;
            const retestDepLink =
              canAutoBump && openPrJob
                ? `<button type="button" class="btn-link-muted" data-update-dep="${idx}">Re-probar</button>`
                : "";

            const actionHtml = canAutoBump
              ? `<div class="action-cell">
                   ${
                     openPrJob
                       ? `<button type="button" class="btn-inline" data-job="${escapeHtml(openPrJob.id)}">Ver PR y CI</button>`
                       : `<button type="button" class="btn-inline" data-update-dep="${idx}">${
                           isGrouped ? `Probar en todos (${uniqueSubs.length})` : "Probar actualización"
                         }</button>`
                   }
                   <div class="action-links">${retestDepLink}${changelogBtn}${pinBtn}</div>
                 </div>`
              : isPinned || isPeerBlocked
                ? `<div class="action-cell"><div class="action-links">${changelogBtn}${pinBtn}</div></div>`
                : d.registry_url
                  ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(d.registry_url))}" target="_blank" rel="noopener noreferrer">Ver paquete</a>`
                  : "—";

            const deprecatedHtml = d.yanked
              ? `<div class="eol-meta"><span class="pill pill-vuln">Yanked</span></div>${
                  d.deprecated_reason ? `<span class="pin-reason">${escapeHtml(d.deprecated_reason)}</span>` : ""
                }`
              : d.deprecated
                ? `<div class="eol-meta"><span class="pill pill-vuln">Deprecado</span></div>${
                    d.deprecated_reason ? `<span class="pin-reason">${escapeHtml(d.deprecated_reason)}</span>` : ""
                  }`
                : "";

            const riskColHtml = isPeerBlocked
              ? `<span class="pill pill-minor" title="${escapeHtml(d.peer_blocker || "Conflicto de dependencias")}">Conflicto peer</span>${
                  d.peer_blocker ? `<span class="pin-reason">${escapeHtml(d.peer_blocker)}</span>` : ""
                }${deprecatedHtml}`
              : `${riskBadge(d.status, d.risk)}${
                  d.cooldown_skipped_version && !isPinned
                    ? `<span class="pin-reason">${escapeHtml(d.cooldown_skipped_version)} en cooldown (${d.cooldown_days_applied}d)</span>`
                    : ""
                }${
                  isPinned && d.pin_reason ? `<span class="pin-reason">${escapeHtml(d.pin_reason)}</span>` : ""
                }${deprecatedHtml}`;

            return `
              <tr>
                <td class="col-check">
                  ${
                    canAutoBump
                      ? `<input type="checkbox" class="row-check" data-batch-dep="${idx}" ${isChecked ? "checked" : ""} aria-label="Seleccionar ${escapeHtml(d.name)} para lote" />`
                      : ""
                  }
                </td>
                <td>
                  <strong>${escapeHtml(d.name)}</strong>
                  ${isGrouped ? `<span class="tag-mono" style="margin-left:6px;">×${occ.length}</span>` : ""}
                  ${d.is_dev ? `<span class="tag-mono" style="margin-left:6px;">dev</span>` : ""}
                  <span class="source-meta">${escapeHtml(manifestSummary)}</span>
                  ${vulnsHtml}
                </td>
                <td><span class="tag-mono">${escapeHtml(d.ecosystem)}</span></td>
                <td>${verCol}</td>
                <td>${riskColHtml}</td>
                <td>${actionHtml}</td>
              </tr>
            `;
          })
          .join("");

  const groupedNote =
    rawTotal > grouped.length
      ? `${grouped.length} dependencias agrupadas (${rawTotal} apariciones con igual versión). `
      : `${grouped.length} dependencias analizadas. `;

  panel.innerHTML = `
    <div class="panel-toolbar">
      <p class="panel-summary">${groupedNote}Seleccioná varias librerías compañeras para probarlas juntas en 1 solo worktree.</p>
      <label class="check-inline">
        <input type="checkbox" id="chkOutdatedDeps" ${state.onlyOutdatedDeps ? "checked" : ""} />
        <span>Solo desactualizadas o con CVE</span>
      </label>
    </div>
    ${renderBatchBarHtml(proj.name)}
    <div class="table-frame">
      <table class="data-table">
        <thead>
          <tr>
            <th scope="col" class="col-check" aria-label="Selección lote"></th>
            <th scope="col">Dependencia</th>
            <th scope="col">Ecosistema</th>
            <th scope="col">Fijada / Última</th>
            <th scope="col">Riesgo</th>
            <th scope="col">Acción</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;

  wireBatchBar(panel, proj.name);

  const chk = $("chkOutdatedDeps");
  if (chk) {
    chk.addEventListener("change", () => {
      state.onlyOutdatedDeps = chk.checked;
      renderProjectDetail();
    });
  }

  panel.querySelectorAll("[data-target-dep]").forEach((sel) => {
    sel.addEventListener("change", () => {
      const grp = filtered[Number(sel.dataset.targetDep)];
      if (!grp) return;
      const chosen = sel.value;
      state.targetVersionOverrides.set(depTargetKey(proj.name, grp), chosen);
      const batchKey = `dep::${grp.ecosystem}::${grp.name.toLowerCase()}::${grp.current_version}`;
      if (state.selectedBatch.has(batchKey)) {
        state.selectedBatch.set(batchKey, buildDepPayloadsForGroup(proj.name, grp, chosen));
      }
    });
  });

  panel.querySelectorAll("[data-batch-dep]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const grp = filtered[Number(cb.dataset.batchDep)];
      if (!grp) return;
      const batchKey = `dep::${grp.ecosystem}::${grp.name.toLowerCase()}::${grp.current_version}`;
      if (cb.checked) {
        state.selectedBatch.set(batchKey, buildDepPayloadsForGroup(proj.name, grp));
      } else {
        state.selectedBatch.delete(batchKey);
      }
      renderProjectDetail();
    });
  });

  panel.querySelectorAll("[data-changelog-dep]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const grp = filtered[Number(btn.dataset.changelogDep)];
      if (!grp) return;
      openChangelogDrawer(grp.ecosystem, grp.name, grp.current_version, chosenDepTarget(proj.name, grp));
    });
  });

  panel.querySelectorAll("[data-pin-dep]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = filtered[Number(btn.dataset.pinDep)];
      if (!grp) return;
      const isPinned = Boolean(grp.pinned || grp.status === "pinned");
      const sub = grp.occurrences.length === 1 ? grp.subproject || null : null;
      await handlePinToggle(
        proj.name,
        sub,
        "dep",
        grp.name,
        isPinned,
        `Fijado en ${grp.current_version} por compatibilidad`
      );
    });
  });

  panel.querySelectorAll("[data-update-dep]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = filtered[Number(btn.dataset.updateDep)];
      if (!grp) return;
      for (const payload of buildDepPayloadsForGroup(proj.name, grp)) {
        await triggerUpdateJob(payload);
      }
    });
  });
}

function _findUpdatableParentDep(proj, vuln) {
  if (!vuln || !vuln.parent_package) return null;
  const want = String(vuln.parent_package).toLowerCase().replace(/_/g, "-");
  const lockDir = vuln.manifest_file ? String(vuln.manifest_file).split("/").slice(0, -1).join("/") : "";
  const candidates = (proj.dependencies || []).filter((d) => {
    if (d.name.toLowerCase().replace(/_/g, "-") !== want) return false;
    if ((d.subproject || null) !== (vuln.subproject || null)) return false;
    return (
      d.status === "outdated" &&
      Boolean(d.latest_version) &&
      !d.pinned &&
      !d.peer_blocked &&
      isAutoBumpEcosystem(d.ecosystem)
    );
  });
  if (candidates.length === 0) return null;
  return (
    candidates.find((d) => String(d.manifest_file || "").split("/").slice(0, -1).join("/") === lockDir) ||
    candidates[0]
  );
}

async function openVexAddModal(proj, vuln) {
  const { pkg } = _parseVulnPkgAndVersion(vuln);
  const compDefault = pkg || vuln.affected_component || "";
  const scope = vuln.subproject || proj.name;
  const res = await openModal({
    kicker: "SUPRESIÓN VEX · .HAWKEYE.YML",
    title: `Silenciar ${vuln.id} en ${scope}`,
    body: "Registra una excepción documentada (VEX) en `.hawkeye.yml` bajo `security.ignore_cves`. Al vencer la fecha, la vulnerabilidad volverá a alertarse automáticamente.",
    note: compDefault ? `Componente afectado: ${compDefault}` : "",
    fields: [
      {
        name: "reason",
        label: "Justificación técnica (VEX)",
        value: "",
        placeholder: "Ej.: Función vulnerable no invocada por este servicio",
        required: true,
      },
      {
        name: "expires",
        label: "Fecha de revisión / vencimiento (YYYY-MM-DD)",
        value: _defaultVexExpiryIso(90),
        placeholder: "YYYY-MM-DD",
        pattern: /^\d{4}-\d{2}-\d{2}$/,
        hint: "Recomendado: 30 a 90 días para re-evaluar si salió un parche.",
      },
    ],
    confirmLabel: "Guardar regla VEX",
  });
  if (!res || !res.reason) return;
  const resp = await fetch(`/api/projects/${encodeURIComponent(proj.name)}/vex`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      subproject: vuln.subproject || null,
      cve_id: vuln.id,
      component: compDefault || null,
      reason: res.reason.trim(),
      expires: (res.expires || "").trim() || null,
    }),
  });
  if (resp.ok) {
    const data = await resp.json();
    if (data.project) {
      const idx = state.projects.findIndex((p) => p.name === data.project.name);
      if (idx >= 0) state.projects[idx] = data.project;
      recomputeSummaryFromProjects();
      renderAll();
    }
    showToast(`Regla VEX guardada para ${vuln.id} en .hawkeye.yml.`, "success");
  } else {
    const err = await resp.json().catch(() => ({ detail: "No se pudo guardar la regla VEX" }));
    showToast(err.detail || "Error guardando regla VEX", "error", 9000);
  }
}

function renderProjectVulnsPanel(proj, vulns) {
  const panel = $("tabPanelVulns");
  const transCount = vulns.filter((v) => v.is_transitive).length;
  const directCount = vulns.length - transCount;
  const scannedTrans = proj.transitive_packages_scanned || 0;
  const vexRules = (proj.vex_rules || []).filter(
    (r) => state.selectedSubproject === "ALL" || r.subproject === state.selectedSubproject
  );
  const vexUrgent = vexRules.filter(
    (r) => r.is_expired || (r.days_left !== null && r.days_left !== undefined && r.days_left <= 14)
  ).length;

  const vexSectionHtml =
    vexRules.length > 0
      ? `<details class="drift-box" style="margin-top:18px;" ${vexUrgent > 0 ? "open" : ""}>
           <summary>
             <span>Supresiones VEX registradas (${vexRules.length}${vexUrgent > 0 ? ` · ${vexUrgent} por vencer/vencidas` : ""})</span>
           </summary>
           <div class="table-frame" style="margin-top:10px;">
             <table class="data-table">
               <thead>
                 <tr>
                   <th scope="col">CVE / Advisory</th>
                   <th scope="col">Componente</th>
                   <th scope="col">Justificación</th>
                   <th scope="col">Vencimiento</th>
                   <th scope="col">Acción</th>
                 </tr>
               </thead>
               <tbody>
                 ${vexRules
                   .map((r, idx) => {
                     const expBadge = r.is_expired
                       ? `<span class="pill pill-vuln">Vencido (${escapeHtml(r.expires || "")})</span>`
                       : r.days_left !== null && r.days_left !== undefined && r.days_left <= 14
                         ? `<span class="pill pill-vuln">Vence en ${r.days_left}d (${escapeHtml(r.expires || "")})</span>`
                         : r.expires
                           ? `<span class="ver-mono">${escapeHtml(r.expires)}</span>`
                           : `<span class="muted-line">Sin vencimiento</span>`;
                     return `
                       <tr>
                         <td><button type="button" class="btn-link-muted" data-cve="${escapeHtml(r.id)}">${escapeHtml(r.id)}</button></td>
                         <td><span class="ver-mono">${escapeHtml(r.component || "Todos")}</span>${r.subproject ? `<span class="source-meta">${escapeHtml(r.subproject)}</span>` : ""}</td>
                         <td>${escapeHtml(r.reason)}</td>
                         <td>${expBadge}</td>
                         <td><button type="button" class="btn-link-danger" data-vex-remove="${idx}">Quitar VEX</button></td>
                       </tr>
                     `;
                   })
                   .join("")}
               </tbody>
             </table>
           </div>
         </details>`
      : "";

  if (vulns.length === 0) {
    panel.innerHTML = `<p class="muted-line">Sin vulnerabilidades abiertas (${scannedTrans} dependencias transitivas analizadas en lockfiles${
      proj.suppressed_vuln_count ? ` · ${proj.suppressed_vuln_count} silenciadas por VEX` : ""
    }).</p>${vexSectionHtml}`;
    wireVexRemoveButtons(panel, proj, vexRules);
    return;
  }

  const shown = vulns.filter((v) => {
    if (state.vulnScopeFilter === "direct") return !v.is_transitive;
    if (state.vulnScopeFilter === "transitive") return Boolean(v.is_transitive);
    return true;
  });
  const groupedShown = groupVulnerabilitiesByComponent(shown);

  const filterHtml =
    transCount > 0
      ? `<div class="filter-strip" style="margin-bottom:12px;">
           <button type="button" class="filter-chip ${state.vulnScopeFilter === "all" ? "is-active" : ""}" data-vscope="all">Todas (${vulns.length})</button>
           <button type="button" class="filter-chip ${state.vulnScopeFilter === "direct" ? "is-active" : ""}" data-vscope="direct">Directas (${directCount})</button>
           <button type="button" class="filter-chip ${state.vulnScopeFilter === "transitive" ? "is-active" : ""}" data-vscope="transitive">Transitivas (${transCount})</button>
         </div>`
      : "";

  panel.innerHTML = `
    <div class="panel-toolbar">
      <p class="panel-summary">${
        scannedTrans > 0
          ? `Incluye ${scannedTrans} paquetes transitivos analizados desde lockfiles. `
          : ""
      }${
        groupedShown.length < shown.length
          ? `Agrupadas ${shown.length} vulnerabilidades en ${groupedShown.length} componentes (apuntando a la versión más alta que resuelve todas). `
          : ""
      }Seleccioná cualquier identificador para leer el registro oficial desde CVE.org y NVD.</p>
    </div>
    ${filterHtml}
    <div class="cve-list-cards">
      ${groupedShown
        .map((grp, gIdx) => {
          const isMulti = grp.vulns.length > 1;
          const firstV = grp.vulns[0];
          const targetFix = grp.highestFixedVersion;
          const parentDep = grp.is_transitive ? _findUpdatableParentDep(proj, grp) : null;
          const canPatchTransitive = Boolean(
            grp.is_transitive &&
              targetFix &&
              grp.manifest_file &&
              PATCHABLE_TRANSITIVE_LOCKFILES.has(_lockfileBasename(grp.manifest_file))
          );
          const patchBtnLbl = isMulti
            ? `Parchear todas → ${escapeHtml(targetFix)}`
            : `Parchear → ${escapeHtml(targetFix)}`;

          let actionsCol = "";
          if (parentDep) {
            actionsCol = `<div class="action-cell" style="align-items:flex-end;">
                 <button type="button" class="btn-primary" data-bump-parent="${gIdx}" title="Actualiza la dependencia directa padre para mantener pares acoplados sincronizados sin usar overrides">
                   Actualizar padre (${escapeHtml(parentDep.name)} → ${escapeHtml(parentDep.latest_version)})
                 </button>
                 <div class="action-links">
                   ${canPatchTransitive ? `<button type="button" class="btn-link-muted" data-patch-transitive="${gIdx}" title="Fuerza solo la transitiva en lockfile / overrides">Solo transitiva (→ ${escapeHtml(targetFix)})</button>` : ""}
                   ${!isMulti ? `<button type="button" class="btn-link-muted" data-cve="${escapeHtml(firstV.id)}">Leer CVE oficial</button><button type="button" class="btn-link-muted" data-vex-add="${gIdx}:0">Silenciar (VEX)</button>` : ""}
                 </div>
               </div>`;
          } else if (canPatchTransitive) {
            actionsCol = `<div class="action-cell" style="align-items:flex-end;">
                 <button type="button" class="btn-primary" data-patch-transitive="${gIdx}">
                   ${patchBtnLbl}
                 </button>
                 ${
                   !isMulti
                     ? `<div class="action-links">
                          <button type="button" class="btn-link-muted" data-cve="${escapeHtml(firstV.id)}">Leer CVE oficial</button>
                          <button type="button" class="btn-link-muted" data-vex-add="${gIdx}:0">Silenciar (VEX)</button>
                        </div>`
                     : ""
                 }
               </div>`;
          } else {
            actionsCol = `<div class="action-cell" style="align-items:flex-end;">
                 <button type="button" class="btn-primary" data-cve="${escapeHtml(firstV.id)}">
                   ${isMulti ? `Leer ${escapeHtml(firstV.id)}` : "Leer CVE oficial"}
                 </button>
                 ${
                   !isMulti
                     ? `<div class="action-links">
                          <button type="button" class="btn-link-muted" data-vex-add="${gIdx}:0">Silenciar (VEX)</button>
                        </div>`
                     : ""
                 }
               </div>`;
          }

          if (!isMulti) {
            return `
            <article class="cve-entry">
              <div class="cve-entry-main">
                <div class="cve-entry-head">
                  <span class="pill pill-vuln">${escapeHtml(firstV.id)}</span>
                  <span class="tag-mono">${escapeHtml(firstV.severity)}${firstV.cvss_score ? ` · CVSS ${firstV.cvss_score}` : ""}</span>
                  <span class="tag-mono">${grp.component_type === "docker" ? "Docker" : grp.is_transitive ? "Transitiva (lockfile)" : "Directa"}</span>
                </div>
                <p class="cve-entry-summary">${escapeHtml(firstV.summary || "Vulnerabilidad reportada; abrí el detalle oficial para leer el boletín completo.")}</p>
                <div class="cve-entry-meta">
                  <span>Componente: <strong>${escapeHtml(grp.affected_component)}</strong></span>
                  ${grp.parent_package ? `<span>Dependencia de: <strong>${escapeHtml(grp.parent_package)}</strong></span>` : ""}
                  ${targetFix ? `<span>Corregido en: <strong>${escapeHtml(targetFix)}</strong></span>` : ""}
                  ${grp.manifest_file ? `<span>Archivo: ${escapeHtml(grp.manifest_file)}</span>` : ""}
                  ${grp.subproject ? `<span>Subproyecto: ${escapeHtml(grp.subproject)}</span>` : ""}
                </div>
              </div>
              ${actionsCol}
            </article>`;
          }

          const cveRowsHtml = grp.vulns
            .map(
              (v, vIdx) => `
              <li class="cve-group-row">
                <div class="cve-group-row-main">
                  <div class="cve-group-row-head">
                    <button type="button" class="pill-vuln-btn" data-cve="${escapeHtml(v.id)}">${escapeHtml(v.id)}</button>
                    <span class="tag-mono">${escapeHtml(v.severity)}${v.cvss_score ? ` · CVSS ${v.cvss_score}` : ""}</span>
                    ${v.fixed_version ? `<span class="tag-mono">fijo en ${escapeHtml(v.fixed_version)}</span>` : ""}
                  </div>
                  <p class="cve-group-row-desc">${escapeHtml(v.summary || "Abrí el identificador para leer el boletín oficial.")}</p>
                </div>
                <button type="button" class="btn-link-muted" data-vex-add="${gIdx}:${vIdx}">Silenciar (VEX)</button>
              </li>
            `
            )
            .join("");

          return `
          <article class="cve-entry">
            <div class="cve-entry-main">
              <div class="cve-entry-head">
                <strong>${escapeHtml(grp.affected_component)}</strong>
                <span class="pill pill-vuln">${grp.vulns.length} CVEs</span>
                <span class="tag-mono">Máx: ${escapeHtml(grp.topSeverity)}${grp.maxCvss ? ` · CVSS ${grp.maxCvss}` : ""}</span>
                <span class="tag-mono">${grp.component_type === "docker" ? "Docker" : grp.is_transitive ? "Transitiva (lockfile)" : "Directa"}</span>
              </div>
              <div class="cve-entry-meta">
                ${targetFix ? `<span>Versión que resuelve todas: <strong>${escapeHtml(targetFix)}</strong></span>` : ""}
                ${grp.parent_package ? `<span>Dependencia de: <strong>${escapeHtml(grp.parent_package)}</strong></span>` : ""}
                ${grp.manifest_file ? `<span>Archivo: ${escapeHtml(grp.manifest_file)}</span>` : ""}
                ${grp.subproject ? `<span>Subproyecto: ${escapeHtml(grp.subproject)}</span>` : ""}
              </div>
              <ul class="cve-group-list">${cveRowsHtml}</ul>
            </div>
            ${actionsCol}
          </article>
        `;
        })
        .join("")}
    </div>
    ${vexSectionHtml}
  `;

  panel.querySelectorAll("[data-vscope]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.vulnScopeFilter = btn.dataset.vscope;
      renderProjectDetail();
    });
  });

  panel.querySelectorAll("[data-bump-parent]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = groupedShown[Number(btn.dataset.bumpParent)];
      const parentDep = grp ? _findUpdatableParentDep(proj, grp) : null;
      if (!parentDep) return;
      btn.disabled = true;
      await triggerUpdateJob({
        kind: "update_dep",
        project: proj.name,
        subproject: parentDep.subproject || null,
        component: parentDep.name,
        ecosystem: parentDep.ecosystem,
        source_file: parentDep.manifest_file,
        extra_source_files: [],
        from_version: parentDep.current_version,
        to_version: parentDep.latest_version,
      });
      btn.disabled = false;
    });
  });

  panel.querySelectorAll("[data-patch-transitive]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const grp = groupedShown[Number(btn.dataset.patchTransitive)];
      if (!grp || !grp.highestFixedVersion) return;
      const eco = grp.ecosystem || _inferEcosystemFromLockfile(grp.manifest_file);
      btn.disabled = true;
      await triggerUpdateJob({
        kind: "update_transitive",
        project: proj.name,
        subproject: grp.subproject || null,
        component: grp.package_name || grp.affected_component,
        ecosystem: eco,
        source_file: grp.manifest_file,
        from_version: grp.installed_version || "actual",
        to_version: grp.highestFixedVersion,
      });
      btn.disabled = false;
    });
  });

  panel.querySelectorAll("[data-vex-add]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const [gStr, vStr] = String(btn.dataset.vexAdd || "").split(":");
      const grp = groupedShown[Number(gStr)];
      const v = grp && grp.vulns[Number(vStr || 0)];
      if (v) openVexAddModal(proj, v);
    });
  });

  wireVexRemoveButtons(panel, proj, vexRules);
}

function wireVexRemoveButtons(panel, proj, vexRules) {
  panel.querySelectorAll("[data-vex-remove]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const rule = vexRules[Number(btn.dataset.vexRemove)];
      if (!rule) return;
      const ok = await uiConfirm({
        kicker: "QUITAR SUPRESIÓN VEX",
        title: `Reactivar alertas de ${rule.id}`,
        body: "Se eliminará esta regla de `security.ignore_cves` en `.hawkeye.yml` y se re-escaneará el proyecto.",
        note: rule.reason || "",
        confirmLabel: "Quitar regla VEX",
        danger: true,
      });
      if (!ok) return;
      btn.disabled = true;
      const qs = new URLSearchParams();
      if (rule.subproject) qs.set("subproject", rule.subproject);
      if (rule.component) qs.set("component", rule.component);
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      const resp = await fetch(
        `/api/projects/${encodeURIComponent(proj.name)}/vex/${encodeURIComponent(rule.id)}${suffix}`,
        { method: "DELETE" }
      );
      if (resp.ok) {
        const data = await resp.json();
        if (data.project) {
          const idx = state.projects.findIndex((p) => p.name === data.project.name);
          if (idx >= 0) state.projects[idx] = data.project;
          recomputeSummaryFromProjects();
          renderAll();
        }
        showToast(`Regla VEX eliminada para ${rule.id}.`, "info");
      } else {
        const err = await resp.json().catch(() => ({ detail: "Error quitando regla VEX" }));
        showToast(err.detail || "No se pudo quitar la regla VEX", "error", 9000);
        btn.disabled = false;
      }
    });
  });
}

function _deployStatusKey(project, subproject) {
  return `${project}::${subproject || "__ROOT__"}`;
}

async function fetchDeployStatus(project, subproject) {
  const key = _deployStatusKey(project, subproject);
  state.deployStatusByKey[key] = { _loading: true };
  if (state.selectedProject === project) renderProjectDetail();
  try {
    const qs = subproject ? `?subproject=${encodeURIComponent(subproject)}` : "";
    const resp = await fetch(`/api/projects/${encodeURIComponent(project)}/deploy-status${qs}`);
    if (resp.ok) {
      state.deployStatusByKey[key] = await resp.json();
    } else {
      const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
      state.deployStatusByKey[key] = { _error: err.detail || "No se pudo consultar el servidor" };
    }
  } catch (err) {
    state.deployStatusByKey[key] = { _error: String(err) };
  }
  if (state.selectedProject === project) renderProjectDetail();
}

async function triggerRollbackFlow({ project, subproject, contract, ref, dryRun = false }) {
  const scope = subproject || project;
  const target = (contract.deploy && contract.deploy.target) || contract.deploy.method;
  let confirmTarget = "";
  if (!dryRun) {
    const res = await openModal({
      kicker: "ROLLBACK EN PRODUCCIÓN",
      title: `Revertir ${scope} a ${ref}`,
      body: `Ejecutará rollback en ${target}${contract.deploy.remote_dir ? ` (${contract.deploy.remote_dir})` : ""} hacia ${ref} y validará los post-checks HTTP.`,
      note: "Esta acción modifica el entorno desplegado. Si la imagen anterior sigue cargada en el servidor, se reutiliza sin re-transferir.",
      fields: [
        {
          name: "confirm",
          label: `Escribí exactamente "${target}" para confirmar`,
          value: "",
          placeholder: target,
          required: true,
          mustMatch: target,
        },
      ],
      confirmLabel: `Ejecutar rollback a ${ref}`,
      confirmArchery: "deploy",
      danger: true,
    });
    if (!res) return;
    confirmTarget = res.confirm;
  }
  const resp = await fetch(`/api/projects/${encodeURIComponent(project)}/rollback`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      subproject: subproject || null,
      confirm_target: confirmTarget,
      ref,
      dry_run: dryRun,
    }),
  });
  if (resp.ok) {
    const job = await resp.json();
    upsertJob(job);
    openJobDrawer(job.id);
    showToast(`${dryRun ? "Simulación de rollback" : "Rollback"} a ${ref} en cola para ${scope}.`);
  } else {
    const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
    showToast(`No se pudo iniciar rollback: ${err.detail}`, "error", 9000);
  }
}

function renderProdStatusBoxHtml(projName, subproject, contract, idx) {
  if (!isDeployableContract(contract) || contract.deploy.method === "github_release") return "";
  const target = contract.deploy.target || contract.deploy.method;
  const key = _deployStatusKey(projName, subproject);
  const st = state.deployStatusByKey[key];

  let bodyHtml = `<p class="source-meta" style="margin-top:6px;">Consulta en modo solo lectura vía SSH qué commit/tag y contenedores corren hoy en <strong>${escapeHtml(target)}</strong>, y habilita rollback rápido.</p>`;
  if (st && st._loading) {
    bodyHtml = `<p class="source-meta" style="margin-top:6px;">Consultando ${escapeHtml(target)} vía SSH (solo lectura)…</p>`;
  } else if (st && st._error) {
    bodyHtml = `<p class="source-meta" style="margin-top:6px;">Error consultando servidor: ${escapeHtml(st._error)}</p>`;
  } else if (st) {
    const syncPill = !st.reachable
      ? `<span class="pill pill-vuln">Sin conexión SSH</span>`
      : st.in_sync === true
        ? `<span class="pill pill-ok">Sincronizado con main</span>`
        : st.in_sync === false
          ? `<span class="pill pill-brand">${
              st.commits_behind ? `${st.commits_behind} commit(s) detrás de main` : "Desfasado vs main"
            }</span>`
          : `<span class="pill pill-ok">Conectado</span>`;

    const runningRef =
      st.remote_tag || st.remote_commit || (st.reachable ? "Sin datos git/env" : "Inaccesible");
    const localRef =
      st.method === "ssh_docker_load"
        ? st.latest_tag || st.local_commit || "—"
        : st.local_commit
          ? `${st.local_commit}${st.local_subject ? ` · ${st.local_subject.slice(0, 48)}` : ""}`
          : "—";

    const containers = Array.isArray(st.containers) ? st.containers : [];
    const runningConts = containers.filter((x) => /running|up/i.test(x.state || x.status || "")).length;
    const containersVal =
      containers.length > 0
        ? `${runningConts}/${containers.length} activos`
        : st.reachable
          ? "Sin contenedores detectados"
          : "—";

    const containersFold =
      containers.length > 0
        ? `<details class="cve-fold" style="margin:10px 0 0;">
             <summary>Ver contenedores en ${escapeHtml(target)} (${containers.length})</summary>
             <div class="cve-fold-body">
               <ul class="pr-check-list">
                 ${containers
                   .map(
                     (ct) => `
                     <li class="pr-check-row">
                       <span class="ver-mono">${escapeHtml(ct.name)} · ${escapeHtml(ct.image)}</span>
                       <span class="pill ${/unhealthy|exit|dead/i.test(ct.status || ct.state || "") ? "pill-vuln" : "pill-ok"}">${escapeHtml(ct.status || ct.state)}</span>
                     </li>
                   `
                   )
                   .join("")}
               </ul>
             </div>
           </details>`
        : "";

    const cands = Array.isArray(st.rollback_candidates) ? st.rollback_candidates : [];
    const rollbackHtml =
      cands.length > 0
        ? `<div class="prod-rollback-bar">
             <span class="mono-heading" style="margin:0;">Rollback rápido</span>
             <select class="settings-select" data-rollback-select="${idx}" aria-label="Versión objetivo de rollback">
               ${cands
                 .map((c) => `<option value="${escapeHtml(c.ref)}">${escapeHtml(c.label)}</option>`)
                 .join("")}
             </select>
             <button type="button" class="btn-secondary" data-rollback-run="${idx}">Ejecutar rollback</button>
             <button type="button" class="btn-link-muted" data-rollback-dry="${idx}">Simular</button>
           </div>`
        : `<p class="source-meta" style="margin-top:8px;">Sin versiones anteriores registradas para rollback todavía.</p>`;

    bodyHtml = `
      <div class="stack-tags" style="margin-top:8px;">
        ${syncPill}
        ${st.ssh_error ? `<span class="source-meta" style="margin:0;">${escapeHtml(st.ssh_error)}</span>` : ""}
      </div>
      <dl class="prod-status-grid">
        <div><dt>En producción (${escapeHtml(target)})</dt><dd>${escapeHtml(runningRef)}${st.remote_env_image ? `<span class="source-meta">${escapeHtml(st.remote_env_image)}</span>` : ""}</dd></div>
        <div><dt>Último en local (main)</dt><dd>${escapeHtml(localRef)}</dd></div>
        <div><dt>Contenedores</dt><dd>${escapeHtml(containersVal)}</dd></div>
      </dl>
      ${containersFold}
      ${rollbackHtml}
    `;
  }

  return `
    <div class="prod-status-box">
      <div class="prod-status-head">
        <span class="mono-heading" style="margin:0;">Estado en producción · ${escapeHtml(target)}</span>
        <button type="button" class="btn-inline" data-check-prod="${idx}" ${st && st._loading ? "disabled" : ""}>
          ${st && st._loading ? "Consultando…" : st ? "Re-consultar servidor" : "Consultar servidor"}
        </button>
      </div>
      ${bodyHtml}
    </div>
  `;
}

function renderOpsPanel(proj, projJobs) {
  const panel = $("tabPanelOps");
  const allContracts = state.contractsByProject[proj.name] || [];
  const contracts =
    state.selectedSubproject === "ALL"
      ? allContracts
      : allContracts.filter((c) => c.subproject === state.selectedSubproject);

  const contractsHtml =
    contracts.length === 0
      ? `<p class="muted-line">Cargando contrato de pruebas…</p>`
      : contracts
          .map((entry, idx) => {
            const c = entry.contract;
            const errList = c.validation_errors || [];
            const valHtml =
              errList.length > 0
                ? `<div class="eol-meta" style="margin-bottom:8px;">
                     <span class="pill pill-vuln">Validación .hawkeye.yml (${errList.length})</span>
                     <span class="pin-reason">${escapeHtml(errList.join(" · "))}</span>
                   </div>`
                : "";
            const deployMeta =
              c.deploy && c.deploy.target
                ? `<span class="tag-mono">Deploy: ${escapeHtml(c.deploy.target)} (${escapeHtml(c.deploy.method || "manual")})</span>`
                : "";
            const groupsMeta =
              c.groups && c.groups.length > 0
                ? `<span class="tag-mono">${c.groups.length} ${c.groups.length === 1 ? "grupo atómico" : "grupos atómicos"}</span>`
                : "";
            const migsMeta =
              c.migrations && c.migrations.length > 0
                ? `<span class="tag-mono">${c.migrations.length} ${c.migrations.length === 1 ? "migración" : "migraciones"}</span>`
                : "";
            return `
              <article class="contract-box">
                <div class="contract-head">
                  <div>
                    <h3 class="contract-title">${escapeHtml(c.repo_name)}</h3>
                    <div class="stack-tags" style="margin-top:6px;">
                      <span class="tag-mono">Origen: ${escapeHtml(c.source)}${c.source === ".hawkeye.yml" ? ` (v${c.schema_version || 1})` : ""}</span>
                      ${deployMeta}
                      ${groupsMeta}
                      ${migsMeta}
                      ${c.heavy ? `<span class="tag-mono">Entorno pesado</span>` : ""}
                      ${c.skip_tests ? `<span class="tag-mono">Sin tests</span>` : ""}
                    </div>
                  </div>
                  <div class="contract-actions">
                    ${
                      !c.skip_tests
                        ? `<button type="button" class="btn-primary" data-run-test="${idx}">Correr tests ahora</button>`
                        : ""
                    }
                    ${
                      c.source !== ".hawkeye.yml"
                        ? `<button type="button" class="btn-secondary" data-save-contract="${idx}">Guardar .hawkeye.yml</button>`
                        : `<span class="pill pill-ok">.hawkeye.yml v${c.schema_version || 1} activo</span>`
                    }
                  </div>
                </div>
                ${valHtml}
                <p class="panel-summary">${escapeHtml(c.notes)}</p>
                ${
                  c.test_command
                    ? `<code class="cmd-line">test: ${escapeHtml(c.test_command)}</code>`
                    : ""
                }
                ${
                  c.docker_update_test_command
                    ? `<code class="cmd-line">docker_update_test: ${escapeHtml(c.docker_update_test_command)}</code>`
                    : ""
                }
                ${
                  isDeployableContract(c)
                    ? `<p class="source-meta" style="margin:8px 0 8px;">Despliegue configurado: <strong>${escapeHtml(c.deploy.target || c.deploy.method)}</strong> (${escapeHtml(c.deploy.method)}${c.deploy.remote_dir ? ` · ${escapeHtml(c.deploy.remote_dir)}` : ""}) — los despliegues nuevos se ejecutan desde <strong>Hilos en ejecución</strong>.</p>
                       ${renderProdStatusBoxHtml(proj.name, entry.subproject || null, c, idx)}`
                    : ""
                }
                <details class="cve-fold" style="margin-bottom:0;">
                  <summary>Ver contrato .hawkeye.yml</summary>
                  <div class="cve-fold-body">
                    <pre class="diff-pre">${escapeHtml(entry.yaml_preview)}</pre>
                  </div>
                </details>
              </article>
            `;
          })
          .join("");

  panel.innerHTML = `
    <div class="ops-grid">
      <div>
        <h3 class="mono-heading">Contrato de verificación (.hawkeye.yml)</h3>
        <div class="contract-list">${contractsHtml}</div>
      </div>
    </div>
  `;

  panel.querySelectorAll("[data-run-test]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const entry = contracts[Number(btn.dataset.runTest)];
      if (!entry) return;
      const resp = await fetch("/api/jobs/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project: proj.name, subproject: entry.subproject || null }),
      });
      if (resp.ok) {
        const job = await resp.json();
        upsertJob(job);
        openJobDrawer(job.id);
      }
    });
  });

  panel.querySelectorAll("[data-save-contract]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const entry = contracts[Number(btn.dataset.saveContract)];
      if (!entry) return;
      btn.disabled = true;
      const resp = await fetch(`/api/projects/${encodeURIComponent(proj.name)}/contract/init`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subproject: entry.subproject || null }),
      });
      if (resp.ok) {
        await loadProjectContracts(proj.name);
      } else {
        btn.disabled = false;
      }
    });
  });

  panel.querySelectorAll("[data-check-prod]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const entry = contracts[Number(btn.dataset.checkProd)];
      if (!entry) return;
      fetchDeployStatus(proj.name, entry.subproject || null);
    });
  });

  const wireRollbackBtn = (selector, dryRun) => {
    panel.querySelectorAll(selector).forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.getAttribute(selector.slice(1, -1)));
        const entry = contracts[idx];
        const sel = panel.querySelector(`[data-rollback-select="${idx}"]`);
        if (!entry || !sel || !sel.value) return;
        triggerRollbackFlow({
          project: proj.name,
          subproject: entry.subproject || null,
          contract: entry.contract,
          ref: sel.value,
          dryRun,
        });
      });
    });
  };
  wireRollbackBtn("[data-rollback-run]", false);
  wireRollbackBtn("[data-rollback-dry]", true);
}

async function triggerUpdateJob(payload) {
  const resp = await fetch("/api/jobs/update", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (resp.ok) {
    const job = await resp.json();
    upsertJob(job);
    openJobDrawer(job.id);
  }
}

/* ---------- Unified Slide-Over Drawer (Official CVE Reader + Live Job Console) ---------- */

function _rememberReturnJobBeforeOverlay() {
  if (state.drawerMode === "job" && state.currentJobId) {
    state.drawerReturnJobId = state.currentJobId;
  }
}

function showDrawerShell({ wide = false } = {}) {
  document.body.classList.add("drawer-open");
  $("cveBackdrop").classList.remove("is-hidden");
  const drawer = $("cveDrawer");
  drawer.classList.remove("is-hidden");
  drawer.classList.toggle("is-wide", Boolean(wide));
  const backBtn = $("btnDrawerBack");
  if (backBtn) {
    backBtn.classList.toggle("is-hidden", !(state.drawerReturnJobId && state.drawerMode !== "job"));
  }
}

function stopPrPolling() {
  if (state.prPollTimer) {
    clearInterval(state.prPollTimer);
    state.prPollTimer = null;
  }
}

function closeDrawer() {
  stopPrPolling();
  state.drawerMode = null;
  state.drawerReturnJobId = null;
  state.currentCveId = null;
  state.currentJobId = null;
  document.body.classList.remove("drawer-open");
  $("cveBackdrop").classList.add("is-hidden");
  const drawer = $("cveDrawer");
  drawer.classList.add("is-hidden");
  drawer.classList.remove("is-wide");
  const backBtn = $("btnDrawerBack");
  if (backBtn) backBtn.classList.add("is-hidden");
}

async function openOciOsDrawer(img, forceRefresh = false) {
  _rememberReturnJobBeforeOverlay();
  state.drawerMode = "oci_os";
  state.currentCveId = null;
  state.currentJobId = null;
  showDrawerShell({ wide: false });
  $("cveDrawerTitle").classList.add("drawer-title-ink");
  $("cveDrawerTitle").textContent = `${img.image}:${img.current_tag}`;
  $("cveAuthority").textContent = "ESCÁNER OCI NATIVO · INSPECCIONANDO CAPAS OS…";
  $("cveDrawerBody").innerHTML = `<p class="muted-line">Descargando manifiesto OCI y extrayendo base de paquetes del sistema operativo (apk / dpkg / rpmdb)…</p>`;

  try {
    const qs = new URLSearchParams({
      image: img.image,
      tag: img.current_tag,
      registry: img.registry || "docker.io",
      namespace: img.namespace || "library",
      repository: img.repository,
      refresh: String(Boolean(forceRefresh)),
    });
    const resp = await fetch(`/api/oci-scan?${qs.toString()}`);
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    const rep = await resp.json();
    if (state.drawerMode === "oci_os") renderOciOsDrawer(img, rep);
  } catch (err) {
    $("cveAuthority").textContent = "ERROR DE ESCANEO OCI";
    $("cveDrawerBody").innerHTML = `<p class="muted-line">No se pudieron inspeccionar las capas OS: ${escapeHtml(err.message)}</p>`;
  }
}

function renderOciOsDrawer(img, rep, onlyFixable = false) {
  $("cveAuthority").textContent = `ESCÁNER OCI NATIVO · ${(rep.os_ecosystem || rep.os_pretty || "CAPAS OS").toUpperCase()}`;

  const noteHtml = rep.note
    ? `<p class="panel-summary" style="margin-bottom:14px;">${escapeHtml(rep.note)}</p>`
    : "";

  const allVulns = rep.vulnerabilities || [];
  const fixableCount = allVulns.filter((v) => Boolean(v.fixed_version)).length;
  const shownVulns = onlyFixable ? allVulns.filter((v) => Boolean(v.fixed_version)) : allVulns;

  const filterHtml =
    allVulns.length > 0 && fixableCount > 0 && fixableCount < allVulns.length
      ? `<div class="filter-strip" style="margin-bottom:12px;">
           <button type="button" class="filter-chip ${!onlyFixable ? "is-active" : ""}" id="btnOciAll">Todos (${allVulns.length})</button>
           <button type="button" class="filter-chip ${onlyFixable ? "is-active" : ""}" id="btnOciFix">Con parche (${fixableCount})</button>
         </div>`
      : "";

  const vulnsHtml =
    shownVulns.length > 0
      ? `<div class="cve-list-cards" style="margin-bottom:18px;">
           ${shownVulns
             .slice(0, 60)
             .map(
               (v) => `
               <article class="cve-entry">
                 <div class="cve-entry-main">
                   <div class="cve-entry-head">
                     <span class="pill pill-vuln">${escapeHtml(v.id)}</span>
                     <span class="tag-mono">${escapeHtml(v.severity)}${v.cvss_score ? ` · CVSS ${v.cvss_score}` : ""}</span>
                   </div>
                   <p class="cve-entry-summary">${escapeHtml(v.summary || "Vulnerabilidad en paquete del sistema operativo del contenedor.")}</p>
                   <div class="cve-entry-meta">
                     <span>Paquete OS: <strong>${escapeHtml(v.affected_component)}</strong></span>
                     ${v.fixed_version ? `<span>Corregido en: <strong>${escapeHtml(v.fixed_version)}</strong></span>` : ""}
                   </div>
                 </div>
                 <button type="button" class="btn-primary" data-cve="${escapeHtml(v.id)}">Leer CVE oficial</button>
               </article>
             `
             )
             .join("")}
           ${shownVulns.length > 60 ? `<p class="muted-line">Mostrando los primeros 60 de ${shownVulns.length} CVEs ordenados por severidad.</p>` : ""}
         </div>`
      : `<p class="muted-line" style="margin-bottom:16px;">Sin CVEs OS reportados por ${escapeHtml(rep.os_ecosystem || "OSV")} para este filtro.</p>`;

  const pkgsFold =
    rep.packages && rep.packages.length > 0
      ? `<details class="cve-fold">
           <summary>Paquetes del sistema operativo extraídos (${rep.packages_count})</summary>
           <div class="cve-fold-body">
             <div class="stack-tags">
               ${rep.packages
                 .map((p) => `<span class="tag-mono">${escapeHtml(p.name)}@${escapeHtml(p.version)}</span>`)
                 .join("")}
             </div>
           </div>
         </details>`
      : "";

  const shortDigest = rep.digest && rep.digest.length > 26 ? `${rep.digest.slice(0, 26)}…` : rep.digest || "—";
  const eolMetaHtml =
    img.eol_date || img.is_eol
      ? `<div style="grid-column: 1 / -1;"><dt>Fin de soporte (EOL)</dt><dd>${
          img.is_lts ? "LTS · " : ""
        }${escapeHtml(img.eol_date || "—")}${
          img.is_eol
            ? " (vencido)"
            : img.eol_days_left !== null && img.eol_days_left !== undefined
              ? ` · quedan ${img.eol_days_left} días`
              : ""
        }${
          img.eol_url
            ? ` · <a class="ext-link" href="${escapeHtml(safeExternalUrl(img.eol_url))}" target="_blank" rel="noopener noreferrer">endoflife.date</a>`
            : ""
        }</dd></div>`
      : "";

  $("cveDrawerBody").innerHTML = `
    <dl class="cve-meta-grid" style="margin-top:0;">
      <div><dt>Sistema operativo</dt><dd>${escapeHtml(rep.os_pretty || "No detectado")}</dd></div>
      <div><dt>Feed OSV</dt><dd>${escapeHtml(rep.os_ecosystem || "—")}</dd></div>
      <div><dt>Capas inspeccionadas</dt><dd>${rep.layers_scanned} / ${rep.layers_total}</dd></div>
      <div><dt>Paquetes OS / CVEs</dt><dd>${rep.packages_count} pkgs · ${allVulns.length} CVEs</dd></div>
      <div style="grid-column: 1 / -1;"><dt>Digest OCI (caché inmutable)</dt><dd>${escapeHtml(shortDigest)}${rep.cached ? " · caché" : ""}</dd></div>
      ${eolMetaHtml}
    </dl>
    ${noteHtml}
    <h3 class="mono-heading">Vulnerabilidades en capas del contenedor</h3>
    ${filterHtml}
    ${vulnsHtml}
    ${pkgsFold}
    <div class="drawer-actions">
      <button type="button" class="btn-secondary" id="btnRefreshOci">Re-escanear capas OS</button>
    </div>
  `;

  const btnAll = $("btnOciAll");
  if (btnAll) btnAll.addEventListener("click", () => renderOciOsDrawer(img, rep, false));
  const btnFix = $("btnOciFix");
  if (btnFix) btnFix.addEventListener("click", () => renderOciOsDrawer(img, rep, true));

  const btnRef = $("btnRefreshOci");
  if (btnRef) {
    btnRef.addEventListener("click", () => openOciOsDrawer(img, true));
  }
}

async function openChangelogDrawer(ecosystem, name, fromVersion, toVersion) {
  _rememberReturnJobBeforeOverlay();
  state.drawerMode = "changelog";
  state.currentCveId = null;
  state.currentJobId = null;
  showDrawerShell({ wide: false });
  $("cveDrawerTitle").classList.add("drawer-title-ink");
  $("cveDrawerTitle").textContent = `${name} (${fromVersion} → ${toVersion})`;
  $("cveAuthority").textContent = `RELEASE NOTES · ${ecosystem.toUpperCase()}`;
  $("cveDrawerBody").innerHTML = `<p class="muted-line">Consultando notas de release oficiales en GitHub…</p>`;

  try {
    const qs = new URLSearchParams({
      ecosystem,
      name,
      from_version: fromVersion,
      to_version: toVersion,
    });
    const resp = await fetch(`/api/changelog?${qs.toString()}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const rep = await resp.json();
    if (state.drawerMode === "changelog") renderChangelogDrawer(rep);
  } catch (err) {
    $("cveDrawerBody").innerHTML = `<p class="muted-line">No se pudo cargar el changelog: ${escapeHtml(err.message)}</p>`;
  }
}

function renderChangelogDrawer(rep) {
  $("cveAuthority").textContent = rep.github_repo
    ? `RELEASE NOTES · GITHUB.COM/${rep.github_repo.toUpperCase()}`
    : `RELEASE NOTES · ${rep.ecosystem.toUpperCase()}`;

  const breakingBanner = rep.has_breaking
    ? `<div class="kev-banner">
         <strong>Posibles Breaking Changes detectados</strong>
         Al menos uno de los releases intermedios menciona cambios incompatibles o pasos de migración.
       </div>`
    : "";

  const noteHtml = rep.note ? `<p class="panel-summary" style="margin-bottom:14px;">${escapeHtml(rep.note)}</p>` : "";

  const releasesHtml =
    rep.releases && rep.releases.length > 0
      ? rep.releases
          .map(
            (r, idx) => `
            <details class="cve-fold" ${idx === 0 ? "open" : ""}>
              <summary>
                ${escapeHtml(r.tag)}${r.published_at ? ` · ${formatDay(r.published_at)}` : ""}${
                  r.has_breaking ? " · BREAKING" : ""
                }
              </summary>
              <div class="cve-fold-body">
                <pre class="release-body">${escapeHtml(r.body || "Release sin cuerpo de notas.")}</pre>
                ${
                  r.url
                    ? `<div style="margin-top:10px;"><a class="ext-link" href="${escapeHtml(safeExternalUrl(r.url))}" target="_blank" rel="noopener noreferrer">Abrir release en GitHub</a></div>`
                    : ""
                }
              </div>
            </details>
          `
          )
          .join("")
      : `<p class="muted-line">Sin notas de release disponibles en GitHub para este rango.</p>`;

  const links = [
    rep.compare_url
      ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(rep.compare_url))}" target="_blank" rel="noopener noreferrer">Comparar diff en GitHub</a>`
      : "",
    rep.releases_url
      ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(rep.releases_url))}" target="_blank" rel="noopener noreferrer">Ver todos los releases</a>`
      : "",
  ]
    .filter(Boolean)
    .join("");

  $("cveDrawerBody").innerHTML = `
    ${breakingBanner}
    ${noteHtml}
    ${releasesHtml}
    ${links ? `<div class="drawer-actions">${links}</div>` : ""}
  `;
}

async function openCveDrawer(cveId, forceRefresh = false) {
  _rememberReturnJobBeforeOverlay();
  state.drawerMode = "cve";
  state.currentCveId = cveId;
  state.currentJobId = null;
  showDrawerShell({ wide: false });
  $("cveDrawerTitle").classList.remove("drawer-title-ink");
  $("cveDrawerTitle").textContent = cveId;
  $("cveAuthority").textContent = "EXTRAYENDO REGISTRO OFICIAL…";
  $("cveDrawerBody").innerHTML = `<p class="muted-line">Consultando CVE.org y NVD para ${escapeHtml(cveId)}…</p>`;

  try {
    const url = `/api/cve/${encodeURIComponent(cveId)}${forceRefresh ? "?refresh=true" : ""}`;
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const rec = await resp.json();
    if (state.drawerMode === "cve" && state.currentCveId === cveId) {
      renderCveRecord(rec);
    }
  } catch (err) {
    $("cveAuthority").textContent = "ERROR DE CONSULTA";
    $("cveDrawerBody").innerHTML = `<p class="muted-line">No se pudo extraer la información oficial: ${escapeHtml(err.message)}</p>`;
  }
}

function renderCveRecord(rec) {
  $("cveDrawerTitle").textContent = rec.id;
  $("cveAuthority").textContent = `FUENTE OFICIAL · ${rec.source_authority.toUpperCase()}`;

  const kevHtml = rec.cisa_kev
    ? `<div class="kev-banner">
         <strong>CISA KEV — Explotación activa conocida (${escapeHtml(rec.cisa_kev_date || "confirmada")})</strong>
         ${escapeHtml(rec.cisa_required_action || "Incluida en el catálogo de vulnerabilidades explotadas de CISA.")}
       </div>`
    : "";

  const scoreHtml = `
    <div class="cve-score-strip">
      <div class="cve-score-num">${rec.cvss_score !== null && rec.cvss_score !== undefined ? rec.cvss_score.toFixed(1) : "—"}</div>
      <div class="cve-score-detail">
        <div><strong>${escapeHtml(rec.cvss_severity)}</strong>${rec.cvss_version ? ` · CVSS v${escapeHtml(rec.cvss_version)}` : ""}</div>
        <div>${escapeHtml(rec.cvss_vector || "Vector CVSS no publicado por la autoridad")}</div>
      </div>
    </div>
  `;

  const metricsRows = Object.entries(rec.cvss_metrics || {})
    .map(
      ([k, v]) =>
        `<tr><td><span class="ver-mono">${escapeHtml(k)}</span></td><td><span class="ver-mono">${escapeHtml(v)}</span></td></tr>`
    )
    .join("");

  const metricsFold = metricsRows
    ? `<details class="cve-fold">
         <summary>Métricas CVSS desglosadas</summary>
         <div class="cve-fold-body">
           <table class="data-table"><tbody>${metricsRows}</tbody></table>
         </div>
       </details>`
    : "";

  const affectedHtml =
    rec.affected && rec.affected.length > 0
      ? `<details class="cve-fold" open>
           <summary>Productos y versiones afectadas (${rec.affected.length})</summary>
           <div class="cve-fold-body">
             ${rec.affected
               .map(
                 (a) => `
                 <div style="margin-bottom:10px;">
                   <strong>${escapeHtml(a.vendor ? `${a.vendor} / ${a.product}` : a.product)}</strong>
                   <div class="stack-tags" style="margin-top:4px;">
                     ${(a.versions || []).map((v) => `<span class="tag-mono">${escapeHtml(v)}</span>`).join("")}
                   </div>
                 </div>
               `
               )
               .join("")}
           </div>
         </details>`
      : "";

  const refsHtml =
    rec.references && rec.references.length > 0
      ? `<details class="cve-fold">
           <summary>Referencias y parches oficiales (${rec.references.length})</summary>
           <div class="cve-fold-body">
             <ul class="cve-ref-list">
               ${rec.references
                 .map(
                   (r) =>
                     `<li><a href="${escapeHtml(safeExternalUrl(r.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.url)}</a>${
                       r.tags && r.tags.length
                         ? ` <span class="tag-mono">${escapeHtml(r.tags.slice(0, 2).join(", "))}</span>`
                         : ""
                     }</li>`
                 )
                 .join("")}
             </ul>
           </div>
         </details>`
      : "";

  const officialLinks = [
    rec.official_cve_url
      ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(rec.official_cve_url))}" target="_blank" rel="noopener noreferrer">Abrir en CVE.org</a>`
      : "",
    rec.official_nvd_url
      ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(rec.official_nvd_url))}" target="_blank" rel="noopener noreferrer">Abrir en NVD (NIST)</a>`
      : "",
    rec.official_osv_url
      ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(rec.official_osv_url))}" target="_blank" rel="noopener noreferrer">Abrir en OSV.dev</a>`
      : "",
  ]
    .filter(Boolean)
    .join("");

  $("cveDrawerBody").innerHTML = `
    ${kevHtml}
    ${scoreHtml}
    ${rec.title ? `<h3 class="cve-section-title">${escapeHtml(rec.title)}</h3>` : ""}
    <p class="cve-description">${escapeHtml(rec.description)}</p>

    <dl class="cve-meta-grid">
      <div><dt>Estado</dt><dd>${escapeHtml(rec.status)}</dd></div>
      <div><dt>CNA / Emisor</dt><dd>${escapeHtml(rec.assigner || "—")}</dd></div>
      <div><dt>Publicación</dt><dd>${formatDay(rec.published)}</dd></div>
      <div><dt>Última modificación</dt><dd>${formatDay(rec.last_modified)}</dd></div>
      ${
        rec.cwes && rec.cwes.length > 0
          ? `<div style="grid-column: 1 / -1;"><dt>Debilidad (CWE)</dt><dd>${escapeHtml(rec.cwes.join(" · "))}</dd></div>`
          : ""
      }
    </dl>

    ${affectedHtml}
    ${metricsFold}
    ${refsHtml}

    <div class="drawer-actions">
      <button type="button" class="btn-secondary" id="btnRefreshCve">Actualizar desde CVE.org</button>
      ${officialLinks}
    </div>
  `;

  const btnRef = $("btnRefreshCve");
  if (btnRef) {
    btnRef.addEventListener("click", () => openCveDrawer(rec.id, true));
  }
}

function stopJobPolling() {
  if (state.activeJobPollTimer) {
    clearInterval(state.activeJobPollTimer);
    state.activeJobPollTimer = null;
  }
}

function ensureJobPolling() {
  const hasActive = state.jobs.some((j) => isActiveJobStatus(j.status) || isQueuedJobStatus(j.status));
  if (!hasActive) {
    stopJobPolling();
    return;
  }
  if (state.activeJobPollTimer) return;
  state.activeJobPollTimer = setInterval(async () => {
    const activeIds = state.jobs
      .filter((j) => isActiveJobStatus(j.status) || isQueuedJobStatus(j.status))
      .map((j) => j.id);
    if (activeIds.length === 0) {
      stopJobPolling();
      return;
    }
    for (const id of activeIds) {
      try {
        const resp = await fetch(`/api/jobs/${encodeURIComponent(id)}`);
        if (resp.ok) upsertJob(await resp.json());
      } catch {
        // Ignore transient network hiccups
      }
    }
  }, 2500);
}

async function openJobDrawer(jobId) {
  stopPrPolling();
  state.drawerMode = "job";
  state.drawerReturnJobId = null;
  state.currentJobId = jobId;
  state.currentCveId = null;
  const cachedPr = state.prStatusByJob[jobId];
  if (
    cachedPr &&
    (cachedPr.pr_state !== "MERGED" ||
      (cachedPr.post_merge_ci && cachedPr.post_merge_ci.state === "pending"))
  ) {
    delete state.prStatusByJob[jobId];
  }
  showDrawerShell({ wide: true });
  $("cveDrawerTitle").classList.add("drawer-title-ink");

  // Always fetch latest server state so the drawer can never show stale status
  try {
    const resp = await fetch(`/api/jobs/${encodeURIComponent(jobId)}`);
    if (resp.ok) {
      const fresh = await resp.json();
      upsertJob(fresh);
      if (!state.contractsByProject[fresh.project]) {
        loadProjectContracts(fresh.project);
      }
      return;
    }
  } catch {
    // Fallback to in-memory job
  }
  const job = state.jobs.find((j) => j.id === jobId);
  if (job) renderJobDrawer(job);
}

function renderPrCiBoxHtml(job) {
  if (!job.pr_url) return "";
  const st = state.prStatusByJob[job.id];
  if (!st || st._loading) {
    return `
      <section class="pr-ci-box" id="prCiBox">
        <div class="pr-ci-head">
          <h3 class="mono-heading" style="margin:0;">GitHub CI · Pull Request</h3>
          <span class="pill pill-minor">Consultando GitHub…</span>
        </div>
      </section>
    `;
  }
  if (st._error) {
    return `
      <section class="pr-ci-box" id="prCiBox">
        <div class="pr-ci-head">
          <h3 class="mono-heading" style="margin:0;">GitHub CI · Pull Request</h3>
          <button type="button" class="btn-link-muted" id="btnRefreshPrCi">Reintentar</button>
        </div>
        <p class="source-meta">${escapeHtml(st._error)}</p>
      </section>
    `;
  }
  const counts = st.counts || { total: 0, passed: 0, pending: 0, failed: 0 };
  const summaryLine =
    counts.total > 0
      ? `${counts.passed}/${counts.total} checks aprobados${counts.pending ? ` · ${counts.pending} en curso` : ""}${counts.failed ? ` · ${counts.failed} fallidos` : ""}`
      : st.pr_state === "MERGED"
        ? "Pull Request ya mergeado en GitHub."
        : "Este repositorio no tiene workflows de CI configurados para PRs.";

  const checksHtml =
    st.checks && st.checks.length > 0
      ? `<ul class="pr-check-list">
           ${st.checks
             .map(
               (ch) => `
               <li class="pr-check-row">
                 <span class="ver-mono">${escapeHtml(ch.name)}</span>
                 <div class="pr-check-right">
                   ${checkStatePill(ch.state)}
                   ${
                     ch.url
                       ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(ch.url))}" target="_blank" rel="noopener noreferrer">Ver log</a>`
                       : ""
                   }
                 </div>
               </li>
             `
             )
             .join("")}
         </ul>`
      : "";

  const pm = st.post_merge_ci;
  const postMergeHtml =
    pm && pm.state !== "none"
      ? `<ul class="pr-check-list" style="margin-top:8px;">
           <li class="pr-check-row">
             <span class="ver-mono">Build post-merge (${escapeHtml(pm.workflow || "CI")})</span>
             <span class="pr-check-right">
               <span class="pill ${pm.state === "passed" ? "pill-ok" : pm.state === "failed" ? "pill-vuln" : "pill-minor"}">
                 ${pm.state === "passed" ? "Imagen lista" : pm.state === "failed" ? "Falló" : "Construyendo…"}
               </span>
               ${pm.url ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(pm.url))}" target="_blank" rel="noopener noreferrer">Ver log</a>` : ""}
             </span>
           </li>
         </ul>`
      : "";

  const behindPill = st.is_behind
    ? `<span class="pill pill-minor" title="La rama base avanzó desde que se abrió este PR">Detrás de ${escapeHtml(st.base_ref || "main")}</span>`
    : "";
  const updateBranchBtn =
    st.can_update_branch && job.status === "pr_opened"
      ? `<button type="button" class="btn-inline" id="btnUpdatePrBranch" title="Actualiza la rama del PR con los últimos commits de ${escapeHtml(st.base_ref || "main")}">Actualizar rama desde ${escapeHtml(st.base_ref || "main")}</button>`
      : "";

  return `
    <section class="pr-ci-box" id="prCiBox">
      <div class="pr-ci-head">
        <div class="stack-tags">
          <h3 class="mono-heading" style="margin:0;">GitHub CI</h3>
          ${ciStatePill(st.ci_state, st.mergeable)}
          ${behindPill}
        </div>
        <div class="action-links">
          ${updateBranchBtn}
          <button type="button" class="btn-link-muted" id="btnRefreshPrCi">Actualizar CI</button>
        </div>
      </div>
      <p class="source-meta" style="margin-top:6px;">${escapeHtml(summaryLine)}</p>
      ${postMergeHtml}
      ${checksHtml}
    </section>
  `;
}

function jobsNeedingPrCiPoll(forceRefresh = false) {
  return selectJobsNeedingPrCiPoll({
    jobs: state.jobs,
    prStatusByJob: state.prStatusByJob,
    findContract: findContractForJob,
    forceRefresh,
  });
}

function hasAnyWatchablePrJobs() {
  return hasWatchablePrJobs({
    jobs: state.jobs,
    prStatusByJob: state.prStatusByJob,
    findContract: findContractForJob,
  });
}

async function pollBackgroundPrCi(forceRefresh = false) {
  if (state.bgPrPollRunning) return;
  const targets = jobsNeedingPrCiPoll(forceRefresh).filter((j) => {
    if (!document.hidden) return true;
    const st = state.prStatusByJob[j.id];
    // While tab is hidden, still poll pending CI / uncached jobs so desktop notifications & dock stay live
    return (
      !st ||
      st.ci_state === "pending" ||
      (st.post_merge_ci && st.post_merge_ci.state === "pending") ||
      (j.status === "merged" && st.pr_state !== "MERGED")
    );
  });
  if (targets.length === 0) {
    if (!hasAnyWatchablePrJobs() && state.bgPrPollTimer) {
      clearInterval(state.bgPrPollTimer);
      state.bgPrPollTimer = null;
    }
    return;
  }
  state.bgPrPollRunning = true;
  try {
    await Promise.all(targets.slice(0, 6).map((j) => fetchPrStatus(j.id, true)));
  } finally {
    state.bgPrPollRunning = false;
  }
  if (!hasAnyWatchablePrJobs() && state.bgPrPollTimer) {
    clearInterval(state.bgPrPollTimer);
    state.bgPrPollTimer = null;
  }
}

function ensureBackgroundPrCiPolling(immediate = false) {
  if (!hasAnyWatchablePrJobs()) {
    if (state.bgPrPollTimer) {
      clearInterval(state.bgPrPollTimer);
      state.bgPrPollTimer = null;
    }
    return;
  }
  if (immediate) {
    pollBackgroundPrCi(true);
  }
  if (!state.bgPrPollTimer) {
    state.bgPrPollTimer = setInterval(() => {
      pollBackgroundPrCi(false);
    }, 12000);
  }
}

function applyIncomingPrStatus(jobId, data) {
  if (!data || typeof data !== "object") return;
  const prevSt = state.prStatusByJob[jobId];
  const enriched = { ...data, _fetchedAt: Date.now() };
  state.prStatusByJob[jobId] = enriched;
  const job = state.jobs.find((j) => j.id === jobId);
  if (job && enriched.pr_state === "MERGED" && job.status === "pr_opened") {
    job.status = "merged";
  } else if (job && enriched.pr_state === "CLOSED" && job.status === "pr_opened") {
    job.status = "discarded";
  }
  if (job && prevSt && !prevSt._loading && !prevSt._error) {
    const scope = job.subproject || job.project;
    if (prevSt.ci_state === "pending" && enriched.ci_state === "passed") {
      sendDesktopNotification(
        `ci-pass-${job.id}`,
        `CI en verde · ${scope}`,
        `${job.component} está listo para merge.`,
        job.id
      );
    } else if (prevSt.ci_state === "pending" && enriched.ci_state === "failed") {
      sendDesktopNotification(
        `ci-fail-${job.id}`,
        `CI falló · ${scope}`,
        `Revisá los checks fallidos en ${job.component}.`,
        job.id
      );
    }
    const prevPm = prevSt.post_merge_ci && prevSt.post_merge_ci.state;
    const nextPm = enriched.post_merge_ci && enriched.post_merge_ci.state;
    if (prevPm === "pending" && nextPm === "passed") {
      sendDesktopNotification(
        `pm-pass-${job.id}`,
        `Build en main listo · ${scope}`,
        `${job.component} ya se puede desplegar.`,
        job.id
      );
    } else if (prevPm === "pending" && nextPm === "failed") {
      sendDesktopNotification(
        `pm-fail-${job.id}`,
        `Build en main falló · ${scope}`,
        `El workflow post-merge de ${job.component} falló.`,
        job.id
      );
    }
  }
  if (job && state.drawerMode === "job" && state.currentJobId === jobId) {
    renderJobDrawer(job, { skipPrFetch: true });
  }
  if (job && state.selectedProject === job.project) {
    renderProjectDetail();
  }
  renderGlobalJobs();
  renderGlobalInbox();
}

async function fetchPrStatus(jobId, silent = false) {
  if (!silent) {
    state.prStatusByJob[jobId] = { _loading: true };
    const job = state.jobs.find((j) => j.id === jobId);
    if (job && state.drawerMode === "job" && state.currentJobId === jobId) {
      renderJobDrawer(job, { skipPrFetch: true });
    }
  }
  try {
    const resp = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/pr-status`);
    if (resp.ok) {
      const data = await resp.json();
      applyIncomingPrStatus(jobId, data);
      const needsPoll =
        data.ci_state === "pending" ||
        (data.post_merge_ci && data.post_merge_ci.state === "pending");
      if (needsPoll && state.drawerMode === "job" && state.currentJobId === jobId) {
        if (!state.prPollTimer) {
          state.prPollTimer = setInterval(() => {
            if (state.drawerMode !== "job" || state.currentJobId !== jobId) {
              stopPrPolling();
              return;
            }
            fetchPrStatus(jobId, true);
          }, 10000);
        }
      } else if (state.drawerMode === "job" && state.currentJobId === jobId) {
        stopPrPolling();
      }
      return;
    } else {
      const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
      state.prStatusByJob[jobId] = {
        _error: err.detail || "No se pudo consultar GitHub CI",
        _fetchedAt: Date.now(),
      };
      if (state.drawerMode === "job" && state.currentJobId === jobId) stopPrPolling();
    }
  } catch (e) {
    state.prStatusByJob[jobId] = { _error: String(e), _fetchedAt: Date.now() };
    if (state.drawerMode === "job" && state.currentJobId === jobId) stopPrPolling();
  }
  const job = state.jobs.find((j) => j.id === jobId);
  if (job && state.drawerMode === "job" && state.currentJobId === jobId) {
    renderJobDrawer(job, { skipPrFetch: true });
  }
  renderGlobalJobs();
  renderGlobalInbox();
}

function findContractForJob(job) {
  const list = state.contractsByProject[job.project] || [];
  const sub = job.subproject || null;
  const hit = list.find((e) => (e.subproject || null) === sub) || list[0];
  return hit ? hit.contract : null;
}

async function triggerDeployFlow({
  project,
  subproject,
  contract,
  sourceJobId = null,
  dryRun = false,
  defaultTag = "",
  defaultCreateRelease = undefined,
}) {
  const dep = (contract && contract.deploy) || {};
  const rel = (contract && contract.release) || {};
  const target = dep.target || dep.method || "destino";
  const scope = subproject || project;
  const isGithubRel = dep.method === "github_release";
  const needsTag =
    isGithubRel ||
    (dep.command && dep.command.includes("{tag}")) ||
    (dep.method === "ssh_docker_load" && Boolean(dep.image));
  const canBundleRelease =
    !isGithubRel &&
    dep.method === "ssh_docker_load" &&
    needsTag &&
    Boolean(rel.workflow);

  const fields = [];
  let note = dryRun
    ? "Modo solo lectura: no modifica ni reinicia contenedores en el servidor."
    : "Se ejecutará preflight SSH/disco y pre_backup si está configurado en .hawkeye.yml.";

  let tagInfo = null;
  let createReleaseDefault = false;
  const fmtDeploy = (t) => (isGithubRel ? t : formatDeployTag(t, contract));
  const relChipsOf = (info) => [
    { value: info.next.patch, label: `${info.next.patch} · patch` },
    { value: info.next.minor, label: `${info.next.minor} · minor` },
    { value: info.next.major, label: `${info.next.major} · major` },
  ];
  const imgChipsOf = (info) => info.recent.slice(0, 5).map(fmtDeploy);
  const ensureRelTag = (raw) => {
    if (!raw) return "";
    const pref = rel.tag_prefix || "";
    if (pref && !raw.startsWith(pref) && /^\d/.test(raw)) return `${pref}${raw}`;
    return raw;
  };
  const modeCopy = (asRelease, info) => {
    const latestFmt = info.latest ? fmtDeploy(info.latest) : "";
    const wf = rel.workflow || "release.yml";
    if (isGithubRel) {
      return {
        label: "Tag de release",
        placeholder: info.latest || "v0.1.0",
        chips: relChipsOf(info),
        hint: info.latest ? `Último tag publicado: ${info.latest}` : "Sin tags previos en el repo.",
      };
    }
    if (asRelease) {
      const nextImg = fmtDeploy(info.next.patch);
      const imgSuffix = nextImg !== info.next.patch ? ` (imagen ${nextImg} sin prefijo)` : "";
      return {
        label: "Tag del nuevo release",
        placeholder: info.next.patch,
        chips: relChipsOf(info),
        hint: `Creará el tag en git, esperará ${wf} en GitHub Actions y luego desplegará en ${target}${imgSuffix}.`,
      };
    }
    const stripNote =
      dep.strip_tag_prefix && latestFmt !== info.latest
        ? ` (imagen sin prefijo «${rel.tag_prefix || "v"}»)`
        : "";
    return {
      label: "Tag de imagen publicada",
      placeholder: latestFmt || (dep.strip_tag_prefix ? "0.1.0" : "v0.1.0"),
      chips: imgChipsOf(info),
      hint: info.latest
        ? `Última imagen taggeada: ${latestFmt}${stripNote}.`
        : "No hay tags git locales; ingresá un tag ya publicado en GHCR.",
    };
  };
  const confirmTextFor = (asRelease) => {
    if (asRelease) return dryRun ? "Simular publicación y deploy" : `Publicar y desplegar en ${target}`;
    return dryRun ? "Iniciar simulación" : `Desplegar en ${target}`;
  };

  if (needsTag) {
    tagInfo = await fetchRepoTags(project, subproject);
    const ahead = Number(tagInfo.commits_since_latest || 0);
    if (canBundleRelease) {
      createReleaseDefault =
        defaultCreateRelease !== undefined
          ? Boolean(defaultCreateRelease)
          : !defaultTag && (ahead > 0 || !tagInfo.latest);
      const aheadHint = !tagInfo.latest
        ? "Todavía no hay releases previos en este repo."
        : ahead > 0
          ? `Hay ${ahead} commit${ahead === 1 ? "" : "s"} nuevo${ahead === 1 ? "" : "s"} desde ${tagInfo.latest}. Desmarcá para re-desplegar o hacer rollback.`
          : `HEAD coincide con ${tagInfo.latest}. Marcalo solo si querés emitir un nuevo tag.`;
      fields.push({
        type: "checkbox",
        name: "create_release",
        label: `Publicar release nuevo (${rel.workflow || "release.yml"}) antes de desplegar`,
        checked: createReleaseDefault,
        hint: aheadHint,
      });
    }
    const mc = modeCopy(createReleaseDefault, tagInfo);
    const initial = createReleaseDefault
      ? ensureRelTag(defaultTag) || tagInfo.next.patch
      : isGithubRel
        ? defaultTag || tagInfo.next.patch
        : fmtDeploy(defaultTag) || (tagInfo.latest ? fmtDeploy(tagInfo.latest) : fmtDeploy(tagInfo.next.patch));
    fields.push({
      name: "tag",
      label: mc.label,
      value: initial,
      placeholder: mc.placeholder,
      required: true,
      pattern: SAFE_TAG_RE,
      chips: mc.chips,
      hint: mc.hint,
    });
  }

  if (!dryRun) {
    fields.push({
      name: "confirm",
      label: `Escribí "${target}" para confirmar`,
      value: "",
      placeholder: target,
      required: true,
      mustMatch: target,
      hint: "Confirmación obligatoria para evitar despliegues accidentales.",
    });
  }

  let tag = defaultTag || null;
  let createRelease = createReleaseDefault;
  let confirmTarget = "";
  if (fields.length > 0) {
    const res = await openModal({
      kicker: dryRun ? "SIMULACIÓN DE DESPLIEGUE" : `DESPLIEGUE · ${dep.method.toUpperCase()}`,
      title: `${dryRun ? "Simular deploy" : "Desplegar"} ${scope} → ${target}`,
      body: dryRun
        ? "Valida conexión SSH, disco libre, estado del repo remoto y compose config."
        : `Actualizará ${scope} en ${target}${dep.remote_dir ? ` (${dep.remote_dir})` : ""}.`,
      note,
      fields,
      confirmLabel: confirmTextFor(createReleaseDefault),
      confirmArchery: dryRun ? null : "deploy",
      danger: !dryRun,
      onMount:
        canBundleRelease && tagInfo
          ? ({ bodyEl, confirmBtn, syncValidity }) => {
              const chk = bodyEl.querySelector('input[name="create_release"]');
              const tagWrap = bodyEl.querySelector('[data-field-name="tag"]');
              if (!chk || !tagWrap) return;
              const lblEl = tagWrap.querySelector("label");
              const chipsEl = tagWrap.querySelector(".hwk-chips");
              const inpEl = tagWrap.querySelector('input[name="tag"]');
              const hintEl = tagWrap.querySelector(".hwk-field-hint");
              const applyMode = (asRel) => {
                const mc = modeCopy(asRel, tagInfo);
                if (lblEl) lblEl.textContent = mc.label;
                if (hintEl) hintEl.textContent = mc.hint;
                if (inpEl) {
                  inpEl.placeholder = mc.placeholder;
                  inpEl.value = asRel
                    ? tagInfo.next.patch
                    : tagInfo.latest
                      ? fmtDeploy(tagInfo.latest)
                      : fmtDeploy(tagInfo.next.patch);
                }
                if (chipsEl) {
                  chipsEl.innerHTML = mc.chips
                    .map((ch) => {
                      const val = typeof ch === "string" ? ch : ch.value;
                      const lbl = typeof ch === "string" ? ch : ch.label;
                      return `<button type="button" class="hwk-chip" data-chip-val="${escapeHtml(val)}">${escapeHtml(lbl)}</button>`;
                    })
                    .join("");
                }
                const btnLbl = confirmBtn.querySelector(".btn-label");
                const nextTxt = confirmTextFor(asRel);
                if (btnLbl) btnLbl.textContent = nextTxt;
                else confirmBtn.textContent = nextTxt;
                syncValidity();
              };
              chk.addEventListener("change", () => applyMode(chk.checked));
            }
          : null,
    });
    if (!res) return;
    if (needsTag) tag = res.tag;
    if (canBundleRelease) createRelease = Boolean(res.create_release);
    if (!dryRun) confirmTarget = res.confirm;
  }

  const url = sourceJobId
    ? `/api/jobs/${encodeURIComponent(sourceJobId)}/deploy`
    : `/api/projects/${encodeURIComponent(project)}/deploy`;
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      subproject: subproject || null,
      confirm_target: confirmTarget,
      tag,
      dry_run: dryRun,
      create_release: createRelease,
    }),
  });
  if (resp.ok) {
    const job = await resp.json();
    upsertJob(job);
    openJobDrawer(job.id);
    const actLbl = createRelease
      ? dryRun
        ? "Simulación de release y deploy"
        : "Release y despliegue"
      : dryRun
        ? "Simulación"
        : "Despliegue";
    showToast(`${actLbl} en cola para ${scope} → ${target}.`);
  } else {
    const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
    showToast(`No se pudo iniciar el despliegue: ${err.detail}`, "error", 9000);
  }
}

async function triggerReleaseFlow({ project, subproject, contract }) {
  const scope = subproject || project;
  const wf = (contract && contract.release && contract.release.workflow) || "release.yml";
  const tagInfo = await fetchRepoTags(project, subproject);
  const res = await openModal({
    kicker: "PUBLICAR RELEASE",
    title: `Nuevo release de ${scope}`,
    body: `Creará el tag anotado en git, lo pusheará a origin y seguirá el workflow ${wf} en GitHub Actions.`,
    note: tagInfo.latest
      ? `Último tag detectado: ${tagInfo.latest}. Elegí el salto SemVer o editá el tag manualmente.`
      : "Todavía no hay tags en este repo.",
    fields: [
      {
        name: "tag",
        label: "Nuevo tag",
        value: tagInfo.next.patch,
        placeholder: tagInfo.next.patch,
        required: true,
        pattern: SAFE_TAG_RE,
        chips: [
          { value: tagInfo.next.patch, label: `${tagInfo.next.patch} · patch` },
          { value: tagInfo.next.minor, label: `${tagInfo.next.minor} · minor` },
          { value: tagInfo.next.major, label: `${tagInfo.next.major} · major` },
        ],
      },
    ],
    confirmLabel: "Crear y pushear release",
    confirmArchery: "pr",
  });
  if (!res || !res.tag) return;
  const clean = res.tag;
  const resp = await fetch(`/api/projects/${encodeURIComponent(project)}/release`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ subproject: subproject || null, tag: clean, confirm_tag: clean }),
  });
  if (resp.ok) {
    const job = await resp.json();
    upsertJob(job);
    openJobDrawer(job.id);
    showToast(`Release ${clean} en cola para ${scope}.`);
  } else {
    const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
    showToast(`No se pudo publicar el release: ${err.detail}`, "error", 9000);
  }
}

function renderPostChecksHtml(job) {
  if (!job.post_check_results || job.post_check_results.length === 0) return "";
  return `
    <section class="pr-ci-box">
      <div class="pr-ci-head">
        <h3 class="mono-heading" style="margin:0;">Post-checks HTTP</h3>
        <span class="pill ${job.post_check_results.every((r) => r.ok) ? "pill-ok" : "pill-vuln"}">
          ${job.post_check_results.filter((r) => r.ok).length}/${job.post_check_results.length} OK
        </span>
      </div>
      <ul class="pr-check-list">
        ${job.post_check_results
          .map(
            (r) => `
            <li class="pr-check-row">
              <span class="ver-mono">${escapeHtml(r.url)}${r.description ? ` — ${escapeHtml(r.description)}` : ""}</span>
              <span class="pill ${r.ok ? "pill-ok" : "pill-vuln"}">
                ${r.actual !== null && r.actual !== undefined ? `HTTP ${r.actual}` : "Error"}
              </span>
            </li>
          `
          )
          .join("")}
      </ul>
    </section>
  `;
}

function renderJobStepperHtml(job) {
  return _renderJobStepperHtml(job, state.prStatusByJob[job.id] || null, findContractForJob(job));
}

function renderJobDrawer(job, opts = {}) {
  const scope = (job.subproject || job.project).toUpperCase();
  if (job.kind === "deploy") {
    $("cveAuthority").textContent = `${job.dry_run ? "SIMULACIÓN DE DESPLIEGUE" : "DESPLIEGUE"} · ${scope}`;
  } else if (job.kind === "release") {
    $("cveAuthority").textContent = `RELEASE GITHUB · ${scope}`;
  } else {
    $("cveAuthority").textContent = `WORKTREE AISLADO · ${scope}`;
  }
  $("cveDrawerTitle").textContent = job.to_version
    ? `${job.component} → ${job.to_version}`
    : job.component;

  const errorBanner = job.error
    ? `<div class="kev-banner"><strong>Resultado de verificación</strong>${escapeHtml(job.error)}</div>`
    : "";

  const diffHtml = job.diff
    ? `<details class="cve-fold" ${job.status === "passed" ? "open" : ""}>
         <summary>Cambios propuestos (git diff)</summary>
         <div class="cve-fold-body">
           <pre class="diff-pre">${escapeHtml(job.diff)}</pre>
         </div>
       </details>`
    : "";

  const logsText =
    job.logs && job.logs.length > 0
      ? job.logs.join("\n")
      : job.status === "queued"
        ? "[hawkeye] En cola, esperando turno del ejecutor…"
        : "[hawkeye] Sin salida registrada.";

  const jobProj = state.projects.find((p) => p.name === job.project);
  const isGithubRepo = !jobProj || !jobProj.git_host || jobProj.git_host === "github";
  const pendingAct = state.pendingJobAction.get(job.id) || null;

  let actionsHtml = "";
  if (isActiveJobStatus(job.status) || isQueuedJobStatus(job.status)) {
    const stopLbl =
      job.status === "deploying" || job.status === "deploy_queued"
        ? "Detener despliegue"
        : "Detener ejecución";
    actionsHtml = `
      <div class="drawer-actions">
        <button type="button" class="btn-secondary" id="btnJobDiscard">${stopLbl}</button>
      </div>
    `;
  } else if (job.kind !== "test_only" && job.kind !== "deploy" && job.kind !== "release" && job.status === "passed") {
    const prBusy = pendingAct === "pr";
    const commitBusy = pendingAct === "commit";
    actionsHtml = isGithubRepo
      ? `
      <div class="drawer-actions">
        <button type="button" class="btn-primary btn-archery ${prBusy ? "is-animating" : ""}" id="btnJobPr" ${prBusy || commitBusy ? "disabled" : ""} title="Hace commit, push de la rama y abre el PR en GitHub en un solo paso">${archeryIcon("pr")}<span class="btn-label">${prBusy ? "Abriendo PR en GitHub…" : "Abrir PR en GitHub"}</span></button>
        <button type="button" class="btn-link-muted" id="btnJobCommit" ${prBusy || commitBusy ? "disabled" : ""} title="Guardar solo el commit en rama local sin pushear">${commitBusy ? "Guardando commit…" : "Solo commit local"}</button>
        <button type="button" class="btn-link-danger" id="btnJobDiscard" ${prBusy || commitBusy ? "disabled" : ""}>Descartar worktree</button>
      </div>
    `
      : `
      <div class="drawer-actions">
        <button type="button" class="btn-primary btn-archery ${commitBusy ? "is-animating" : ""}" id="btnJobCommit" ${commitBusy ? "disabled" : ""}>${archeryIcon("commit")}<span class="btn-label">${commitBusy ? "Guardando commit…" : "Guardar rama (commit)"}</span></button>
        <button type="button" class="btn-link-danger" id="btnJobDiscard" ${commitBusy ? "disabled" : ""}>Descartar worktree</button>
      </div>
    `;
  } else if (job.kind !== "test_only" && job.status === "committed") {
    const prBusy = pendingAct === "pr";
    actionsHtml = `
      <div class="drawer-actions">
        ${isGithubRepo ? `<button type="button" class="btn-primary btn-archery ${prBusy ? "is-animating" : ""}" id="btnJobPr" ${prBusy ? "disabled" : ""}>${archeryIcon("pr")}<span class="btn-label">${prBusy ? "Abriendo PR en GitHub…" : "Abrir PR en GitHub"}</span></button>` : `<span class="source-meta">Repo sin remoto GitHub: mergeá la rama localmente</span>`}
        <span class="ver-mono">Commit ${escapeHtml(job.commit_hash || "")} en ${escapeHtml(job.branch || "")}</span>
      </div>
    `;
  } else if (job.status === "pr_opened" && job.pr_url) {
    const prSt = state.prStatusByJob[job.id];
    const canMerge = Boolean(prSt && prSt.can_merge);
    const mergeTitle = !prSt || prSt._loading
      ? "Consultando estado de CI en GitHub…"
      : prSt.ci_state === "pending"
        ? "Esperando que terminen los checks de CI en GitHub"
        : prSt.ci_state === "failed"
          ? "Hay checks de CI fallidos en GitHub"
          : prSt.mergeable === "CONFLICTING"
            ? "El PR tiene conflictos de merge"
            : "Mergear PR en GitHub y sincronizar rama local (git pull --ff-only)";
    actionsHtml = `
      <div class="drawer-actions">
        <button type="button" class="btn-primary btn-archery" id="btnJobMerge" ${canMerge ? "" : "disabled"} title="${escapeHtml(mergeTitle)}">${archeryIcon("merge")}<span class="btn-label">Mergear PR y sincronizar</span></button>
        <a class="ext-link" href="${escapeHtml(safeExternalUrl(job.pr_url))}" target="_blank" rel="noopener noreferrer">Abrir Pull Request en GitHub</a>
        <button type="button" class="btn-link-danger" id="btnJobClosePr" title="Cierra el Pull Request en GitHub y borra su rama remota">Cerrar PR</button>
      </div>
    `;
  } else if (job.status === "merged" && job.pr_url) {
    const c = findContractForJob(job);
    const canDeploy = isDeployableContract(c);
    const targetLbl = canDeploy ? escapeHtml(c.deploy.target || c.deploy.method) : "";
    const prSt = state.prStatusByJob[job.id];
    const pm = prSt && prSt.post_merge_ci ? prSt.post_merge_ci : null;
    const waitWf =
      canDeploy && c.deploy.wait_workflow && c.deploy.wait_workflow.toLowerCase() !== "none"
        ? c.deploy.wait_workflow
        : null;
    const ciLoading = Boolean(waitWf && (!prSt || prSt._loading));
    const waitPending = Boolean(waitWf && pm && pm.state === "pending");
    const waitFailed = Boolean(waitWf && pm && pm.state === "failed");
    const deployBlocked = ciLoading || waitPending || waitFailed;
    const wfLbl = (pm && pm.workflow) || waitWf || "CI";
    const deployLabel = ciLoading
      ? "Verificando build en main…"
      : waitPending
        ? `Esperando build (${escapeHtml(wfLbl)})…`
        : waitFailed
          ? "Build de main falló"
          : `Desplegar en ${targetLbl}`;
    const deployTitle = ciLoading
      ? "Consultando estado del build post-merge en main…"
      : waitPending
        ? `Esperando que ${wfLbl} termine de construir el artefacto en main…`
        : waitFailed
          ? `El workflow ${wfLbl} en main falló; revisá el log antes de desplegar.`
          : `Desplegar en ${targetLbl}`;
    actionsHtml = job.deploy_not_needed
      ? `
      <div class="drawer-actions">
        <span class="pill pill-ok">Finalizado · sin deploy</span>
        ${canDeploy ? `<button type="button" class="btn-link-muted" id="btnJobDeploy" ${deployBlocked ? "disabled" : ""}>Desplegar igual</button>` : ""}
        <a class="ext-link" href="${escapeHtml(safeExternalUrl(job.pr_url))}" target="_blank" rel="noopener noreferrer">Ver Pull Request en GitHub</a>
      </div>
    `
      : `
      <div class="drawer-actions">
        ${canDeploy ? `<button type="button" class="btn-primary btn-archery" id="btnJobDeploy" ${deployBlocked ? "disabled" : ""} title="${escapeHtml(deployTitle)}">${archeryIcon("deploy")}<span class="btn-label">${deployLabel}</span></button><button type="button" class="btn-link-muted" id="btnJobDeployDry">Simular deploy</button>` : `<span class="pill pill-ok">Finalizado</span>`}
        ${job.deploy_dry_run_passed ? `<span class="pill pill-ok">Simulación OK</span>` : ""}
        <a class="ext-link" href="${escapeHtml(safeExternalUrl(job.pr_url))}" target="_blank" rel="noopener noreferrer">Ver Pull Request en GitHub</a>
      </div>
    `;
  } else if (job.status === "deployed") {
    const targetInfo = job.deploy_target ? ` en ${escapeHtml(job.deploy_target)}` : "";
    const tagInfo = job.deploy_tag ? ` · ${escapeHtml(job.deploy_tag)}` : "";
    actionsHtml = `
      <div class="drawer-actions">
        <span class="pill pill-ok">Desplegado${targetInfo}${tagInfo}</span>
        ${job.pr_url ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(job.pr_url))}" target="_blank" rel="noopener noreferrer">Ver Pull Request en GitHub</a>` : ""}
      </div>
    `;
  } else if (job.status === "deploy_failed" || (job.kind === "deploy" && job.status === "failed")) {
    const c = findContractForJob(job);
    if (isDeployableContract(c)) {
      const retryLbl = job.dry_run ? "Reintentar simulación" : "Reintentar despliegue";
      actionsHtml = `
        <div class="drawer-actions">
          <button type="button" class="btn-primary btn-archery" id="btnDeployRetry">${archeryIcon("deploy")}<span class="btn-label">${retryLbl}</span></button>
          ${!job.dry_run ? `<button type="button" class="btn-link-muted" id="btnJobDeployDry">Simular deploy</button>` : ""}
          ${job.pr_url ? `<a class="ext-link" href="${escapeHtml(safeExternalUrl(job.pr_url))}" target="_blank" rel="noopener noreferrer">Ver Pull Request en GitHub</a>` : ""}
        </div>
      `;
    }
  } else if (job.kind === "release" && job.status === "passed") {
    const c = findContractForJob(job);
    const canDeploy = isDeployableContract(c) && c.deploy.method !== "github_release";
    actionsHtml = `
      <div class="drawer-actions">
        ${
          canDeploy
            ? `<button type="button" class="btn-primary btn-archery" id="btnReleaseDeploy">${archeryIcon("deploy")}<span class="btn-label">Desplegar ${escapeHtml(formatDeployTag(job.deploy_tag || "", c))} en ${escapeHtml(c.deploy.target || "")}</span></button>`
            : `<span class="pill pill-ok">Release publicado</span>`
        }
      </div>
    `;
  } else if (job.kind === "deploy" && job.status === "passed" && job.dry_run) {
    actionsHtml = `
      <div class="drawer-actions">
        <button type="button" class="btn-primary btn-archery" id="btnDryRunPromote">${archeryIcon("deploy")}<span class="btn-label">Ejecutar deploy real en ${escapeHtml(job.deploy_target || "")}</span></button>
      </div>
    `;
  } else if (job.kind === "release" && job.status === "failed") {
    actionsHtml = `
      <div class="drawer-actions">
        <button type="button" class="btn-primary btn-archery" id="btnReleaseRetry">${archeryIcon("pr")}<span class="btn-label">Reintentar release</span></button>
      </div>
    `;
  } else if (job.status === "failed" && job.worktree_path) {
    actionsHtml = `
      <div class="drawer-actions">
        <button type="button" class="btn-link-danger" id="btnJobDiscard">Limpiar worktree temporal</button>
      </div>
    `;
  }

  let batchRetryHtml = "";
  const batchItems = Array.isArray(job.batch_items) ? job.batch_items : [];
  if (job.kind === "update_batch" && job.status === "failed" && batchItems.length > 1) {
    const errCorpus = `${job.error || ""}\n${(job.logs || []).slice(-60).join("\n")}`.toLowerCase();
    const suspectedSet = new Set();
    batchItems.forEach((it, idx) => {
      const comp = String(it.component || "").toLowerCase();
      if (comp && comp.length >= 3 && errCorpus.includes(comp)) {
        suspectedSet.add(idx);
      }
    });
    // Only auto-uncheck suspected items when at least 1 other item remains checked
    const autoUncheck = suspectedSet.size > 0 && suspectedSet.size < batchItems.length;
    const chipsHtml = batchItems
      .map((it, idx) => {
        const suspect = suspectedSet.has(idx);
        const selected = !(autoUncheck && suspect);
        const lbl = `${it.component} → ${it.to_version}${suspect ? " (posible conflicto)" : ""}`;
        return `<button type="button" class="hwk-chip ${selected ? "is-selected" : ""}" data-retry-item="${idx}" aria-pressed="${selected}">${escapeHtml(lbl)}</button>`;
      })
      .join("");
    const initCount = batchItems.filter((_, idx) => !(autoUncheck && suspectedSet.has(idx))).length;
    batchRetryHtml = `
      <div class="batch-retry-box" id="batchRetryBox">
        <h3 class="mono-heading">Reintentar lote parcial</h3>
        <p class="source-meta">Desmarcá el paquete conflictivo y volvé a probar el resto en un worktree limpio.</p>
        <div class="hwk-chips">${chipsHtml}</div>
        <div class="drawer-actions" style="margin-top:0;">
          <button type="button" class="btn-primary" id="btnBatchRetryPartial" ${initCount === 0 ? "disabled" : ""}>Reintentar seleccionados (${initCount})</button>
        </div>
      </div>
    `;
  }

  const coupledRefs = Array.isArray(job.coupled_refs) ? job.coupled_refs : [];
  const coupledWarningHtml =
    coupledRefs.length > 0
      ? `<section class="pr-ci-box" style="border-left:3px solid var(--accent); margin-bottom:16px;">
           <div class="pr-ci-head">
             <h3 class="mono-heading" style="margin:0;">Posibles referencias acopladas (${coupledRefs.length})</h3>
             <span class="pill pill-vuln">Revisar</span>
           </div>
           <p class="source-meta" style="margin-top:6px;">
             Se detectaron menciones a la versión anterior en otros archivos de CI/infraestructura que este bump no modificó:
           </p>
           <ul class="pr-check-list" style="margin-top:8px;">
             ${coupledRefs
               .map(
                 (r) => `
                 <li class="pr-check-row">
                   <span class="ver-mono"><strong>${escapeHtml(r.file)}:${escapeHtml(r.line)}</strong> — ${escapeHtml(r.snippet)}</span>
                 </li>
               `
               )
               .join("")}
           </ul>
         </section>`
      : "";

  $("cveDrawerBody").innerHTML = `
    ${renderJobStepperHtml(job)}
    ${errorBanner}
    <dl class="cve-meta-grid" style="margin-top:0;">
      <div><dt>Estado</dt><dd>${jobStatusBadge(job.status, state.prStatusByJob[job.id] || null, job)}</dd></div>
      <div><dt>Exit code</dt><dd>${job.exit_code !== null && job.exit_code !== undefined ? job.exit_code : "—"}</dd></div>
      <div><dt>Rama / Commit</dt><dd>${escapeHtml(job.branch || "HEAD (solo lectura)")}${job.commit_hash ? ` · ${escapeHtml(job.commit_hash)}` : ""}</dd></div>
      <div><dt>${job.deployed_at ? "Desplegado" : "Inicio"}</dt><dd>${formatDate(job.deployed_at || job.started_at || job.created_at)}</dd></div>
      ${
        job.deploy_target
          ? `<div><dt>Destino deploy</dt><dd>${escapeHtml(job.deploy_target)}${job.deploy_tag ? ` (${escapeHtml(job.deploy_tag)})` : ""}</dd></div>`
          : ""
      }
      ${
        job.command_executed
          ? `<div style="grid-column: 1 / -1;"><dt>Comando ejecutado</dt><dd>${escapeHtml(job.command_executed)}</dd></div>`
          : ""
      }
    </dl>

    ${coupledWarningHtml}
    ${renderPrCiBoxHtml(job)}
    ${renderPostChecksHtml(job)}
    <h3 class="mono-heading">Salida en tiempo real</h3>
    <pre class="job-terminal" id="jobTerminal">${escapeHtml(logsText)}</pre>

    ${diffHtml}
    ${batchRetryHtml}
    ${actionsHtml}
  `;

  const retryBox = $("batchRetryBox");
  if (retryBox) {
    const syncRetryBtn = () => {
      const selectedCount = retryBox.querySelectorAll("[data-retry-item].is-selected").length;
      const btn = $("btnBatchRetryPartial");
      if (btn) {
        btn.disabled = selectedCount === 0;
        btn.textContent = `Reintentar seleccionados (${selectedCount})`;
      }
    };
    retryBox.querySelectorAll("[data-retry-item]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const next = !chip.classList.contains("is-selected");
        chip.classList.toggle("is-selected", next);
        chip.setAttribute("aria-pressed", String(next));
        syncRetryBtn();
      });
    });
    const btnPartial = $("btnBatchRetryPartial");
    if (btnPartial) {
      btnPartial.addEventListener("click", async () => {
        const kept = [];
        retryBox.querySelectorAll("[data-retry-item].is-selected").forEach((chip) => {
          const it = batchItems[Number(chip.dataset.retryItem)];
          if (it) kept.push({ ...it, project: it.project || job.project });
        });
        if (kept.length === 0) return;
        btnPartial.disabled = true;
        if (kept.length === 1) {
          await triggerUpdateJob(kept[0]);
          return;
        }
        const resp = await fetch("/api/jobs/batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ project: job.project, items: kept }),
        });
        if (resp.ok) {
          const newJob = await resp.json();
          upsertJob(newJob);
          openJobDrawer(newJob.id);
        } else {
          const err = await resp.json().catch(() => ({ detail: "Error encolando lote parcial" }));
          showToast(err.detail, "error");
          syncRetryBtn();
        }
      });
    }
  }

  if (job.pr_url && !opts.skipPrFetch && !state.prStatusByJob[job.id]) {
    fetchPrStatus(job.id);
  }

  const btnRefreshCi = $("btnRefreshPrCi");
  if (btnRefreshCi) {
    btnRefreshCi.addEventListener("click", () => fetchPrStatus(job.id, false));
  }

  const btnUpdateBranch = $("btnUpdatePrBranch");
  if (btnUpdateBranch) {
    btnUpdateBranch.addEventListener("click", async () => {
      btnUpdateBranch.disabled = true;
      btnUpdateBranch.textContent = "Actualizando rama…";
      try {
        const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/pr-update-branch`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ rebase: false }),
        });
        if (resp.ok) {
          const res = await resp.json();
          if (res.pr_status) {
            res.pr_status._fetchedAt = Date.now();
            state.prStatusByJob[job.id] = res.pr_status;
          }
          if (res.job) upsertJob(res.job);
          showToast("Rama del PR actualizada desde la rama base. CI re-ejecutándose.", "success");
          fetchPrStatus(job.id, true);
        } else {
          const err = await resp.json().catch(() => ({ detail: "No se pudo actualizar la rama" }));
          showToast(err.detail || "No se pudo actualizar la rama", "error", 9000);
          btnUpdateBranch.disabled = false;
          btnUpdateBranch.textContent = "Actualizar rama";
        }
      } catch (err) {
        showToast(`Error de red actualizando rama: ${err.message}`, "error", 9000);
        btnUpdateBranch.disabled = false;
        btnUpdateBranch.textContent = "Actualizar rama";
      }
    });
  }

  const btnClosePr = $("btnJobClosePr");
  if (btnClosePr) {
    btnClosePr.addEventListener("click", async () => {
      const ok = await uiConfirm({
        kicker: "CERRAR PULL REQUEST",
        title: `Cerrar PR de ${job.component}`,
        body: "Se cerrará el Pull Request en GitHub, se borrará la rama remota y el hilo quedará descartado.",
        note: job.pr_url || "",
        confirmLabel: "Cerrar PR y borrar rama",
        danger: true,
      });
      if (!ok) return;
      btnClosePr.disabled = true;
      try {
        const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/pr-close`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ comment: "Cerrado desde Hawkeye." }),
        });
        if (resp.ok) {
          stopPrPolling();
          delete state.prStatusByJob[job.id];
          upsertJob(await resp.json());
          showToast("Pull Request cerrado y rama remota eliminada.", "info");
        } else {
          const err = await resp.json().catch(() => ({ detail: "Error cerrando PR" }));
          showToast(`No se pudo cerrar el PR: ${err.detail}`, "error", 9000);
          btnClosePr.disabled = false;
        }
      } catch (err) {
        showToast(`Error de red cerrando PR: ${err.message}`, "error", 9000);
        btnClosePr.disabled = false;
      }
    });
  }

  const btnMerge = $("btnJobMerge");
  if (btnMerge) {
    btnMerge.addEventListener("click", async () => {
      const ok = await uiConfirm({
        kicker: "MERGE EN GITHUB",
        title: `Mergear PR de ${job.subproject || job.project}`,
        body: "Se hará merge en GitHub, se borrará la rama remota y se sincronizará tu rama local (git merge --ff-only).",
        note: job.pr_url,
        confirmLabel: "Mergear PR y sincronizar",
        confirmArchery: "merge",
      });
      if (!ok) return;
      btnMerge.disabled = true;
      btnMerge.classList.add("is-animating");
      const lbl = btnMerge.querySelector(".btn-label");
      if (lbl) lbl.textContent = "Mergeando…";
      const mergeMethod = (state.settings && state.settings.default_merge_method) || "merge";
      const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/merge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: mergeMethod }),
      });
      if (resp.ok) {
        const res = await resp.json();
        stopPrPolling();
        delete state.prStatusByJob[job.id];
        upsertJob(res.job);
        fetchPrStatus(job.id, true);
      } else {
        const err = await resp.json().catch(() => ({ detail: "Error al mergear" }));
        showToast(`No se pudo mergear el PR: ${err.detail}`, "error", 9000);
        btnMerge.disabled = false;
        btnMerge.classList.remove("is-animating");
        if (lbl) lbl.textContent = "Mergear PR y sincronizar";
      }
    });
  }

  const btnJobDeploy = $("btnJobDeploy");
  if (btnJobDeploy) {
    btnJobDeploy.addEventListener("click", () => {
      const c = findContractForJob(job);
      if (!c) return;
      triggerDeployFlow({ project: job.project, subproject: job.subproject || null, contract: c, sourceJobId: job.id, dryRun: false });
    });
  }

  const btnJobDeployDry = $("btnJobDeployDry");
  if (btnJobDeployDry) {
    btnJobDeployDry.addEventListener("click", () => {
      const c = findContractForJob(job);
      if (!c) return;
      triggerDeployFlow({ project: job.project, subproject: job.subproject || null, contract: c, sourceJobId: job.id, dryRun: true });
    });
  }

  const btnReleaseDeploy = $("btnReleaseDeploy");
  if (btnReleaseDeploy) {
    btnReleaseDeploy.addEventListener("click", () => {
      const c = findContractForJob(job);
      if (!c) return;
      triggerDeployFlow({ project: job.project, subproject: job.subproject || null, contract: c, dryRun: false, defaultTag: job.deploy_tag || "" });
    });
  }

  const btnDryRunPromote = $("btnDryRunPromote");
  if (btnDryRunPromote) {
    btnDryRunPromote.addEventListener("click", () => {
      const c = findContractForJob(job);
      if (!c) return;
      triggerDeployFlow({
        project: job.project,
        subproject: job.subproject || null,
        contract: c,
        sourceJobId: job.source_job_id || job.id,
        dryRun: false,
        defaultTag: job.deploy_tag || "",
        defaultCreateRelease: Boolean(job.create_release),
      });
    });
  }

  const btnDeployRetry = $("btnDeployRetry");
  if (btnDeployRetry) {
    btnDeployRetry.addEventListener("click", () => {
      const c = findContractForJob(job);
      if (!c) return;
      triggerDeployFlow({
        project: job.project,
        subproject: job.subproject || null,
        contract: c,
        sourceJobId: job.source_job_id || job.id,
        dryRun: Boolean(job.dry_run),
        defaultTag: job.deploy_tag || "",
        defaultCreateRelease: Boolean(job.create_release),
      });
    });
  }

  const btnReleaseRetry = $("btnReleaseRetry");
  if (btnReleaseRetry) {
    btnReleaseRetry.addEventListener("click", () => {
      const c = findContractForJob(job);
      triggerReleaseFlow({ project: job.project, subproject: job.subproject || null, contract: c });
    });
  }

  const term = $("jobTerminal");
  if (term) term.scrollTop = term.scrollHeight;

  const btnCommit = $("btnJobCommit");
  if (btnCommit) {
    btnCommit.addEventListener("click", async () => {
      if (state.pendingJobAction.has(job.id)) return;
      state.pendingJobAction.set(job.id, "commit");
      renderJobDrawer(job, { skipPrFetch: true });
      try {
        const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/commit`, { method: "POST" });
        if (resp.ok) {
          state.pendingJobAction.delete(job.id);
          upsertJob(await resp.json());
        } else {
          const err = await resp.json().catch(() => ({ detail: "Error" }));
          state.pendingJobAction.delete(job.id);
          showToast(`No se pudo guardar la rama: ${err.detail}`, "error", 9000);
          const cur = state.jobs.find((j) => j.id === job.id) || job;
          if (state.drawerMode === "job" && state.currentJobId === job.id) renderJobDrawer(cur);
        }
      } catch (err) {
        state.pendingJobAction.delete(job.id);
        showToast(`Error de red al guardar rama: ${err.message}`, "error", 9000);
      }
    });
  }

  const btnPr = $("btnJobPr");
  if (btnPr) {
    const submitOpenPr = async (optsBody = {}) => {
      if (state.pendingJobAction.has(job.id)) return;
      state.pendingJobAction.set(job.id, "pr");
      renderJobDrawer(job, { skipPrFetch: true });
      try {
        const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/pr`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(optsBody),
        });
        if (resp.ok) {
          state.pendingJobAction.delete(job.id);
          upsertJob(await resp.json());
          return;
        }
        const err = await resp.json().catch(() => ({ detail: "Error" }));
        state.pendingJobAction.delete(job.id);
        if (resp.status === 409 && err.detail && err.detail.code === "duplicate_pr") {
          const ex = err.detail.existing_pr || {};
          const prNum = ex.number ? `#${ex.number}` : "existente";
          const cur = state.jobs.find((j) => j.id === job.id) || job;
          if (state.drawerMode === "job" && state.currentJobId === job.id) renderJobDrawer(cur);
          const supersede = await uiConfirm({
            kicker: "PULL REQUEST YA ABIERTO",
            title: `Ya existe el PR ${prNum} para ${job.component}`,
            body:
              "Para evitar PRs duplicados, podés cerrar automáticamente el PR anterior y abrir este nuevo (reemplazo estilo Renovate), o cancelar y revisar el existente.",
            note: `${ex.title || ""}${ex.url ? `\n${ex.url}` : ""}`,
            confirmLabel: `Reemplazar PR ${prNum}`,
            danger: true,
          });
          if (supersede) {
            await submitOpenPr({ supersede_existing: true });
          } else if (ex.local_job_id) {
            openJobDrawer(ex.local_job_id);
          }
          return;
        }
        const detailMsg = typeof err.detail === "string" ? err.detail : err.detail?.message || "Error";
        showToast(`No se pudo abrir PR: ${detailMsg}`, "error", 9000);
        const cur = state.jobs.find((j) => j.id === job.id) || job;
        if (state.drawerMode === "job" && state.currentJobId === job.id) renderJobDrawer(cur);
      } catch (err) {
        state.pendingJobAction.delete(job.id);
        showToast(`Error de red al abrir PR: ${err.message}`, "error", 9000);
      }
    };
    btnPr.addEventListener("click", () => submitOpenPr({}));
  }

  const btnDiscard = $("btnJobDiscard");
  if (btnDiscard) {
    btnDiscard.addEventListener("click", async () => {
      btnDiscard.disabled = true;
      const resp = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/discard`, { method: "POST" });
      if (resp.ok) upsertJob(await resp.json());
    });
  }
}

/* ---------- Data & Real-time SSE ---------- */

function upsertJob(job) {
  const idx = state.jobs.findIndex((j) => j.id === job.id);
  const prevStatus = idx >= 0 ? state.jobs[idx].status : null;
  if (idx >= 0) {
    state.jobs[idx] = job;
  } else {
    state.jobs.unshift(job);
  }
  state.jobs.sort((a, b) => (b.created_at || "").localeCompare(a.created_at || ""));

  if (prevStatus && prevStatus !== job.status) {
    if (prevStatus === "pr_opened" && job.status === "merged") {
      delete state.prStatusByJob[job.id];
    }
    const scope = job.subproject || job.project;
    if (prevStatus === "running" && job.status === "passed") {
      sendDesktopNotification(
        `job-pass-${job.id}`,
        `Prueba aprobada · ${scope}`,
        `${job.component} pasó los tests locales.`,
        job.id
      );
    } else if (prevStatus === "running" && job.status === "failed") {
      sendDesktopNotification(
        `job-fail-${job.id}`,
        `Prueba fallida · ${scope}`,
        `${job.component} falló en worktree.`,
        job.id
      );
    } else if (prevStatus === "deploying" && job.status === "deployed") {
      sendDesktopNotification(
        `dep-ok-${job.id}`,
        `Desplegado · ${scope}`,
        `${job.component} se desplegó en ${job.deploy_target || "producción"}.`,
        job.id
      );
    } else if (prevStatus === "deploying" && job.status === "deploy_failed") {
      sendDesktopNotification(
        `dep-fail-${job.id}`,
        `Deploy falló · ${scope}`,
        `Error desplegando ${job.component}.`,
        job.id
      );
    }
  }

  updateLiveIndicator();
  renderGlobalJobs();
  renderGlobalInbox();
  if (state.selectedProject && job.project === state.selectedProject) {
    renderProjectDetail();
  }
  if (state.drawerMode === "job" && state.currentJobId === job.id) {
    renderJobDrawer(job);
  }
  ensureJobPolling();
  if (job.pr_url && (job.status === "pr_opened" || job.status === "merged")) {
    ensureBackgroundPrCiPolling(true);
  }
}

/* ---------- Environment Settings & Doctor Drawer ---------- */

async function openSettingsDrawer() {
  _rememberReturnJobBeforeOverlay();
  stopPrPolling();
  state.drawerMode = "settings";
  state.currentCveId = null;
  state.currentJobId = null;
  $("cveAuthority").textContent = "CONFIGURACIÓN LOCAL · PORTABILIDAD";
  $("cveDrawerTitle").textContent = "Entorno y workspaces";
  $("cveDrawerTitle").classList.add("drawer-title-ink");
  $("cveDrawerBody").innerHTML = `<p class="muted-line">Cargando configuración y diagnóstico del entorno…</p>`;
  showDrawerShell({ wide: false });

  try {
    const [setRes, docRes] = await Promise.all([
      fetch("/api/settings"),
      fetch("/api/doctor"),
    ]);
    if (setRes.ok) state.settings = await setRes.json();
    if (docRes.ok) state.doctor = await docRes.json();
    if (state.drawerMode === "settings") {
      renderSettingsDrawer();
    }
  } catch (err) {
    if (state.drawerMode === "settings") {
      $("cveDrawerBody").innerHTML = `<p class="muted-line">Error cargando entorno: ${escapeHtml(err.message)}</p>`;
    }
  }
}

function renderSettingsDrawer() {
  const cfg = state.settings || {
    workspaces: [],
    workspaces_detail: [],
    ignored_projects: [],
    internal_image_prefixes: [],
    scan_interval_seconds: 900,
    default_merge_method: "merge",
    schema_url: "",
  };
  const doc = state.doctor || { ready: true, checks: [], orphan_worktrees: [] };
  const wsList = cfg.workspaces_detail || [];

  const wsRowsHtml =
    wsList.length === 0
      ? `<div class="ws-row"><span class="muted-line">No hay workspaces configurados.</span></div>`
      : wsList
          .map(
            (w, idx) => `
          <div class="ws-row">
            <div class="ws-row-main">
              <div class="ws-row-path">
                <span>${escapeHtml(w.display_path || w.path)}</span>
                <span class="tag-mono">${w.detected_mode === "repo" ? "repo" : "carpeta"}</span>
                ${!w.exists ? `<span class="pill pill-vuln">No existe</span>` : ""}
              </div>
            </div>
            <button type="button" class="btn-link-danger" data-remove-ws="${idx}">Quitar</button>
          </div>
        `
          )
          .join("");

  const doctorRowsHtml = (doc.checks || [])
    .map(
      (chk) => `
      <div class="doctor-row">
        <div class="doctor-row-main">
          <div class="doctor-row-name">${escapeHtml(chk.name)}</div>
          <div class="doctor-row-detail">${escapeHtml(chk.detail)}</div>
        </div>
        ${doctorStatusPill(chk.status)}
      </div>
    `
    )
    .join("");

  const orphanCount = (doc.orphan_worktrees || []).length;
  const intervalMin = Math.max(1, Math.round((cfg.scan_interval_seconds || 900) / 60));
  const notifSupported = typeof window !== "undefined" && "Notification" in window;
  const notifPerm = notifSupported ? Notification.permission : "unsupported";
  const notifStatusText = !notifSupported
    ? "Este navegador no soporta Web Notifications."
    : notifPerm === "denied"
      ? "Bloqueadas por el navegador (habilitalas desde el candado de la barra de direcciones)."
      : state.desktopNotifsEnabled && notifPerm === "granted"
        ? "Activadas (solo avisa cuando estás en otra pestaña)."
        : "Desactivadas. Avisa al terminar tests, pasar CI o finalizar un deploy.";
  const notifBtnLabel =
    state.desktopNotifsEnabled && notifPerm === "granted" ? "Desactivar" : "Activar avisos";

  $("cveDrawerBody").innerHTML = `
    <section class="settings-section">
      <div class="settings-section-head">
        <h3 class="mono-heading">Workspaces monitoreados</h3>
      </div>
      <p class="source-meta" style="margin-bottom:10px;">
        Podés agregar una carpeta con múltiples repositorios o la ruta directa de un repositorio Git individual.
      </p>
      <div class="ws-list">${wsRowsHtml}</div>
      <form class="settings-inline-form" id="wsAddForm">
        <input type="text" id="wsNewPath" placeholder="/ruta/a/carpeta-o-repo" autocomplete="off" />
        ${hasNativeDesktopPicker() ? `<button type="button" class="btn-secondary" id="btnPickWorkspaceFolder">Elegir carpeta…</button>` : ""}
        <select id="wsNewMode" class="settings-select" aria-label="Tipo de workspace">
          <option value="auto">Auto</option>
          <option value="directory">Carpeta</option>
          <option value="repo">Repo único</option>
        </select>
        <button type="submit" class="btn-primary">Agregar</button>
      </form>
    </section>

    <section class="settings-section">
      <div class="settings-section-head">
        <h3 class="mono-heading">Preferencias globales</h3>
      </div>
      <form id="settingsPrefsForm">
        <div class="settings-grid">
          <div class="hwk-field">
            <label for="cfgMergeMethod">Método de merge en PRs</label>
            <select id="cfgMergeMethod" class="settings-select">
              <option value="merge" ${cfg.default_merge_method === "merge" ? "selected" : ""}>Merge commit</option>
              <option value="squash" ${cfg.default_merge_method === "squash" ? "selected" : ""}>Squash & merge</option>
              <option value="rebase" ${cfg.default_merge_method === "rebase" ? "selected" : ""}>Rebase & merge</option>
            </select>
          </div>
          <div class="hwk-field">
            <label for="cfgIntervalMin">Intervalo de escaneo (min)</label>
            <input type="number" id="cfgIntervalMin" min="1" max="1440" value="${intervalMin}" />
          </div>
          <div class="hwk-field">
            <label for="cfgCooldownDays">Cooldown de madurez (días)</label>
            <input type="number" id="cfgCooldownDays" min="0" max="365" value="${Number(cfg.default_cooldown_days || 0)}" />
            <span class="source-meta">0 = desactivado. Ignora releases recién publicados salvo que .hawkeye.yml indique otro valor (nunca oculta CVEs).</span>
          </div>
        </div>
        <div class="hwk-field">
          <label for="cfgInternalPrefixes">Prefijos de imágenes internas extra</label>
          <input type="text" id="cfgInternalPrefixes" value="${escapeHtml((cfg.internal_image_prefixes || []).join(", "))}" placeholder="registry.miempresa.com/, ghcr.io/otra-org/" />
          <span class="source-meta">Opcional: ghcr.io/&lt;org&gt;/ y registry.gitlab.com/&lt;org&gt;/ ya se infieren del remote Git de cada repo.</span>
        </div>
        <div class="hwk-field">
          <label for="cfgIgnoredProjects">Proyectos ocultos (separados por coma)</label>
          <input type="text" id="cfgIgnoredProjects" value="${escapeHtml((cfg.ignored_projects || []).join(", "))}" placeholder="sandbox, legacy-repo" />
        </div>
        <div class="drawer-actions" style="margin-top:12px;">
          <button type="submit" class="btn-primary" id="btnSaveSettings">Guardar preferencias</button>
        </div>
      </form>
    </section>

    <section class="settings-section">
      <div class="settings-section-head">
        <h3 class="mono-heading">Notificaciones de escritorio</h3>
      </div>
      <div class="notif-toggle-row">
        <div class="notif-toggle-copy">
          <span class="notif-toggle-title">Avisos de tests, CI y despliegues</span>
          <span class="source-meta">${escapeHtml(notifStatusText)}</span>
        </div>
        <button
          type="button"
          class="${state.desktopNotifsEnabled && notifPerm === "granted" ? "btn-secondary" : "btn-primary"}"
          id="btnToggleDesktopNotifs"
          ${!notifSupported || notifPerm === "denied" ? "disabled" : ""}
        >
          ${notifBtnLabel}
        </button>
      </div>
    </section>

    <section class="settings-section">
      <div class="settings-section-head">
        <h3 class="mono-heading">Diagnóstico del entorno (Doctor)</h3>
        <div class="action-links">
          ${orphanCount > 0 ? `<button type="button" class="btn-link-danger" id="btnCleanupWorktrees">Limpiar ${orphanCount} huérfanos</button>` : ""}
          <button type="button" class="btn-link-muted" id="btnRefreshDoctor">Re-verificar</button>
        </div>
      </div>
      <div class="doctor-list">${doctorRowsHtml}</div>
    </section>
  `;

  const wsAddForm = $("wsAddForm");
  const btnPickFolder = $("btnPickWorkspaceFolder");
  if (btnPickFolder) {
    btnPickFolder.addEventListener("click", async () => {
      try {
        const picked = await window.pywebview.api.pick_folder();
        if (picked && $("wsNewPath")) {
          $("wsNewPath").value = picked;
          $("wsNewPath").focus();
        }
      } catch (_err) {
        showToast("No se pudo abrir el selector nativo de carpetas.", "error");
      }
    });
  }
  if (wsAddForm) {
    wsAddForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawPath = ($("wsNewPath").value || "").trim();
      const mode = $("wsNewMode").value || "auto";
      if (!rawPath) return;
      const resp = await fetch("/api/workspaces", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: rawPath, mode }),
      });
      if (resp.ok) {
        state.settings = await resp.json();
        state.projectsRootLabel = state.settings.projects_root_label || state.projectsRootLabel;
        renderLedger();
        showToast("Workspace agregado. Escaneando repositorios…", "success");
        const docRes = await fetch("/api/doctor");
        if (docRes.ok) state.doctor = await docRes.json();
        renderSettingsDrawer();
      } else {
        const err = await resp.json().catch(() => ({ detail: "No se pudo agregar el workspace" }));
        showToast(err.detail, "error");
      }
    });
  }

  $("cveDrawerBody").querySelectorAll("[data-remove-ws]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ws = wsList[Number(btn.dataset.removeWs)];
      if (!ws) return;
      const resp = await fetch("/api/workspaces", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: ws.path }),
      });
      if (resp.ok) {
        state.settings = await resp.json();
        state.projectsRootLabel = state.settings.projects_root_label || state.projectsRootLabel;
        await loadSnapshot();
        const docRes = await fetch("/api/doctor");
        if (docRes.ok) state.doctor = await docRes.json();
        renderSettingsDrawer();
        showToast("Workspace quitado.", "info");
      }
    });
  });

  const prefsForm = $("settingsPrefsForm");
  if (prefsForm) {
    prefsForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const mins = Math.max(1, Math.min(1440, Number($("cfgIntervalMin").value) || 15));
      const prefixes = ($("cfgInternalPrefixes").value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const ignored = ($("cfgIgnoredProjects").value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = {
        workspaces: (state.settings && state.settings.workspaces) || [],
        ignored_projects: ignored,
        internal_image_prefixes: prefixes,
        scan_interval_seconds: mins * 60,
        default_merge_method: $("cfgMergeMethod").value || "merge",
        default_cooldown_days: Math.max(0, Math.min(365, Number($("cfgCooldownDays").value) || 0)),
        schema_url: (state.settings && state.settings.schema_url) || null,
      };
      const resp = await fetch("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (resp.ok) {
        state.settings = await resp.json();
        state.projectsRootLabel = state.settings.projects_root_label || state.projectsRootLabel;
        showToast("Preferencias guardadas.", "success");
        await loadSnapshot();
        renderSettingsDrawer();
      } else {
        const err = await resp.json().catch(() => ({ detail: "Error guardando preferencias" }));
        showToast(err.detail, "error");
      }
    });
  }

  const btnToggleNotifs = $("btnToggleDesktopNotifs");
  if (btnToggleNotifs) {
    btnToggleNotifs.addEventListener("click", async () => {
      if (!("Notification" in window)) return;
      if (state.desktopNotifsEnabled && Notification.permission === "granted") {
        state.desktopNotifsEnabled = false;
        window.localStorage.setItem("hawkeye.desktopNotifs", "0");
        showToast("Notificaciones de escritorio desactivadas.", "info");
        renderSettingsDrawer();
        return;
      }
      const perm =
        Notification.permission === "granted"
          ? "granted"
          : await Notification.requestPermission();
      if (perm === "granted") {
        state.desktopNotifsEnabled = true;
        window.localStorage.setItem("hawkeye.desktopNotifs", "1");
        showToast("Notificaciones activadas (avisarán cuando estés en otra pestaña).", "success");
      } else {
        state.desktopNotifsEnabled = false;
        window.localStorage.setItem("hawkeye.desktopNotifs", "0");
        showToast("Permiso de notificaciones denegado por el navegador.", "error");
      }
      renderSettingsDrawer();
    });
  }

  const btnRefreshDoc = $("btnRefreshDoctor");
  if (btnRefreshDoc) {
    btnRefreshDoc.addEventListener("click", async () => {
      btnRefreshDoc.disabled = true;
      const docRes = await fetch("/api/doctor");
      if (docRes.ok) state.doctor = await docRes.json();
      renderSettingsDrawer();
    });
  }

  const btnCleanWt = $("btnCleanupWorktrees");
  if (btnCleanWt) {
    btnCleanWt.addEventListener("click", async () => {
      btnCleanWt.disabled = true;
      const resp = await fetch("/api/doctor/cleanup-worktrees", { method: "POST" });
      if (resp.ok) {
        const res = await resp.json();
        state.doctor = res.doctor;
        showToast(`Limpiados ${(res.removed || []).length} worktree(s) huérfanos.`, "success");
        renderSettingsDrawer();
      }
    });
  }
}

async function loadSnapshot() {
  const resp = await fetch("/api/projects");
  const data = await resp.json();
  state.projectsRoot = data.projects_root || "~/Projects";
  state.projectsRootLabel = data.projects_root_label || state.projectsRoot;
  state.settings = data.settings || state.settings;
  state.projects = data.projects || [];
  state.summary = data.summary || null;
  state.activity = data.activity || [];
  state.jobs = data.jobs || [];
  if (data.pr_statuses && typeof data.pr_statuses === "object") {
    const now = Date.now();
    for (const [jid, st] of Object.entries(data.pr_statuses)) {
      if (st && typeof st === "object") {
        state.prStatusByJob[jid] = { ...st, _fetchedAt: now };
      }
    }
  }
  renderAll();
  syncRouteFromHash();
  ensureJobPolling();
  ensureBackgroundPrCiPolling(true);
}

function buildGlobalInboxItems() {
  const items = [];

  // 1. Open PRs awaiting merge across all repos
  for (const job of state.jobs) {
    if (job.status === "pr_opened" && job.pr_url) {
      items.push({
        category: "prs",
        priority: 1,
        project: job.project,
        subproject: job.subproject || null,
        component: job.component,
        detailHtml: `${jobStatusBadge(job.status, state.prStatusByJob[job.id] || null)} <span class="source-meta">${escapeHtml(job.branch || "")}</span>`,
        searchText: `${job.project} ${job.subproject || ""} ${job.component} pr`,
        actionType: "job",
        jobId: job.id,
        actionLabel: "Ver PR y CI",
      });
    }
  }

  // 2. Merged PRs (or failed deploys) awaiting deployment
  const deployedSourceIds = new Set(
    state.jobs
      .filter(
        (j) =>
          j.kind === "deploy" &&
          !j.dry_run &&
          (j.status === "deployed" || j.status === "passed") &&
          j.source_job_id
      )
      .map((j) => j.source_job_id)
  );
  for (const job of state.jobs) {
    if (
      (job.status === "merged" || job.status === "deploy_failed") &&
      job.pr_url &&
      !job.deploy_not_needed &&
      !deployedSourceIds.has(job.id)
    ) {
      const c = findContractForJob(job);
      if (c && isDeployableContract(c)) {
        const badge =
          job.status === "deploy_failed"
            ? `<span class="pill pill-vuln">Deploy falló</span>`
            : `<span class="pill pill-ok">PR mergeado</span>`;
        items.push({
          category: "deploys",
          priority: 2,
          project: job.project,
          subproject: job.subproject || null,
          component: job.component,
          detailHtml: `${badge} <span class="source-meta">Destino: ${escapeHtml(c.deploy.target || c.deploy.method)}</span>`,
          searchText: `${job.project} ${job.subproject || ""} ${job.component} deploy ${c.deploy.target || ""}`,
          actionType: "job",
          jobId: job.id,
          actionLabel: job.status === "deploy_failed" ? "Reintentar deploy" : "Abrir deploy",
        });
      }
    }
  }

  // 3. Critical/High CVEs & Safe low-risk patches across every project
  for (const proj of state.projects) {
    for (const img of proj.docker_images || []) {
      const highVulns = (img.vulnerabilities || []).filter(
        (v) => v.severity === "CRITICAL" || v.severity === "HIGH"
      );
      if (highVulns.length > 0) {
        items.push({
          category: "cves",
          priority: 0,
          project: proj.name,
          subproject: img.subproject || null,
          component: `${img.image}:${img.current_tag}`,
          detailHtml: `<div class="stack-tags">${highVulns
            .slice(0, 3)
            .map(
              (v) =>
                `<button type="button" class="pill-vuln-btn" data-cve="${escapeHtml(v.id)}">${escapeHtml(v.id)}</button>`
            )
            .join("")}</div>`,
          searchText: `${proj.name} ${img.subproject || ""} ${img.image} ${highVulns.map((v) => v.id).join(" ")}`,
          actionType: "project",
          actionLabel: "Abrir repo",
        });
      }
      if (
        img.status === "outdated" &&
        img.risk === "BAJO" &&
        !img.pinned &&
        !img.requires_migration &&
        img.latest_tag
      ) {
        items.push({
          category: "patches",
          priority: 3,
          project: proj.name,
          subproject: img.subproject || null,
          component: img.image,
          detailHtml: `<span class="ver-mono">${escapeHtml(img.current_tag)}</span><span class="ver-arrow">→</span><span class="ver-new">${escapeHtml(img.latest_tag)}</span> <span class="tag-mono">Docker</span>`,
          searchText: `${proj.name} ${img.subproject || ""} ${img.image} ${img.latest_tag} docker`,
          actionType: "update",
          payload: {
            kind: "update_docker",
            project: proj.name,
            subproject: img.subproject || null,
            component: img.image,
            service: img.service,
            ecosystem: "Docker",
            source_file: img.source_file,
            version_source: img.version_source || null,
            from_version: img.current_tag,
            to_version: img.latest_tag,
          },
          actionLabel: "Probar",
        });
      }
    }

    for (const d of proj.dependencies || []) {
      const highVulns = (d.vulnerabilities || []).filter(
        (v) => v.severity === "CRITICAL" || v.severity === "HIGH"
      );
      if (highVulns.length > 0) {
        items.push({
          category: "cves",
          priority: 0,
          project: proj.name,
          subproject: d.subproject || null,
          component: `${d.name} (${d.ecosystem})`,
          detailHtml: `<div class="stack-tags">${highVulns
            .slice(0, 3)
            .map(
              (v) =>
                `<button type="button" class="pill-vuln-btn" data-cve="${escapeHtml(v.id)}">${escapeHtml(v.id)}</button>`
            )
            .join("")}</div>`,
          searchText: `${proj.name} ${d.subproject || ""} ${d.name} ${highVulns.map((v) => v.id).join(" ")}`,
          actionType: "project",
          actionLabel: "Abrir repo",
        });
      }
      if (
        d.status === "outdated" &&
        d.risk === "BAJO" &&
        !d.pinned &&
        !d.peer_blocked &&
        d.latest_version &&
        isAutoBumpEcosystem(d.ecosystem)
      ) {
        items.push({
          category: "patches",
          priority: 3,
          project: proj.name,
          subproject: d.subproject || null,
          component: d.name,
          detailHtml: `<span class="ver-mono">${escapeHtml(d.current_version)}</span><span class="ver-arrow">→</span><span class="ver-new">${escapeHtml(d.latest_version)}</span> <span class="tag-mono">${escapeHtml(d.ecosystem)}</span>`,
          searchText: `${proj.name} ${d.subproject || ""} ${d.name} ${d.ecosystem} ${d.latest_version}`,
          actionType: "update",
          payload: {
            kind: "update_dep",
            project: proj.name,
            subproject: d.subproject || null,
            component: d.name,
            ecosystem: d.ecosystem,
            source_file: d.manifest_file,
            extra_source_files: [],
            from_version: d.current_version,
            to_version: d.latest_version,
          },
          actionLabel: "Probar",
        });
      }
    }
  }

  items.sort((a, b) => a.priority - b.priority || a.project.localeCompare(b.project));
  return items;
}

function renderGlobalInbox() {
  const allItems = buildGlobalInboxItems();
  const countEl = $("inboxTabCount");
  if (countEl) countEl.textContent = String(allItems.length);

  const reposPane = $("overviewReposPane");
  const inboxPane = $("overviewInboxPane");
  if (reposPane && inboxPane) {
    reposPane.classList.toggle("is-hidden", state.overviewTab !== "repos");
    inboxPane.classList.toggle("is-hidden", state.overviewTab !== "inbox");
  }
  document.querySelectorAll("[data-overview-tab]").forEach((btn) => {
    const act = btn.dataset.overviewTab === state.overviewTab;
    btn.classList.toggle("is-active", act);
    btn.setAttribute("aria-selected", String(act));
  });

  if (state.overviewTab !== "inbox") return;

  const q = state.search.toLowerCase();
  const shown = allItems.filter((it) => {
    if (state.inboxFilter !== "all" && it.category !== state.inboxFilter) return false;
    if (q && !it.searchText.toLowerCase().includes(q)) return false;
    return true;
  });

  const tbody = $("inboxTbody");
  if (!tbody) return;
  if (shown.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Sin elementos pendientes para este filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = shown
    .map(
      (it, idx) => `
      <tr>
        <td>
          <strong>${escapeHtml(it.project)}</strong>
          ${it.subproject ? `<span class="source-meta">${escapeHtml(it.subproject)}</span>` : ""}
        </td>
        <td><span class="ver-mono">${escapeHtml(it.component)}</span></td>
        <td>${it.detailHtml}</td>
        <td>
          <button type="button" class="btn-inline" data-inbox-action="${idx}">${escapeHtml(it.actionLabel)}</button>
        </td>
      </tr>
    `
    )
    .join("");

  tbody.querySelectorAll("[data-inbox-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const it = shown[Number(btn.dataset.inboxAction)];
      if (!it) return;
      if (it.actionType === "job" && it.jobId) {
        openJobDrawer(it.jobId);
      } else if (it.actionType === "project") {
        openProject(it.project);
      } else if (it.actionType === "update" && it.payload) {
        btn.disabled = true;
        await triggerUpdateJob(it.payload);
        btn.disabled = false;
      }
    });
  });
}

function renderAll() {
  renderLedger();
  renderReposTable();
  renderGlobalInbox();
  renderGlobalJobs();
  renderGlobalVulns();
  renderActivity();
  if (state.selectedProject) {
    renderProjectDetail();
  }
}

function recomputeSummaryFromProjects() {
  if (!state.summary) return;
  const ps = state.projects;
  state.summary.total_projects = ps.length;
  state.summary.projects_with_updates = ps.filter(
    (p) => p.outdated_deps_count + p.outdated_docker_count > 0
  ).length;
  state.summary.outdated_deps_total = ps.reduce((a, p) => a + p.outdated_deps_count, 0);
  state.summary.outdated_docker_total = ps.reduce((a, p) => a + p.outdated_docker_count, 0);
  state.summary.vuln_total = ps.reduce((a, p) => a + p.vuln_count, 0);
  state.summary.critical_vuln_total = ps.reduce((a, p) => a + p.critical_vuln_count, 0);
}

function connectSSE() {
  const es = new EventSource("/api/events");

  es.addEventListener("connected", () => {
    state.sseConnected = true;
    updateLiveIndicator();
  });

  es.addEventListener("scan_state", (ev) => {
    const payload = JSON.parse(ev.data);
    if (!state.summary) state.summary = {};
    state.summary.scanning = payload.scanning;
    state.summary.scanning_target = payload.target || null;
    if (payload.current !== undefined) state.summary.scan_current = payload.current;
    if (payload.total !== undefined) state.summary.scan_total = payload.total;
    if (payload.scan_errors !== undefined) {
      state.summary.scan_errors = payload.scan_errors;
      state.statusStripDismissed = false;
    }
    if (payload.last_full_scan) state.summary.last_full_scan = payload.last_full_scan;
    if (payload.summary) state.summary = payload.summary;
    renderLedger();
  });

  es.addEventListener("project_updated", (ev) => {
    const updated = JSON.parse(ev.data);
    const idx = state.projects.findIndex((p) => p.name === updated.name);
    if (idx >= 0) {
      state.projects[idx] = updated;
    } else {
      state.projects.push(updated);
    }
    state.projects.sort(
      (a, b) =>
        b.vuln_count - a.vuln_count ||
        b.outdated_docker_count + b.outdated_deps_count - (a.outdated_docker_count + a.outdated_deps_count) ||
        a.name.localeCompare(b.name)
    );
    recomputeSummaryFromProjects();
    renderAll();
  });

  es.addEventListener("job_updated", (ev) => {
    upsertJob(JSON.parse(ev.data));
  });

  es.addEventListener("pr_status", (ev) => {
    const payload = JSON.parse(ev.data);
    if (payload && payload.job_id && payload.status) {
      applyIncomingPrStatus(payload.job_id, payload.status);
    }
  });

  es.addEventListener("job_log", (ev) => {
    const { job_id, line } = JSON.parse(ev.data);
    const job = state.jobs.find((j) => j.id === job_id);
    if (job) {
      if (!job.logs) job.logs = [];
      job.logs.push(line);
      updateJobsDockLiveTail(job_id, line);
    }
    if (state.drawerMode === "job" && state.currentJobId === job_id) {
      const term = $("jobTerminal");
      if (term) {
        term.textContent = (term.textContent ? `${term.textContent}\n` : "") + line;
        term.scrollTop = term.scrollHeight;
      }
    }
  });

  es.addEventListener("activity", (ev) => {
    const entry = JSON.parse(ev.data);
    state.activity.unshift(entry);
    if (state.activity.length > 40) state.activity.pop();
    renderActivity();
  });

  es.addEventListener("settings_updated", (ev) => {
    const cfg = JSON.parse(ev.data);
    state.settings = cfg;
    state.projectsRootLabel = cfg.projects_root_label || state.projectsRootLabel;
    renderLedger();
    if (state.drawerMode === "settings") {
      renderSettingsDrawer();
    }
  });

  es.onerror = () => {
    state.sseConnected = false;
    updateLiveIndicator();
  };
}

function syncRouteFromHash() {
  const h = window.location.hash || "";
  const m = h.match(/^#\/project\/(.+)$/);
  if (m) {
    const name = decodeURIComponent(m[1]);
    if (state.projects.some((p) => p.name === name) && state.selectedProject !== name) {
      openProject(name);
    }
  } else if (state.selectedProject) {
    closeProject();
  }
}

/* ---------- Event wiring ---------- */

function bindEvents() {
  $("brandHome").addEventListener("click", (e) => {
    e.preventDefault();
    closeProject();
  });

  $("btnBackOverview").addEventListener("click", closeProject);

  $("btnScanAll").addEventListener("click", async () => {
    await fetch("/api/scan?force=true", { method: "POST" });
  });

  const btnSettings = $("btnOpenSettings");
  if (btnSettings) {
    btnSettings.addEventListener("click", openSettingsDrawer);
  }

  $("btnTestAllUpdates").addEventListener("click", async () => {
    if (!state.selectedProject) return;
    const proj = state.projects.find((p) => p.name === state.selectedProject);
    if (!proj) return;

    const filterSub = (item) =>
      state.selectedSubproject === "ALL" || item.subproject === state.selectedSubproject;

    const allOutdatedDocker = groupDockerItems(proj.docker_images.filter(filterSub)).filter(
      (i) => i.status === "outdated" && Boolean(i.latest_tag)
    );
    const dockerGroups = allOutdatedDocker.filter((i) => !isMigrationBlocked(proj.name, i));
    const skippedMigrations = allOutdatedDocker.filter((i) => isMigrationBlocked(proj.name, i));
    const depGroups = groupDepItems(proj.dependencies.filter(filterSub)).filter(
      (d) =>
        d.status === "outdated" &&
        Boolean(d.latest_version) &&
        !d.peer_blocked &&
        isAutoBumpEcosystem(d.ecosystem)
    );
    const skippedPeerDeps = groupDepItems(proj.dependencies.filter(filterSub)).filter(
      (d) => d.status === "outdated" && Boolean(d.latest_version) && Boolean(d.peer_blocked)
    );

    const flatItems = [];
    for (const grp of dockerGroups) {
      for (const img of grp.occurrences) {
        flatItems.push({
          kind: "update_docker",
          project: proj.name,
          subproject: img.subproject || null,
          component: img.image,
          service: img.service,
          ecosystem: "Docker",
          source_file: img.source_file,
          version_source: img.version_source || null,
          from_version: img.current_tag,
          to_version: img.latest_tag,
        });
      }
    }
    for (const grp of depGroups) {
      for (const p of buildDepPayloadsForGroup(proj.name, grp)) {
        flatItems.push(p);
      }
    }
    if (flatItems.length === 0) return;

    const scopeName =
      state.selectedSubproject !== "ALL" ? `${proj.name}/${state.selectedSubproject}` : proj.name;
    const skippedParts = [];
    if (skippedMigrations.length > 0) {
      skippedParts.push(
        `Excluidas por migración manual (${skippedMigrations.length}):\n- ${skippedMigrations
          .map((i) => `${i.image} (${i.current_tag} → ${i.latest_tag})`)
          .join("\n- ")}`
      );
    }
    if (skippedPeerDeps.length > 0) {
      skippedParts.push(
        `Excluidas por conflicto de peerDependencies (${skippedPeerDeps.length}):\n- ${skippedPeerDeps
          .map((d) => `${d.name} (${d.current_version} → ${d.latest_version}: ${d.peer_blocker || "conflicto"})`)
          .join("\n- ")}`
      );
    }
    const skippedNote = skippedParts.join("\n\n");
    const ok = await uiConfirm({
      kicker: "LOTE DE ACTUALIZACIONES",
      title: `Probar todas en ${scopeName}`,
      body: `Se probarán ${dockerGroups.length} imagen(es) Docker y ${depGroups.length} librería(s) en git worktree(s) aislados.`,
      note: skippedNote,
      confirmLabel: `Probar todas (${dockerGroups.length + depGroups.length})`,
    });
    if (!ok) return;

    const btn = $("btnTestAllUpdates");
    btn.disabled = true;
    try {
      const resp = await fetch("/api/jobs/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project: proj.name, items: flatItems }),
      });
      if (resp.ok) {
        const data = await resp.json();
        const jobs = data.jobs || [];
        for (const j of jobs) upsertJob(j);
        if (jobs.length === 1) {
          openJobDrawer(jobs[0].id);
        } else if (jobs.length > 1) {
          closeDrawer();
          state.activeTab = "ops";
          renderProjectDetail();
        }
      }
    } finally {
      btn.disabled = false;
    }
  });

  $("btnScanProject").addEventListener("click", async () => {
    if (!state.selectedProject) return;
    await fetch(`/api/scan/${encodeURIComponent(state.selectedProject)}?force=true`, {
      method: "POST",
    });
  });

  $("repoSearch").addEventListener("input", (e) => {
    state.search = e.target.value.trim();
    renderReposTable();
    renderGlobalInbox();
  });

  document.querySelectorAll("[data-overview-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.overviewTab = btn.dataset.overviewTab;
      renderGlobalInbox();
    });
  });

  document.querySelectorAll("[data-inbox-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.inboxFilter = chip.dataset.inboxFilter;
      document.querySelectorAll("[data-inbox-filter]").forEach((c) => {
        const act = c === chip;
        c.classList.toggle("is-active", act);
        c.setAttribute("aria-selected", String(act));
      });
      renderGlobalInbox();
    });
  });

  document.querySelectorAll(".filter-strip .filter-chip[data-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.filter = chip.dataset.filter;
      document.querySelectorAll(".filter-strip .filter-chip").forEach((c) => {
        const act = c === chip;
        c.classList.toggle("is-active", act);
        c.setAttribute("aria-selected", String(act));
      });
      renderReposTable();
    });
  });

  $("reposTbody").addEventListener("click", (e) => {
    const row = e.target.closest("tr.repo-row");
    if (row && row.dataset.repo) openProject(row.dataset.repo);
  });

  $("reposTbody").addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      const row = e.target.closest("tr.repo-row");
      if (row && row.dataset.repo) {
        e.preventDefault();
        openProject(row.dataset.repo);
      }
    }
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTab = btn.dataset.tab;
      renderProjectDetail();
    });
  });

  $("subprojectChips").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-subproject]");
    if (!btn) return;
    state.selectedSubproject = btn.dataset.subproject;
    renderProjectDetail();
    renderGlobalJobs();
  });

  $("btnToggleActivity").addEventListener("click", () => {
    state.showAllActivity = !state.showAllActivity;
    renderActivity();
  });

  const btnDockToggle = $("btnJobsDockToggle");
  if (btnDockToggle) {
    btnDockToggle.addEventListener("click", () => {
      state.jobsDockOpen = !state.jobsDockOpen;
      renderGlobalJobs();
    });
  }

  const btnDockAttention = $("btnJobsDockAttention");
  if (btnDockAttention) {
    btnDockAttention.addEventListener("click", () => {
      state.jobsDockOpen = true;
      state.jobsDockFilter = "attention";
      renderGlobalJobs();
    });
  }

  const btnDrawerBack = $("btnDrawerBack");
  if (btnDrawerBack) {
    btnDrawerBack.addEventListener("click", () => {
      const targetJobId = state.drawerReturnJobId;
      if (targetJobId) {
        openJobDrawer(targetJobId);
      }
    });
  }

  const btnDismissStrip = $("btnDismissStatusStrip");
  if (btnDismissStrip) {
    btnDismissStrip.addEventListener("click", () => {
      state.statusStripDismissed = true;
      renderStatusStrip();
    });
  }

  window.addEventListener("online", () => {
    state.browserOnline = true;
    renderStatusStrip();
    ensureBackgroundPrCiPolling(true);
  });
  window.addEventListener("offline", () => {
    state.browserOnline = false;
    renderStatusStrip();
  });

  document.addEventListener("click", (e) => {
    const cveBtn = e.target.closest("[data-cve]");
    if (cveBtn && cveBtn.dataset.cve) {
      e.stopPropagation();
      openCveDrawer(cveBtn.dataset.cve);
      return;
    }
    const jobBtn = e.target.closest("[data-job]");
    if (jobBtn && jobBtn.dataset.job) {
      e.stopPropagation();
      openJobDrawer(jobBtn.dataset.job);
    }
  });

  $("btnCloseDrawer").addEventListener("click", closeDrawer);
  $("cveBackdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (isModalOpen()) {
        closeActiveModal(null);
      } else if (state.drawerMode) {
        closeDrawer();
      }
      return;
    }
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    const inField = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") || (e.key === "/" && !inField && !state.drawerMode)) {
      const searchEl = $("repoSearch");
      if (searchEl) {
        e.preventDefault();
        if (state.selectedProject) closeProject();
        searchEl.focus();
        searchEl.select();
      }
    }
  });

  window.addEventListener("hashchange", syncRouteFromHash);
  document.addEventListener("click", (e) => {
    if (!window.pywebview || !window.pywebview.api || typeof window.pywebview.api.open_external_url !== "function") {
      return;
    }
    const anchor = e.target.closest("a[href]");
    if (!anchor) return;
    const href = anchor.getAttribute("href") || "";
    if ((anchor.target === "_blank" || anchor.rel.includes("external")) && /^https?:\/\//i.test(href)) {
      e.preventDefault();
      window.pywebview.api.open_external_url(href);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      if (state.drawerMode === "job" && state.currentJobId) {
        openJobDrawer(state.currentJobId);
      }
      ensureBackgroundPrCiPolling(true);
    }
  });
}

function hasNativeDesktopPicker() {
  return Boolean(
    typeof window !== "undefined" &&
      window.pywebview &&
      window.pywebview.api &&
      typeof window.pywebview.api.pick_folder === "function"
  );
}

async function loadVersionBadge() {
  try {
    const resp = await fetch("/api/version");
    if (!resp.ok) return;
    const info = await resp.json();
    const el = $("appVersionBadge");
    if (el && info && info.version) {
      el.textContent = `v${info.version}`;
      el.classList.remove("is-hidden");
    }
  } catch (_err) {
    // Non-fatal
  }
}

function safeBrowserStorage(kind) {
  try {
    return window[kind];
  } catch (_err) {
    return { getItem: () => null, setItem: () => {} };
  }
}

// Brand intro animation: plays over the UI and never waits for (or blocks) data loading.
playIntro({
  document,
  localStore: safeBrowserStorage("localStorage"),
  sessionStore: safeBrowserStorage("sessionStorage"),
  reducedMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  search: window.location.search,
  random: Math.random,
  setTimeout: window.setTimeout.bind(window),
  logoRect: () => {
    const logo = document.querySelector(".brand-logo");
    return logo ? logo.getBoundingClientRect() : null;
  },
});

bindEvents();
loadVersionBadge();
loadSnapshot().then(connectSSE);
