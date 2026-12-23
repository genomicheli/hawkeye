/* Pure HTML badge, pill, archery SVG icon, and lifecycle stepper renderers */

import { escapeHtml, isDeployableContract } from "./format.js";
import { computeJobStepperSteps } from "./jobs-logic.js";

export function riskBadge(status, risk) {
  if (status === "pinned" || risk === "FIJADA") {
    return `<span class="pill pill-ok">Fijada</span>`;
  }
  if (status === "internal" || risk === "INTERNA") {
    return `<span class="pill pill-ok">Interna</span>`;
  }
  if (status === "up_to_date" || risk === "AL_DIA") {
    return `<span class="pill pill-ok">Al día</span>`;
  }
  if (status === "outdated") {
    if (risk === "ALTO") return `<span class="pill pill-update">Major · ALTO</span>`;
    if (risk === "MEDIO") return `<span class="pill pill-minor">Minor · MEDIO</span>`;
    return `<span class="pill pill-minor">Patch · BAJO</span>`;
  }
  return `<span class="pill pill-ok">Sin datos</span>`;
}

export function jobStatusBadge(status, prStatus = null, job = null, contract = null) {
  if (status === "pr_opened") {
    if (!prStatus || prStatus._loading) {
      return `<span class="pill pill-minor">Verificando CI…</span>`;
    }
    if (!prStatus._error) {
      if (prStatus.ci_state === "pending") {
        return `<span class="pill pill-minor">Esperando CI</span>`;
      }
      if (prStatus.ci_state === "failed") {
        return `<span class="pill pill-vuln">CI falló</span>`;
      }
      if (prStatus.can_merge) {
        return `<span class="pill pill-brand">Listo p/ merge</span>`;
      }
    }
  }
  if (status === "merged") {
    const noDeployNeeded =
      Boolean(job && job.deploy_not_needed) || Boolean(contract && !isDeployableContract(contract));
    if (noDeployNeeded) {
      return `<span class="pill pill-ok" title="PR mergeado · no requiere despliegue">Finalizado</span>`;
    }
    if (prStatus && prStatus.post_merge_ci) {
      if (prStatus.post_merge_ci.state === "pending") {
        return `<span class="pill pill-minor">Esperando CI</span>`;
      }
      if (prStatus.post_merge_ci.state === "failed") {
        return `<span class="pill pill-vuln">Build main falló</span>`;
      }
    }
  }
  const map = {
    queued: `<span class="pill pill-ok">En cola</span>`,
    running: `<span class="pill pill-minor">Ejecutando</span>`,
    passed: `<span class="pill pill-update">Aprobado</span>`,
    committed: `<span class="pill pill-update">Rama guardada</span>`,
    pr_opened: `<span class="pill pill-update">PR abierto</span>`,
    merged: `<span class="pill pill-ok">PR mergeado</span>`,
    deploy_queued: `<span class="pill pill-ok">Deploy en cola</span>`,
    deploying: `<span class="pill pill-minor">Desplegando…</span>`,
    deployed: `<span class="pill pill-ok">Desplegado</span>`,
    deploy_failed: `<span class="pill pill-vuln">Deploy falló</span>`,
    failed: `<span class="pill pill-vuln">Falló</span>`,
    discarded: `<span class="pill pill-ok">Descartado</span>`,
  };
  return map[status] || `<span class="pill pill-ok">${escapeHtml(status)}</span>`;
}

export function ciStatePill(ciState, mergeable) {
  if (mergeable === "CONFLICTING") return `<span class="pill pill-vuln">Conflictos de merge</span>`;
  const map = {
    passed: `<span class="pill pill-ok">CI en verde</span>`,
    no_checks: `<span class="pill pill-ok">Sin checks CI</span>`,
    pending: `<span class="pill pill-minor">CI corriendo…</span>`,
    failed: `<span class="pill pill-vuln">CI fallido</span>`,
    merged: `<span class="pill pill-ok">PR mergeado</span>`,
    closed: `<span class="pill pill-ok">PR cerrado</span>`,
  };
  return map[ciState] || `<span class="pill pill-ok">${escapeHtml(ciState || "Consultando…")}</span>`;
}

export function checkStatePill(st) {
  if (st === "passed" || st === "skipped") {
    return `<span class="pill pill-ok">${st === "skipped" ? "Omitido" : "OK"}</span>`;
  }
  if (st === "failed") return `<span class="pill pill-vuln">Falló</span>`;
  return `<span class="pill pill-minor">Corriendo</span>`;
}

export function doctorStatusPill(status) {
  if (status === "ok") return `<span class="pill pill-ok">OK</span>`;
  if (status === "error") return `<span class="pill pill-vuln">Error</span>`;
  return `<span class="pill pill-minor">Aviso</span>`;
}

export function archeryIcon(kind) {
  const common =
    'class="ico-arch ico-arch-' +
    kind +
    '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
  if (kind === "commit") {
    return `<svg ${common}>
      <g transform="rotate(36 12 12)">
        <g class="arch-arrow">
          <line x1="12" y1="16.5" x2="12" y2="5.2" />
          <polyline points="9.2 8 12 4.8 14.8 8" />
          <polyline points="10.2 14.8 12 13.2 13.8 14.8" />
        </g>
        <path class="arch-quiver" d="M8.3 11.4 L10 20.1 C10.2 21 13.8 21 14 20.1 L15.7 11.4 Z" fill="currentColor" fill-opacity="0.14" />
        <line x1="7.8" y1="11.4" x2="16.2" y2="11.4" />
        <line x1="9.2" y1="14.9" x2="14.8" y2="14.9" stroke-opacity="0.7" />
      </g>
    </svg>`;
  }
  if (kind === "pr") {
    return `<svg ${common}>
      <g transform="rotate(-45 12 12)">
        <path class="arch-limb" d="M9.5 3.6 C16.6 6.8 16.6 17.2 9.5 20.4" />
        <path class="arch-string" d="M9.5 3.6 L9.5 12 L9.5 20.4" />
      </g>
    </svg>`;
  }
  if (kind === "merge") {
    return `<svg ${common}>
      <g transform="rotate(-45 12 12)">
        <path class="arch-limb" d="M9.5 3.6 C16.6 6.8 16.6 17.2 9.5 20.4" />
        <path class="arch-string" d="M9.5 3.6 L9.5 12 L9.5 20.4" />
        <g class="arch-arrow">
          <line x1="9.5" y1="12" x2="20.6" y2="12" />
          <polyline points="17.8 9.2 21 12 17.8 14.8" />
          <polyline points="11 10.6 9.3 12 11 13.4" />
        </g>
      </g>
    </svg>`;
  }
  return `<svg ${common}>
    <g transform="rotate(-45 12 12)">
      <path class="arch-limb" d="M9.5 3.6 C16.6 6.8 16.6 17.2 9.5 20.4" />
      <path class="arch-string" d="M9.5 3.6 L9.5 12 L9.5 20.4" />
      <g class="arch-arrow">
        <line x1="9.5" y1="12" x2="20.6" y2="12" />
        <polyline points="17.8 9.2 21 12 17.8 14.8" />
        <polyline points="11 10.6 9.3 12 11 13.4" />
      </g>
    </g>
  </svg>`;
}

export function renderJobStepperHtml(job, prSt = null, contract = null) {
  const steps = computeJobStepperSteps(job, prSt, contract);
  return `
    <ol class="job-stepper" aria-label="Progreso del hilo">
      ${steps
        .map((step, idx) => {
          const mark = step.state === "done" ? "✓" : step.state === "failed" ? "!" : String(idx + 1);
          return `
            <li class="job-step is-${step.state}">
              <div class="job-step-head">
                <span class="job-step-num" aria-hidden="true">${mark}</span>
                <span class="job-step-label">${escapeHtml(step.label)}</span>
              </div>
              ${step.sub ? `<span class="job-step-sub">${escapeHtml(step.sub)}</span>` : ""}
            </li>
          `;
        })
        .join("")}
    </ol>
  `;
}
