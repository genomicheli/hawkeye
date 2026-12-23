/* Hawkeye custom modal dialogs and non-blocking toast notifications (zero native alert/confirm/prompt) */

import { archeryIcon } from "./badges.js";
import { escapeHtml } from "./format.js";

const byId = (id) => document.getElementById(id);

let _modalResolve = null;

export function isModalOpen() {
  return Boolean(_modalResolve);
}

export function closeActiveModal(result = null) {
  const modal = byId("hwkModal");
  const backdrop = byId("hwkModalBackdrop");
  if (modal) modal.classList.add("is-hidden");
  if (backdrop) backdrop.classList.add("is-hidden");
  const fn = _modalResolve;
  _modalResolve = null;
  if (fn) fn(result);
}

export function showToast(message, tone = "info", durationMs = 6000) {
  const host = byId("hwkToasts");
  if (!host) return;
  const el = document.createElement("div");
  el.className = `hwk-toast${tone === "error" ? " is-error" : ""}`;
  el.innerHTML = `<span>${escapeHtml(message)}</span><button type="button" class="hwk-toast-close" aria-label="Cerrar aviso">×</button>`;
  const remove = () => el.remove();
  el.querySelector(".hwk-toast-close").addEventListener("click", remove);
  host.appendChild(el);
  if (durationMs > 0) setTimeout(remove, durationMs);
}

export function openModal({
  kicker = "CONFIRMACIÓN",
  title = "",
  body = "",
  note = "",
  fields = [],
  confirmLabel = "Confirmar",
  confirmArchery = null,
  cancelLabel = "Cancelar",
  danger = false,
  hideCancel = false,
  onMount = null,
}) {
  if (_modalResolve) closeActiveModal(null);
  return new Promise((resolve) => {
    _modalResolve = resolve;
    const modal = byId("hwkModal");
    const backdrop = byId("hwkModalBackdrop");
    const form = byId("hwkModalForm");
    const bodyEl = byId("hwkModalBody");
    const actionsEl = byId("hwkModalActions");

    modal.classList.toggle("is-danger", Boolean(danger));
    byId("hwkModalKicker").textContent = kicker;
    byId("hwkModalTitle").textContent = title;

    const parts = [];
    if (body) parts.push(`<p class="hwk-modal-text">${escapeHtml(body)}</p>`);
    if (note) parts.push(`<p class="hwk-modal-note">${escapeHtml(note)}</p>`);

    fields.forEach((f, idx) => {
      const fid = `hwkField_${idx}`;
      if (f.type === "checkbox") {
        parts.push(`
          <div class="hwk-field hwk-field-check" data-field-name="${escapeHtml(f.name)}">
            <label class="hwk-check-label" for="${fid}">
              <input id="${fid}" name="${escapeHtml(f.name)}" type="checkbox" ${f.checked ? "checked" : ""} />
              <span>${escapeHtml(f.label)}</span>
            </label>
            ${f.hint ? `<span class="hwk-field-hint">${escapeHtml(f.hint)}</span>` : ""}
          </div>
        `);
        return;
      }
      const chipsHtml =
        f.chips && f.chips.length > 0
          ? `<div class="hwk-chips" data-chips-for="${fid}">
               ${f.chips
                 .map((ch) => {
                   const val = typeof ch === "string" ? ch : ch.value;
                   const lbl = typeof ch === "string" ? ch : ch.label;
                   const sel = (f.value || "") === val ? " is-selected" : "";
                   return `<button type="button" class="hwk-chip${sel}" data-chip-val="${escapeHtml(val)}">${escapeHtml(lbl)}</button>`;
                 })
                 .join("")}
             </div>`
          : `<div class="hwk-chips" data-chips-for="${fid}"></div>`;
      parts.push(`
        <div class="hwk-field" data-field-name="${escapeHtml(f.name)}">
          <label for="${fid}">${escapeHtml(f.label)}</label>
          ${chipsHtml}
          <input
            id="${fid}"
            name="${escapeHtml(f.name)}"
            type="text"
            value="${escapeHtml(f.value || "")}"
            placeholder="${escapeHtml(f.placeholder || "")}"
            autocomplete="off"
            spellcheck="false"
          />
          <span class="hwk-field-hint">${f.hint ? escapeHtml(f.hint) : ""}</span>
        </div>
      `);
    });
    bodyEl.innerHTML = parts.join("");

    const confirmInner = confirmArchery
      ? `${archeryIcon(confirmArchery)}<span class="btn-label">${escapeHtml(confirmLabel)}</span>`
      : escapeHtml(confirmLabel);
    actionsEl.innerHTML = `
      ${hideCancel ? "" : `<button type="button" class="btn-secondary" id="hwkModalCancel">${escapeHtml(cancelLabel)}</button>`}
      <button type="submit" class="btn-primary${confirmArchery ? " btn-archery" : ""}" id="hwkModalConfirm">${confirmInner}</button>
    `;

    const confirmBtn = byId("hwkModalConfirm");
    const inputs = fields.map((f, idx) => ({ spec: f, el: byId(`hwkField_${idx}`) }));

    const syncValidity = () => {
      let valid = true;
      for (const { spec, el } of inputs) {
        if (!el || spec.type === "checkbox") continue;
        const v = el.value.trim();
        if (spec.required && !v) valid = false;
        const expectedExact = spec.mustMatch !== undefined ? spec.mustMatch : spec.exactMatch;
        if (expectedExact !== undefined && v !== expectedExact) valid = false;
        if (spec.pattern && v && !spec.pattern.test(v)) valid = false;
        const chipGroup = bodyEl.querySelector(`[data-chips-for="${el.id}"]`);
        if (chipGroup) {
          chipGroup.querySelectorAll(".hwk-chip").forEach((c) => {
            c.classList.toggle("is-selected", c.dataset.chipVal === v);
          });
        }
      }
      confirmBtn.disabled = !valid;
    };

    inputs.forEach(({ spec, el }) => {
      if (!el) return;
      el.addEventListener(spec.type === "checkbox" ? "change" : "input", syncValidity);
    });
    bodyEl.onclick = (ev) => {
      const chip = ev.target.closest(".hwk-chip");
      if (!chip || !bodyEl.contains(chip)) return;
      const targetId = chip.parentElement && chip.parentElement.dataset.chipsFor;
      const inp = targetId ? byId(targetId) : null;
      if (inp) {
        inp.value = chip.dataset.chipVal;
        syncValidity();
        inp.focus();
      }
    };

    const cancelBtn = byId("hwkModalCancel");
    if (cancelBtn) cancelBtn.onclick = () => closeActiveModal(null);
    byId("hwkModalClose").onclick = () => closeActiveModal(null);
    backdrop.onclick = () => closeActiveModal(null);
    form.onsubmit = (e) => {
      e.preventDefault();
      syncValidity();
      if (confirmBtn.disabled) return;
      const values = {};
      for (const { spec, el } of inputs) {
        values[spec.name] = el
          ? spec.type === "checkbox"
            ? Boolean(el.checked)
            : el.value.trim()
          : "";
      }
      closeActiveModal(values);
    };

    if (typeof onMount === "function") {
      onMount({ bodyEl, inputs, confirmBtn, syncValidity });
    }
    syncValidity();
    backdrop.classList.remove("is-hidden");
    modal.classList.remove("is-hidden");
    setTimeout(() => {
      const firstText = inputs.find((i) => i.el && i.spec.type !== "checkbox");
      if (firstText) {
        firstText.el.focus();
        firstText.el.select();
      } else {
        confirmBtn.focus();
      }
    }, 20);
  });
}

export async function uiConfirm(opts) {
  const res = await openModal(opts);
  return res !== null;
}

export async function uiPrompt({
  label = "Valor",
  value = "",
  placeholder = "",
  required = false,
  hint = "",
  ...rest
}) {
  const res = await openModal({
    ...rest,
    fields: [{ name: "value", label, value, placeholder, required, hint }],
  });
  return res ? res.value : null;
}
