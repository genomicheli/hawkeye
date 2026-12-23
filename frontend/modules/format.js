/* Pure formatting, ecosystem, lockfile, and contract helper functions (native ES module, zero deps) */

export const AUTO_BUMP_ECOSYSTEMS = new Set(["PyPI", "npm", "Go", "Cargo", "GitHub Actions"]);

export const PATCHABLE_TRANSITIVE_LOCKFILES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "uv.lock",
  "poetry.lock",
  "go.sum",
  "go.mod",
  "cargo.lock",
]);

export const SAFE_TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function isAutoBumpEcosystem(eco) {
  return AUTO_BUMP_ECOSYSTEMS.has(eco);
}

export function lockfileBasename(manifestFile) {
  if (!manifestFile) return "";
  return String(manifestFile).split("/").pop().toLowerCase();
}

export function parseVulnPkgAndVersion(v) {
  let pkg = (v && v.package_name) || "";
  let ver = (v && v.installed_version) || "";
  if (!pkg && v && v.affected_component) {
    const raw = String(v.affected_component);
    const atIdx = raw.lastIndexOf("@");
    if (atIdx > 0) {
      pkg = raw.slice(0, atIdx);
      ver = ver || raw.slice(atIdx + 1);
    } else {
      pkg = raw.split(":")[0];
    }
  }
  return { pkg, ver };
}

export function defaultVexExpiryIso(days = 90, nowMs = Date.now()) {
  const dt = new Date(nowMs + days * 86400000);
  return dt.toISOString().slice(0, 10);
}

export function inferEcosystemFromLockfile(manifestFile) {
  const base = lockfileBasename(manifestFile);
  if (base === "package-lock.json" || base === "pnpm-lock.yaml" || base === "yarn.lock") return "npm";
  if (base === "uv.lock" || base === "poetry.lock") return "PyPI";
  if (base === "go.sum" || base === "go.mod") return "Go";
  if (base === "cargo.lock") return "Cargo";
  return "npm";
}

export function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function safeExternalUrl(raw) {
  if (raw === null || raw === undefined) return "";
  const cleaned = String(raw).trim();
  if (!cleaned) return "";
  if (/^https?:\/\/[^\s<>"']+$/i.test(cleaned)) {
    return cleaned;
  }
  return "";
}

export function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("es-AR", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  }).format(d);
}

export function formatDay(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("es-AR", {
    day: "2-digit",
    month: "short",
    year: "numeric",
  }).format(d);
}

export function isDeployableContract(c) {
  if (!c || !c.deploy) return false;
  if (c.deploy.command) return true;
  return ["ssh_compose", "ssh_docker_load", "github_release"].includes(c.deploy.method);
}

export function formatDeployTag(rawTag, contract) {
  const t = String(rawTag || "").trim();
  if (!t || !contract || !contract.deploy) return t;
  if (contract.deploy.strip_tag_prefix && contract.deploy.method !== "github_release") {
    const pfx = (contract.release && contract.release.tag_prefix) || "v";
    if (pfx && t.startsWith(pfx) && t.length > pfx.length) return t.slice(pfx.length);
  }
  return t;
}

const _SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };

function _parseNumericSemverParts(raw) {
  if (!raw) return null;
  const clean = String(raw).trim().replace(/^[vV]/, "");
  const m = clean.match(/^(\d+(?:\.\d+)*)(?:[-+._]?(.+))?$/);
  if (!m) return null;
  return {
    nums: m[1].split(".").map((n) => Number(n)),
    pre: m[2] || "",
  };
}

export function compareLooseSemver(a, b) {
  const pa = _parseNumericSemverParts(a);
  const pb = _parseNumericSemverParts(b);
  if (!pa && !pb) return String(a || "").localeCompare(String(b || ""));
  if (!pa) return -1;
  if (!pb) return 1;
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const na = pa.nums[i] ?? 0;
    const nb = pb.nums[i] ?? 0;
    if (na !== nb) return na > nb ? 1 : -1;
  }
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && !pb.pre) return -1;
  return pa.pre.localeCompare(pb.pre);
}

export function pickHighestFixedVersion(vulns, installedVersion = "") {
  const instParsed = _parseNumericSemverParts(installedVersion);
  let best = null;
  for (const v of vulns || []) {
    const fx = v && v.fixed_version ? String(v.fixed_version).trim() : "";
    if (!fx) continue;
    if (instParsed && _parseNumericSemverParts(fx) && compareLooseSemver(fx, installedVersion) <= 0) {
      continue;
    }
    if (best === null || compareLooseSemver(fx, best) > 0) {
      best = fx;
    }
  }
  return best;
}

export function groupVulnerabilitiesByComponent(vulns) {
  const map = new Map();
  for (const v of vulns || []) {
    const key = [
      v.component_type || "dependency",
      v.subproject || "",
      v.manifest_file || "",
      v.affected_component || "",
      v.is_transitive ? "trans" : "direct",
    ].join("::");
    if (!map.has(key)) {
      const { pkg, ver } = parseVulnPkgAndVersion(v);
      map.set(key, {
        key,
        affected_component: v.affected_component || pkg,
        package_name: pkg,
        installed_version: ver,
        ecosystem: v.ecosystem || null,
        parent_package: v.parent_package || null,
        component_type: v.component_type || "dependency",
        is_transitive: Boolean(v.is_transitive),
        manifest_file: v.manifest_file || null,
        subproject: v.subproject || null,
        vulns: [],
      });
    }
    const grp = map.get(key);
    if (!grp.parent_package && v.parent_package) grp.parent_package = v.parent_package;
    if (!grp.ecosystem && v.ecosystem) grp.ecosystem = v.ecosystem;
    grp.vulns.push(v);
  }

  const groups = [];
  for (const grp of map.values()) {
    grp.vulns.sort(
      (a, b) =>
        (_SEV_ORDER[a.severity] ?? 4) - (_SEV_ORDER[b.severity] ?? 4) ||
        (b.cvss_score ?? 0) - (a.cvss_score ?? 0) ||
        String(a.id).localeCompare(String(b.id))
    );
    grp.topSeverity = grp.vulns[0].severity || "UNKNOWN";
    grp.maxCvss = grp.vulns.reduce(
      (mx, x) => (x.cvss_score !== null && x.cvss_score !== undefined && x.cvss_score > mx ? x.cvss_score : mx),
      0
    );
    grp.highestFixedVersion = pickHighestFixedVersion(grp.vulns, grp.installed_version);
    groups.push(grp);
  }

  groups.sort(
    (a, b) =>
      (_SEV_ORDER[a.topSeverity] ?? 4) - (_SEV_ORDER[b.topSeverity] ?? 4) ||
      b.maxCvss - a.maxCvss ||
      b.vulns.length - a.vulns.length ||
      String(a.affected_component).localeCompare(String(b.affected_component))
  );
  return groups;
}
