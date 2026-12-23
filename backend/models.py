from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["ALTO", "MEDIO", "BAJO", "AL_DIA", "DESCONOCIDO", "INTERNA", "FIJADA"]


class VulnerabilityRef(BaseModel):
    id: str  # Prefer CVE-YYYY-NNNN when available, otherwise GHSA / PYSEC
    cve_id: str | None = None
    aliases: list[str] = Field(default_factory=list)
    summary: str = ""
    severity: str = "UNKNOWN"  # CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    cvss_score: float | None = None
    fixed_version: str | None = None
    source: str = "osv"  # osv | nvd
    official_url: str | None = None
    affected_component: str = ""
    package_name: str | None = None
    installed_version: str | None = None
    ecosystem: str | None = None
    parent_package: str | None = None
    component_type: Literal["dependency", "docker"] = "dependency"
    is_transitive: bool = False
    manifest_file: str | None = None
    subproject: str | None = None


class DependencyItem(BaseModel):
    name: str
    ecosystem: str  # npm, PyPI, Maven, Go, Cargo
    current_version: str
    spec_raw: str
    latest_version: str | None = None
    newer_versions: list[str] = Field(default_factory=list)
    version_published_at: dict[str, str] = Field(default_factory=dict)
    cooldown_skipped_version: str | None = None
    cooldown_days_applied: int = 0
    status: Literal["outdated", "up_to_date", "pinned", "unknown"] = "unknown"
    risk: RiskLevel = "DESCONOCIDO"
    is_dev: bool = False
    pinned: bool = False
    pin_reason: str | None = None
    peer_blocked: bool = False
    peer_blocker: str | None = None
    deprecated: bool = False
    deprecated_reason: str | None = None
    yanked: bool = False
    manifest_file: str
    subproject: str | None = None
    vulnerabilities: list[VulnerabilityRef] = Field(default_factory=list)
    registry_url: str | None = None
    group_name: str | None = None
    group_atomic: bool = False
    group_members: list[str] = Field(default_factory=list)


class DockerImageItem(BaseModel):
    service: str
    image: str  # e.g., quay.io/keycloak/keycloak
    registry: str  # docker.io, quay.io, ghcr.io, local
    namespace: str
    repository: str
    current_tag: str
    latest_tag: str | None = None
    newer_tags: list[str] = Field(default_factory=list)
    tag_published_at: dict[str, str] = Field(default_factory=dict)
    cooldown_skipped_tag: str | None = None
    cooldown_days_applied: int = 0
    status: Literal["outdated", "up_to_date", "internal", "pinned", "unknown"] = "unknown"
    risk: RiskLevel = "DESCONOCIDO"
    pinned: bool = False
    pin_reason: str | None = None
    source_file: str
    version_source: str | None = None  # e.g., versions.env (KEYCLOAK_IMAGE_TAG)
    subproject: str | None = None
    is_base_image: bool = False
    vulnerabilities: list[VulnerabilityRef] = Field(default_factory=list)
    registry_url: str | None = None
    group_name: str | None = None
    group_atomic: bool = False
    group_members: list[str] = Field(default_factory=list)
    note: str | None = None
    eol_date: str | None = None
    is_eol: bool = False
    eol_days_left: int | None = None
    is_lts: bool = False
    eol_url: str | None = None
    digest_pinned: bool = False
    compose_profiles: list[str] = Field(default_factory=list)
    is_dev_service: bool = False
    requires_migration: bool = False
    migration_reason: str | None = None
    migration_strategy: str | None = None
    migration_testable: bool = False
    migration_runbook: str | None = None


class VersionDriftOccurrence(BaseModel):
    subproject: str | None = None
    source_file: str
    version: str


class VersionDriftItem(BaseModel):
    kind: Literal["dep", "docker"]
    ecosystem: str
    component: str
    versions: list[str] = Field(default_factory=list)
    occurrences: list[VersionDriftOccurrence] = Field(default_factory=list)


class VexRuleStatus(BaseModel):
    id: str
    component: str | None = None
    reason: str
    expires: str | None = None
    subproject: str | None = None
    is_expired: bool = False
    days_left: int | None = None


class ProjectReport(BaseModel):
    name: str
    path: str
    workspace_root: str | None = None
    is_composite: bool = False  # True for multi-repo directory stacks
    subprojects: list[str] = Field(default_factory=list)
    ecosystems: list[str] = Field(default_factory=list)
    git_branch: str | None = None
    git_last_commit: str | None = None
    git_last_commit_date: str | None = None
    git_remote_url: str | None = None
    git_host: Literal["github", "gitlab", "local", "other"] = "local"
    git_owners: list[str] = Field(default_factory=list)
    dependencies: list[DependencyItem] = Field(default_factory=list)
    docker_images: list[DockerImageItem] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityRef] = Field(default_factory=list)
    version_drifts: list[VersionDriftItem] = Field(default_factory=list)
    transitive_packages_scanned: int = 0
    transitive_vuln_count: int = 0
    pinned_count: int = 0
    eol_count: int = 0
    outdated_deps_count: int = 0
    outdated_docker_count: int = 0
    vuln_count: int = 0
    critical_vuln_count: int = 0
    suppressed_vuln_count: int = 0
    vex_rules: list[VexRuleStatus] = Field(default_factory=list)
    last_scanned: str | None = None
    scan_error: str | None = None


class CveReference(BaseModel):
    url: str
    tags: list[str] = Field(default_factory=list)
    source: str | None = None


class CveAffectedProduct(BaseModel):
    vendor: str | None = None
    product: str
    versions: list[str] = Field(default_factory=list)


class CveOfficialRecord(BaseModel):
    id: str
    cve_id: str | None = None
    source_authority: str = "CVE.org / NVD"
    status: str = "PUBLISHED"
    assigner: str | None = None
    title: str | None = None
    description: str = ""
    published: str | None = None
    last_modified: str | None = None
    cvss_version: str | None = None
    cvss_score: float | None = None
    cvss_severity: str = "UNKNOWN"
    cvss_vector: str | None = None
    cvss_metrics: dict[str, Any] = Field(default_factory=dict)
    cwes: list[str] = Field(default_factory=list)
    cisa_kev: bool = False
    cisa_kev_date: str | None = None
    cisa_required_action: str | None = None
    affected: list[CveAffectedProduct] = Field(default_factory=list)
    references: list[CveReference] = Field(default_factory=list)
    official_cve_url: str | None = None
    official_nvd_url: str | None = None
    official_osv_url: str | None = None
    fetched_at: str
