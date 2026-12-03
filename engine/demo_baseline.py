"""
Demo baseline restore
=====================
A demonstration raises the target's limits every time it runs (800Mi -> 1600Mi -> 3200Mi ...), so
after a few runs the faults no longer bite. This module puts the demo target back to a fixed
baseline once the system has been quiet for a while, so the same fault can be shown again.

It is a demo convenience, OFF unless DEMO_BASELINE_RESET=true, and deliberately narrow:
  - only the allowlisted target's memory limit, CPU limit and allowlisted feature flags;
  - only when the system mode is ACTIVE, no remediation run is open and no chaos fault is live;
  - only after DEMO_BASELINE_RESET_HOURS (default 2) without any incident or run activity;
  - the manifest is committed on REMEDIATION_BASE_BRANCH, which must be set explicitly: the
    repository's default branch is never written;
  - the cluster is changed with the same guarded JSON patch as a deployment (test, then replace).

Both sides are compared with the baseline on every call and only differences are written, so a
call that is repeated, or that failed half way, is safe to run again.
"""
import datetime
import logging
import re

from engine import deployer as dep
from engine import k8s_chaos
from engine.github_gateway import GitHubError, configured_base_branch
from engine.patch_diff import PatchDiffError, locate_container_scalar, splice_scalar
from engine.patch_safety import FEATURE_FLAGS, TARGET_MANIFEST

logger = logging.getLogger("autofixops.demo_baseline")

DEFAULT_MEMORY = "800Mi"
DEFAULT_CPU = "500m"
DEFAULT_HOURS = 2.0
CONTAINER = "target-app"
_MEMORY = re.compile(r"^[1-9][0-9]{0,4}(Mi|Gi)$")
_CPU = re.compile(r"^([1-9][0-9]{0,3}m|[1-4])$")


class BaselineSkipped(Exception):
    """The restore did not run. `code` says why (stable, for logs and tests)."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


def enabled(env) -> bool:
    return str(env.get("DEMO_BASELINE_RESET", "false")).strip().lower() in ("1", "true", "yes")


def settings(env) -> dict:
    """Validated baseline values and the quiet period. Raises BaselineSkipped(CONFIG_INVALID)."""
    memory = (env.get("DEMO_BASELINE_MEMORY_LIMIT") or DEFAULT_MEMORY).strip()
    cpu = (env.get("DEMO_BASELINE_CPU_LIMIT") or DEFAULT_CPU).strip()
    if not _MEMORY.match(memory):
        raise BaselineSkipped("CONFIG_INVALID", f"DEMO_BASELINE_MEMORY_LIMIT {memory[:20]!r} must look like 800Mi or 1Gi")
    if not _CPU.match(cpu):
        raise BaselineSkipped("CONFIG_INVALID", f"DEMO_BASELINE_CPU_LIMIT {cpu[:20]!r} must look like 500m or 1")
    try:
        hours = float(env.get("DEMO_BASELINE_RESET_HOURS", DEFAULT_HOURS))
    except (TypeError, ValueError):
        raise BaselineSkipped("CONFIG_INVALID", "DEMO_BASELINE_RESET_HOURS is not a number")
    if not 0.05 <= hours <= 168:
        raise BaselineSkipped("CONFIG_INVALID", "DEMO_BASELINE_RESET_HOURS must be between 0.05 and 168")
    return {"memory": memory, "cpu": cpu, "quiet_s": int(hours * 3600)}


def _target(env):
    from engine.telemetry import DEFAULT_WORKLOAD

    try:
        cfg = dep.deploy_config(env)                      # needs DEPLOY_MODE=kubectl
        target = dep.Target(env.get("TARGET_NAMESPACE", "autofixops"), env.get("TARGET_WORKLOAD", DEFAULT_WORKLOAD),
                            CONTAINER, "memory", "0", "0")
        dep.check_allowed(cfg, target)
    except dep.DeployBlocked as exc:
        raise BaselineSkipped(exc.code, exc.detail)
    return cfg, target


def last_activity(db) -> tuple:
    """(latest incident/run timestamp or None, number of remediation runs still open)."""
    from api.models import Incident, RemediationRun
    from engine.remediation_workflow import FINAL_STAGES
    from sqlalchemy import func

    stamps = list(db.query(func.max(Incident.created_at), func.max(Incident.updated_at)).one())
    stamps += list(db.query(func.max(RemediationRun.created_at), func.max(RemediationRun.updated_at),
                            func.max(RemediationRun.finished_at)).one())
    open_runs = db.query(RemediationRun).filter(RemediationRun.stage.notin_(list(FINAL_STAGES))).count()
    stamps = [s for s in stamps if s is not None]
    return (max(stamps) if stamps else None), open_runs


# ─── The two sides ───

def _manifest_fields(want: dict) -> list:
    fields = [(("resources", "limits", "memory"), want["memory"]), (("resources", "limits", "cpu"), want["cpu"])]
    return fields + [(("env", ("name", flag), "value"), "true") for flag in sorted(FEATURE_FLAGS)]


def baseline_manifest(text: str, want: dict) -> tuple:
    """(manifest text with the baseline values, {field: [old, new]} of what changed)."""
    changed = {}
    for path, value in _manifest_fields(want):
        try:
            span = locate_container_scalar(text, path)
        except PatchDiffError as exc:
            if exc.code == "CURRENT_VALUE_MISSING" and path[0] == "env":
                continue                                  # the flag is not in this manifest: nothing to restore
            raise
        if span["value"] != value:
            name = path[1][1] if path[0] == "env" else path[-1]
            changed[name] = [span["value"], value]
            text = splice_scalar(text, span, value)
    return text, changed


def restore_github(gateway, env, want: dict) -> dict:
    branch = configured_base_branch(env)
    if not branch:
        raise BaselineSkipped("BASE_BRANCH_REQUIRED", "REMEDIATION_BASE_BRANCH must be set; the default branch is never written")
    head = gateway.branch_head(branch)
    if not head:
        raise BaselineSkipped("BASE_BRANCH_MISSING", f"branch {branch!r} does not exist")
    raw, blob = gateway.get_file(TARGET_MANIFEST, head)
    text, changed = baseline_manifest(bytes(raw).decode("utf-8"), want)
    if not changed:
        return {"branch": branch, "changed": {}, "commit_sha": None}
    summary = ", ".join(f"{k} {old} -> {new}" for k, (old, new) in sorted(changed.items()))
    commit = gateway.put_file(TARGET_MANIFEST, text.encode("utf-8"), blob, branch,
                              f"chore(demo): restore target baseline ({summary})\n\n"
                              "Automatic demo housekeeping by AutoFixOps (engine/demo_baseline.py): "
                              "no incident or remediation activity for the configured quiet period.")
    return {"branch": branch, "changed": changed, "commit_sha": commit}


def restore_cluster(cfg, target, kube_runner, want: dict) -> dict:
    kube = dep.Kubectl(cfg, kube_runner)
    live = kube.get_deployment(target)
    index = dep.container_index(live, target.container)
    base = f"/spec/template/spec/containers/{index}"
    ops, changed = [{"op": "test", "path": f"{base}/name", "value": target.container}], {}
    for resource in ("memory", "cpu"):
        current = dep.live_limit(live, index, resource)
        if current is not None and current != want[resource]:
            changed[resource] = [current, want[resource]]
            ops += [{"op": "test", "path": f"{base}/resources/limits/{resource}", "value": current},
                    {"op": "replace", "path": f"{base}/resources/limits/{resource}", "value": want[resource]}]
    for flag, current in sorted(dep.live_flags(live, index).items()):
        at = dep.env_index(live, index, flag)
        if at is not None and current != "true":
            changed[flag] = [current, "true"]
            ops += [{"op": "test", "path": f"{base}/env/{at}/name", "value": flag},
                    {"op": "test", "path": f"{base}/env/{at}/value", "value": current},
                    {"op": "replace", "path": f"{base}/env/{at}/value", "value": "true"}]
    if not changed:
        return {"changed": {}, "rollout_ok": None}
    for dry_run in (True, False):
        result = kube.json_patch(target, ops, dry_run=dry_run)
        if result.returncode != 0:
            raise BaselineSkipped("DRY_RUN_REFUSED" if dry_run else "PATCH_REFUSED",
                                  (result.stderr or "kubectl patch failed").strip()[:300])
    rollout = kube.rollout_status(target)
    return {"changed": changed, "rollout_ok": rollout.returncode == 0}


# ─── Entry point ───

def tick(session_factory, github, kube_runner=dep.subprocess_runner, env=None, now=None) -> dict:
    """One check. Restores the baseline when it is due, otherwise says why not.
    Returns {"status": "RESTORED" | "IN_SYNC" | "SKIPPED", ...}; never raises for an expected refusal."""
    import os

    env = os.environ if env is None else env
    now = now or datetime.datetime.utcnow()
    try:
        if not enabled(env):
            raise BaselineSkipped("DISABLED")
        want = settings(env)
        cfg, target = _target(env)
        from engine.remediation_workflow import _system_mode

        db = session_factory()
        try:
            mode = _system_mode(db)
            latest, open_runs = last_activity(db)
        finally:
            db.close()
        if mode != "ACTIVE":
            raise BaselineSkipped("NOT_ACTIVE", f"system mode is {mode}")
        if open_runs:
            raise BaselineSkipped("RUN_IN_PROGRESS", f"{open_runs} remediation run(s) still open")
        if latest is not None and (now - latest).total_seconds() < want["quiet_s"]:
            due = latest + datetime.timedelta(seconds=want["quiet_s"])
            raise BaselineSkipped("NOT_QUIET_YET", f"last activity {latest.isoformat()}Z; due {due.isoformat()}Z")
        try:
            chaos = k8s_chaos.status(cfg, target, kube_runner, now=_epoch(now))
        except dep.DeployBlocked as exc:
            raise BaselineSkipped(exc.code, exc.detail)
        if chaos.get("active"):
            raise BaselineSkipped("CHAOS_ACTIVE", f"fault live: {', '.join(chaos.get('active_faults') or [])}")
        gateway, info = github()
        if gateway is None:
            raise BaselineSkipped("GITHUB_NOT_CONFIGURED", str((info or {}).get("missing")))
        try:
            repo = restore_github(gateway, env, want)
            cluster = restore_cluster(cfg, target, kube_runner, want)
        except (GitHubError, PatchDiffError, dep.DeployBlocked) as exc:
            raise BaselineSkipped(exc.code, exc.detail)
    except BaselineSkipped as skip:
        return {"status": "SKIPPED", "code": skip.code, "detail": skip.detail}
    changed = bool(repo["changed"] or cluster["changed"])
    return {"status": "RESTORED" if changed else "IN_SYNC", "baseline": {"memory": want["memory"], "cpu": want["cpu"]},
            "github": repo, "cluster": cluster, "at": now.isoformat() + "Z"}


def _epoch(now: datetime.datetime) -> float:
    return now.replace(tzinfo=datetime.timezone.utc).timestamp()
