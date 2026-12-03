"""
Stages 3-4 drill: approval -> GitHub PR -> controlled deployment -> recovery verification.
========================================================================================
Every test starts from a genuinely VALIDATED Stage 2 proposal (real proposer,
stub LLM, temporary repo) and drives engine.remediation_workflow with fakes:
an in-memory GitHub, a fake kubectl that applies RFC 6902 patches to a
Deployment object, and fake Prometheus/HTTP probes. No network, cluster,
GitHub token, Celery or Postgres is used.

Run: python tests/remediation/test_remediation_workflow.py   (or under pytest)
"""
import copy
import datetime
import json
import os
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests" / "ai"))

from fastapi import FastAPI
from fastapi.testclient import TestClient

import test_patch_proposals as base
from api import remediation as api_module
from api.models import Incident, IncidentStatus, RemediationRun, SystemConfig, SystemMode
from engine import deployer as dep
from engine import patch_proposer as pp
from engine import remediation_workflow as wf
from engine.patch_safety import git_blob_sha

# The developer's .env (loaded by api.database) may configure real APPROVER_TOKENS. These tests model the
# "no tokens configured" local mode unless a test sets its own token, so drop it from this process only.
os.environ.pop("APPROVER_TOKENS", None)

ENV = {
    "SHADOW_MODE": "false", "REMEDIATION_REQUIRE_PR": "true", "DEPLOY_MODE": "kubectl",
    "DEPLOY_KUBE_CONTEXT": "docker-desktop", "DEPLOY_ALLOWED_TARGETS": "autofixops/autofixops-target-app",
    "VERIFY_HEALTH_URL": "http://localhost:30081/health", "VERIFY_INTERVAL_SECONDS": "10",
    "VERIFY_STABILIZATION_SECONDS": "30", "VERIFY_TIMEOUT_SECONDS": "120", "REMEDIATION_PR_POLL_SECONDS": "30",
}
ACTOR = {"authenticated": True, "identity": "alice", "source": "approver-token"}


# ─── Fakes ───

class FakeGitHub:
    """In-memory repository: branches map to {path: bytes}; PRs are dicts."""

    def __init__(self, manifest: bytes):
        self.branches = {"main": {base.REL: manifest}}
        self.commits = {"c0": {base.REL: manifest}}
        self.heads = {"main": "c0"}
        self.prs, self.calls = [], []
        self.ci = [{"name": "CI", "status": "completed", "conclusion": "success", "url": "https://github.test/run/1"}]

    def _commit(self, branch, files):
        sha = f"c{len(self.commits)}"
        self.commits[sha] = dict(files)
        self.heads[branch] = sha
        self.branches[branch] = dict(files)
        return sha

    def default_branch(self):
        return "main"

    def get_file(self, path, ref):
        files = self.commits.get(ref) or self.branches[ref]
        data = files[path]
        return data, git_blob_sha(data)

    def branch_head(self, branch):
        return self.heads.get(branch)

    def create_branch(self, branch, from_sha):
        self.calls.append(("create_branch", branch))
        self.heads[branch] = from_sha
        self.branches[branch] = dict(self.commits[from_sha])

    def put_file(self, path, content, base_blob_sha, branch, message):
        self.calls.append(("put_file", branch, message))
        assert git_blob_sha(self.branches[branch][path]) == base_blob_sha, "stale blob sha"
        return self._commit(branch, {**self.branches[branch], path: content})

    def find_pr(self, head_branch):
        return next((dict(p) for p in self.prs if p["head_ref"] == head_branch), None)

    def create_pr(self, title, body, head, base, draft):
        self.calls.append(("create_pr", head))
        pr = {"number": len(self.prs) + 1, "url": f"https://github.test/pr/{len(self.prs) + 1}", "state": "open",
              "merged": False, "draft": draft, "head_ref": head, "head_sha": self.heads[head], "base_ref": base,
              "merge_commit_sha": None, "title": title, "body": body}
        self.prs.append(pr)
        return dict(pr)

    def ci_runs(self, head_sha):
        return [dict(r) for r in self.ci]

    def get_pr(self, number):
        return dict(self.prs[number - 1])

    def merge(self, number, content=None):
        pr = self.prs[number - 1]
        files = dict(self.branches[pr["head_ref"]])
        if content is not None:
            files[base.REL] = content
        pr.update(state="closed", merged=True, merge_commit_sha=self._commit(pr["base_ref"], files))


class FakeKube:
    """Fake kubectl: a Deployment object, RFC 6902 'test'/'replace', rollout and pods."""

    def __init__(self, memory="100Mi", rollout_ok=True, healthy=True):
        self.deployment = {
            "metadata": {"name": "autofixops-target-app", "namespace": "autofixops", "generation": 1,
                         "resourceVersion": "100"},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "target-app", "system": "autofixops"}},
                     "template": {"spec": {"containers": [{
                         "name": "target-app", "image": "autofixops/target-app:latest",
                         "resources": {"limits": {"memory": memory, "cpu": "500m"},
                                       "requests": {"memory": "64Mi", "cpu": "100m"}}}]}}},
            "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1,
                       "availableReplicas": 1},
        }
        self.rollout_ok, self.healthy, self.restarts = rollout_ok, healthy, 0
        self.argvs, self.applied = [], []

    def _resolve(self, path):
        parts = path.strip("/").split("/")
        node = self.deployment
        for p in parts[:-1]:
            node = node[int(p)] if isinstance(node, list) else node[p]
        return node, parts[-1]

    def __call__(self, argv, timeout):
        self.argvs.append(argv)
        assert argv[1:5] == ["--context", "docker-desktop", "--namespace", "autofixops"], argv
        verb = argv[5:]
        if verb[:2] == ["get", "deployment"]:
            return dep.CommandResult(0, json.dumps(self.deployment), "")
        if verb[:2] == ["get", "pods"]:
            state = {} if self.healthy else {"waiting": {"reason": "CrashLoopBackOff"}}
            pod = {"metadata": {"name": "autofixops-target-app-abc"},
                   "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True" if self.healthy else "False"}],
                              "containerStatuses": [{"restartCount": self.restarts, "state": state}]}}
            return dep.CommandResult(0, json.dumps({"items": [pod]}), "")
        if verb[0] == "patch":
            ops = json.loads(verb[verb.index("--patch") + 1])
            trial = copy.deepcopy(self.deployment)
            saved, self.deployment = self.deployment, trial
            for op in ops:
                node, key = self._resolve(op["path"])
                current = node[int(key)] if isinstance(node, list) else node.get(key)
                if op["op"] == "test" and current != op["value"]:
                    self.deployment = saved
                    return dep.CommandResult(1, "", "The request is invalid: the server rejected our request "
                                                    "due to an error in our request (test operation failed)")
                if op["op"] == "replace":
                    node[key] = op["value"]
            if "--dry-run=server" in verb:
                self.deployment = saved
            else:
                trial["metadata"]["generation"] += 1
                trial["status"]["observedGeneration"] = trial["metadata"]["generation"]
                self.applied.append(ops)
            return dep.CommandResult(0, "deployment.apps/autofixops-target-app patched", "")
        if verb[:2] == ["get", "--raw"]:
            assert verb[2] == "/api/v1/namespaces/autofixops/services/target-app-nodeport:80/proxy/health", verb
            return dep.CommandResult(0, '{"status":"ok"}', "") if self.healthy else dep.CommandResult(1, "", "503")
        if verb[:2] == ["rollout", "status"]:
            if self.rollout_ok:
                return dep.CommandResult(0, 'deployment "autofixops-target-app" successfully rolled out', "")
            return dep.CommandResult(1, "", "error: timed out waiting for the condition")
        raise AssertionError(f"unexpected kubectl call {argv}")

    @property
    def memory(self):
        return self.deployment["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"]


class FakeProm:
    def __init__(self, firing=False, usage=50 * 1024 ** 2):
        self.firing, self.usage, self.queries = firing, usage, []

    def __call__(self, query):
        self.queries.append(query)
        if query.startswith("ALERTS"):
            return [{"metric": {"alertname": "HighMemoryUsage"}, "value": [0, "1"]}] if self.firing else []
        if "process_resident_memory_bytes" in query:
            return [{"metric": {}, "value": [0, str(self.usage)]}]
        return []


class Clock:
    def __init__(self):
        self.t = datetime.datetime(2026, 10, 31, 12, 0, 0)

    def __call__(self):
        return self.t

    def tick(self, seconds):
        self.t += datetime.timedelta(seconds=seconds)


class World:
    """One VALIDATED proposal plus fakes wired into wf.Deps."""

    def __init__(self, env=None, github=True, kube=None, prom=None, health=200, mode="ACTIVE"):
        self.SF = base._factory()
        self.incident_id = base._add_incident(self.SF, report=base._report(confidence=0.9),
                                              raw_payload={"labels": {"alertname": "HighMemoryUsage",
                                                                      "namespace": "autofixops"}})
        db = self.SF()
        db.query(Incident).filter(Incident.id == self.incident_id).update({"alert_name": "HighMemoryUsage"})
        if mode is not None:   # explicit: a missing mode row now means SHADOW (fail closed)
            db.merge(SystemConfig(id="global", system_mode=SystemMode(mode)))
        db.commit()
        db.close()
        with base.temp_repo() as root:
            result = pp.run_for_incident(self.SF, self.incident_id, root, llm=base.StubLLM().runnable, env={},
                                         settings=base.FAST)
        assert result["status"] == pp.VALIDATED, result
        self.proposal_id = uuid.UUID(str(result["proposal_id"]))
        self.new_value = base._rows(self.SF)[0].proposed_values["new_value"]   # chosen from the menu by the stub
        self.github = FakeGitHub(base.MANIFEST_LF.encode("utf-8")) if github else None
        self.kube, self.prom, self.clock = kube or FakeKube(), prom or FakeProm(), Clock()
        self.health, self.scheduled = health, []
        self.env = dict(ENV, **(env or {}))
        self.deps = wf.Deps(github=lambda: (self.github, {"configured": bool(self.github), "repo": "o/r",
                                                          "missing": [] if self.github else ["token"]}),
                            kube_runner=self.kube, http_get=lambda url: self.health, prom_query=self.prom,
                            schedule=lambda run_id, delay: self.scheduled.append(delay), env=self.env, now=self.clock)

    def approve(self, actor=ACTOR):
        run, changed = wf.decide(self.SF, self.incident_id, self.proposal_id, wf.APPROVED, actor, "looks right",
                                 now=self.clock())
        return run, changed

    def advance(self, run_id):
        return wf.advance(self.SF, uuid.UUID(run_id), self.deps)

    def incident(self):
        db = self.SF()
        try:
            return db.query(Incident).filter(Incident.id == self.incident_id).first()
        finally:
            db.close()

    def runs(self):
        db = self.SF()
        try:
            return db.query(RemediationRun).all()
        finally:
            db.close()

    def deploy_request(self, run_id):
        """The exact values an approver must name to authorize the run's deployment (from the API view)."""
        db = self.SF()
        try:
            view = wf.remediation_view(db, self.incident_id, env=self.env)
        finally:
            db.close()
        assert view["deploy_request"] is not None and view["deploy_request"]["run_id"] == str(run_id), view["run"]
        return dict(view["deploy_request"])

    def authorize(self, run_id, actor=ACTOR, reason="deploy the approved change", **override):
        """Explicit per-run deployment authorization (what POST /remediation/deploy records)."""
        request = {**self.deploy_request(run_id), **override}
        return wf.authorize_deploy(self.SF, self.incident_id, request, actor, reason, now=self.clock(), env=self.env)

    def to_verifying(self):
        run, _ = self.approve()
        self.advance(run["id"])                     # PR opened
        self.github.merge(1)
        self.advance(run["id"])                     # merge seen -> READY_TO_DEPLOY (waits for authorization)
        self.authorize(run["id"])                   # explicit per-run deployment authorization
        view = self.advance(run["id"])              # deploy -> VERIFYING
        assert view["stage"] == wf.VERIFYING, view
        return run["id"]


# ─── Tests ───

def test_full_flow_pr_deploy_verify_resolved():
    w = World()
    run, changed = w.approve()
    assert changed and run["stage"] == wf.APPROVED
    assert w.incident().status == IncidentStatus.POLICY_APPROVED

    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN, view
    assert w.incident().status == IncidentStatus.PENDING_PR_MERGE
    pr = w.github.prs[0]
    assert pr["draft"] is False and not pr["title"].startswith("[SHADOW]")
    for text in ("HighMemoryUsage", "100Mi", w.new_value, "Validation results", "APPROVED", "alice", "```diff"):
        assert text in pr["body"], text
    patched = w.github.branches[pr["head_ref"]][base.REL]
    assert f'memory: "{w.new_value}"'.encode() in patched and patched.count(b"\n") == base.MANIFEST_LF.count("\n")
    assert w.kube.argvs == []                       # nothing deployed before the merge

    assert w.advance(run["id"])["stage"] == wf.PR_OPEN      # not merged yet: wait
    w.github.merge(1)
    w.scheduled.clear()
    view = w.advance(run["id"])
    # ACTIVE mode, approved in ACTIVE: the merge schedules the deployment (no separate authorization).
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] is None and w.scheduled == [0], view
    assert w.kube.argvs == []

    view = w.advance(run["id"])
    assert view["stage"] == wf.VERIFYING, view
    assert any(e["event"] == "DEPLOY_AUTOMATIC" for e in view["audit_log"])
    assert view["deployment"]["authorization_id"] is None and view["deployment"]["system_mode"] == "ACTIVE"
    assert w.kube.memory == w.new_value
    assert len(w.kube.applied) == 1
    dry = [a for a in w.kube.argvs if "--dry-run=server" in a]
    real = [a for a in w.kube.argvs if a[5] == "patch" and "--dry-run=server" not in a]
    assert w.kube.argvs.index(dry[0]) < w.kube.argvs.index(real[0])
    assert view["deployment"]["previous"]["container"]["resources"]["limits"]["memory"] == "100Mi"

    for _ in range(3):                               # rounds at t+10, +20, +30, +40
        w.clock.tick(10)
        view = w.advance(run["id"])
    assert view["stage"] == wf.VERIFYING, "must stay stable for the whole window"
    w.clock.tick(10)
    view = w.advance(run["id"])
    assert view["stage"] == wf.RESOLVED, view
    assert view["verification"]["result"] == "PASSED"
    assert all(c["ok"] for c in view["verification"]["rounds"][-1]["checks"])
    inc = w.incident()
    assert inc.status == IncidentStatus.RESOLVED and inc.resolved_at is not None
    statuses = [e["status"] for e in inc.status_timeline if e.get("event") != "NOTE"]
    assert statuses[-5:] == ["POLICY_APPROVED", "REMEDIATING", "PENDING_PR_MERGE", "VERIFIED", "RESOLVED"]
    notes = [e["note"] for e in inc.status_timeline if e.get("event") == "NOTE"]
    assert any("pull request #1 opened" in x for x in notes) and any("merged" in x for x in notes)
    assert any("deployed memory limit" in x for x in notes) and any("recovery verified" in x for x in notes)
    assert w.runs()[0].deploy_lock is None
    db = w.SF()
    timeline = wf.incident_timeline(db, db.query(Incident).first())
    db.close()
    kinds = [i["kind"] for i in timeline]
    for k in ("ALERT_RECEIVED", "PROPOSAL_VALIDATED", "REMEDIATION_HUMAN_APPROVED", "REMEDIATION_PR_OPENED",
              "REMEDIATION_PR_MERGED", "REMEDIATION_DEPLOYED", "REMEDIATION_VERIFIED", "STATUS_RESOLVED"):
        assert k in kinds, k
    print("✅ PASS: approve → PR → merge → dry-run + patch → stable verification → RESOLVED, full timeline")


def test_duplicate_approvals_and_steps_create_one_run_and_one_pr():
    w = World()
    first, changed1 = w.approve()
    second, changed2 = w.approve()
    assert changed1 and not changed2 and first["id"] == second["id"]
    w.advance(first["id"])
    w.advance(first["id"])                           # PR already open: only polls
    db = w.SF()
    db.query(RemediationRun).update({"stage": wf.APPROVED})   # simulate a replayed PR step
    db.commit()
    db.close()
    w.advance(first["id"])                           # adopts the existing PR
    assert len(w.github.prs) == 1 and [c[0] for c in w.github.calls].count("create_pr") == 1
    assert len(w.runs()) == 1
    print("✅ PASS: duplicate approvals/steps → one run, one branch commit, one PR")


def test_concurrent_claim_is_refused():
    w = World()
    run, _ = w.approve()
    _, token = wf._claim(w.SF, uuid.UUID(run["id"]), w.clock())
    assert token
    _, token2 = wf._claim(w.SF, uuid.UUID(run["id"]), w.clock())
    assert token2 is None                            # second worker does nothing
    view = w.advance(run["id"])
    assert view["stage"] == wf.APPROVED and w.github.prs == []
    w.clock.tick(wf.STEP_STALE_S + 1)                # a dead worker's claim expires
    assert w.advance(run["id"])["stage"] == wf.PR_OPEN
    print("✅ PASS: a claimed step cannot run twice; stale claims can be recovered")


def test_one_deployment_per_target():
    w = World()
    run_id = w.to_verifying()
    assert w.runs()[0].deploy_lock is True
    db = w.SF()
    other = RemediationRun(incident_id=w.incident_id, proposal_id=uuid.uuid4(), report_sha256="x", diff_sha256="y",
                           target_key=w.runs()[0].target_key, stage=wf.READY_TO_DEPLOY, audit_log=[])
    db.add(other)
    db.commit()
    other_id = other.id
    db.close()
    assert wf._set_lock(w.SF, other_id, True) is False
    print("✅ PASS: the database lock allows one deploying/verifying run per target")


def test_verification_failure_rolls_back_and_opens_revert_pr():
    w = World(prom=FakeProm(firing=True))
    run_id = w.to_verifying()
    view = None
    for _ in range(13):
        w.clock.tick(10)
        view = w.advance(run_id)
        if view["final"]:
            break
    assert view["stage"] == wf.ROLLED_BACK, view["stage"]
    assert w.kube.memory == "100Mi"                  # previous value restored
    assert view["rollback"]["ok"] and view["rollback"]["git_revert"]["created"]
    assert w.github.branches["autofixops/revert-" + str(w.proposal_id)[:8]][base.REL] == base.MANIFEST_LF.encode()
    assert w.incident().status == IncidentStatus.ESCALATED
    assert w.runs()[0].deploy_lock is None
    failing = [c["name"] for c in view["verification"]["rounds"][-1]["checks"] if not c["ok"]]
    assert "alert_cleared" in failing
    print("✅ PASS: verification never stable → inverse patch restores 100Mi, revert PR, incident ESCALATED")


def test_rollout_failure_rolls_back():
    w = World(kube=FakeKube(rollout_ok=False))
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.advance(run["id"])
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["stage"] == wf.ROLLBACK_FAILED or view["stage"] == wf.ROLLED_BACK
    # the fake's rollout keeps failing, so the rollback rollout also fails: reported, never hidden
    assert view["stage"] == wf.ROLLBACK_FAILED and w.kube.memory == "100Mi"
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: rollout failure → value restored; a failing rollback rollout is reported as ROLLBACK_FAILED")


def test_drift_is_refused_without_any_change():
    w = World(kube=FakeKube(memory="110Mi"))
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.advance(run["id"])
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and view["deployment"]["error"] == "DRIFT_DETECTED"
    assert w.kube.applied == [] and w.kube.memory == "110Mi"
    assert not any(a[5] == "patch" for a in w.kube.argvs)
    print("✅ PASS: live value differs from the proposal → refused before any patch")


def test_change_between_read_and_patch_is_refused_by_the_server():
    class RacingKube(FakeKube):
        """Someone edits the limit right after AutoFixOps read the deployment."""
        def __call__(self, argv, timeout):
            result = super().__call__(argv, timeout)
            if argv[5:7] == ["get", "deployment"] and not getattr(self, "raced", False):
                self.raced = True
                self.deployment["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "300Mi"
            return result

    w = World(kube=RacingKube())
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.advance(run["id"])
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED, view["stage"]
    assert w.kube.memory == "300Mi" and w.kube.applied == []    # the other change was not overwritten
    print("✅ PASS: JSON-patch 'test' ops make the API server refuse a racing change atomically")


def test_merged_content_must_equal_the_approved_patch():
    w = World()
    run, _ = w.approve()
    w.advance(run["id"])
    edited = base.MANIFEST_LF.replace('memory: "100Mi"', 'memory: "4Gi"').encode()
    w.github.merge(1, content=edited)
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and w.kube.argvs == []
    print("✅ PASS: a PR edited before merge is never deployed")


def test_health_through_the_api_server_service_proxy():
    w = World(env={"VERIFY_HEALTH_URL": "kube-service://autofixops/target-app-nodeport:80/health"}, health=500)
    run_id = w.to_verifying()
    for _ in range(4):
        w.clock.tick(10)
        view = w.advance(run_id)
    assert view["stage"] == wf.RESOLVED, view["stage"]      # http_get (500) was not used
    checks = {c["name"]: c for c in view["verification"]["rounds"][-1]["checks"]}
    assert checks["app_health"]["ok"] and "kube-service://" in checks["app_health"]["detail"]
    try:
        dep.Kubectl(dep.read_config(ENV), w.kube).get_raw("autofixops", "/api/v1/namespaces/autofixops/pods")
        raise AssertionError("non-proxy path allowed")
    except dep.DeployBlocked as exc:
        assert exc.code == "TARGET_INVALID"
    print("✅ PASS: health via kube-service:// uses the API server service proxy; other raw paths refused")


def test_ci_must_pass_on_the_pr_before_deployment():
    w = World()
    w.github.ci = [{"name": "CI", "status": "in_progress", "conclusion": None, "url": "u"}]
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN and view["blocked_code"] == "CI_PENDING" and w.kube.argvs == []
    assert view["github"]["ci_status"] == "pending"
    w.github.ci = [{"name": "CI", "status": "completed", "conclusion": "failure", "url": "u"}]
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and w.kube.argvs == [] and w.incident().status == IncidentStatus.ESCALATED
    assert any(e["event"] == "CI_FAILED" for e in view["audit_log"])

    w2 = World()
    run2, _ = w2.approve()
    w2.advance(run2["id"])
    w2.github.merge(1)
    view = w2.advance(run2["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["github"]["ci_status"] == "success"
    assert wf.ci_summary([]) == "pending"
    print("✅ PASS: merged PRs deploy only after GitHub Actions succeeded on the PR commit")


def test_worker_without_credentials_keeps_polling():
    w = World()
    run, _ = w.approve()
    w.advance(run["id"])
    gh, w.github = w.github, None
    w.scheduled.clear()
    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN and view["blocked_code"] == "GITHUB_NOT_CONFIGURED" and w.scheduled
    w.github = gh
    gh.merge(1)
    assert w.advance(run["id"])["stage"] == wf.READY_TO_DEPLOY
    print("✅ PASS: a worker without the token blocks, keeps polling, and the run resumes")


def test_pr_closed_or_base_changed_fails_safely():
    w = World()
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.prs[0].update(state="closed")
    assert w.advance(run["id"])["stage"] == wf.FAILED
    assert w.incident().status == IncidentStatus.ESCALATED

    w2 = World()
    w2.github.branches["main"][base.REL] = w2.github.commits["c0"][base.REL] = b"kind: Changed\n"
    run2, _ = w2.approve()
    view = w2.advance(run2["id"])
    assert view["stage"] == wf.FAILED and w2.github.prs == []
    assert any(e.get("code") == "BASE_CHANGED" for e in view["audit_log"])
    print("✅ PASS: PR closed unmerged → FAILED; manifest changed on main → no PR")


def test_blocked_steps_change_nothing_and_can_resume():
    w = World(github=False)
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.APPROVED and view["blocked_code"] == "GITHUB_NOT_CONFIGURED"

    w.env["REMEDIATION_REQUIRE_PR"] = "false"
    w.env["DEPLOY_MODE"] = "disabled"
    w.scheduled.clear()
    view = w.advance(run["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["github"]["mode"] == "skipped"
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and w.scheduled == []   # PR skipped: no auto deploy
    assert w.advance(run["id"])["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and w.kube.argvs == []
    assert w.deploy_request(run["id"])["merge_commit_sha"] is None                  # no PR: no merge commit to bind
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] == "DEPLOY_DISABLED" and w.kube.argvs == []

    w.env.update(DEPLOY_MODE="kubectl", DEPLOY_ALLOWED_TARGETS="autofixops/other-app")
    assert w.advance(run["id"])["blocked_code"] == "TARGET_NOT_ALLOWLISTED" and w.kube.argvs == []
    # Refusals before any change leave the explicit authorization pending (single use, expiring).
    # Shadow never deploys automatically; an explicitly authorized deployment proceeds and is recorded as such.
    w.env.update(DEPLOY_ALLOWED_TARGETS=ENV["DEPLOY_ALLOWED_TARGETS"], SHADOW_MODE="true")
    view = w.advance(run["id"])
    assert view["stage"] == wf.VERIFYING and w.kube.memory == w.new_value
    assert view["deployment"]["shadow"] is True and view["deploy_authorization"]["status"] == "used"
    assert w.incident().status == IncidentStatus.REMEDIATING
    for _ in range(3):
        w.clock.tick(10); w.advance(run["id"])
    w.clock.tick(10); view = w.advance(run["id"])
    assert view["stage"] == wf.RESOLVED and w.incident().status == IncidentStatus.RESOLVED
    print("✅ PASS: no GitHub / no authorization / deploy disabled / not allowlisted → blocked, nothing changed; "
          "an explicitly authorized deployment resumes (also in shadow)")


def test_kill_switch_refuses_approval_and_blocks_steps():
    w = World()
    db = w.SF()
    db.merge(SystemConfig(id="global", system_mode=SystemMode.DISABLED))
    db.commit()
    db.close()
    try:
        w.approve()
        raise AssertionError("approval accepted while DISABLED")
    except wf.WorkflowError as exc:
        assert exc.code == "SYSTEM_DISABLED"
    db = w.SF()
    db.merge(SystemConfig(id="global", system_mode=SystemMode.ACTIVE))
    db.commit()
    run, _ = w.approve()
    db.merge(SystemConfig(id="global", system_mode=SystemMode.DISABLED))
    db.commit()
    db.close()
    assert w.advance(run["id"])["blocked_code"] == "SYSTEM_DISABLED" and w.github.prs == []
    print("✅ PASS: kill switch refuses approvals and blocks every step")


def test_only_latest_intact_validated_proposal_can_be_approved():
    w = World()
    try:
        wf.decide(w.SF, w.incident_id, uuid.uuid4(), wf.APPROVED, ACTOR)
        raise AssertionError("unknown proposal approved")
    except wf.WorkflowError as exc:
        assert exc.code == "PROPOSAL_NOT_LATEST"
    db = w.SF()
    from api.models import PatchProposal
    db.query(PatchProposal).update({"unified_diff": "--- tampered\n"})
    db.commit()
    db.close()
    try:
        w.approve()
        raise AssertionError("tampered proposal approved")
    except wf.WorkflowError as exc:
        assert exc.code == "PROPOSAL_NOT_VALIDATED"     # integrity check reports FAILED/INTEGRITY_MISMATCH
    print("✅ PASS: only the latest, integrity-checked VALIDATED proposal can be approved")


def test_reject_and_manual_close():
    w = World()
    try:
        wf.decide(w.SF, w.incident_id, w.proposal_id, wf.REJECTED, ACTOR, "")
        raise AssertionError("rejection without reason")
    except wf.WorkflowError as exc:
        assert exc.code == "REASON_REQUIRED"
    run, changed = wf.decide(w.SF, w.incident_id, w.proposal_id, wf.REJECTED, ACTOR, "wrong fix")
    assert changed and run["stage"] == wf.REJECTED and run["final"]
    assert w.incident().status == IncidentStatus.ESCALATED
    assert w.advance(run["id"])["stage"] == wf.REJECTED and w.github is not None and w.github.prs == []
    wf.close_incident(w.SF, w.incident_id, ACTOR, "fixed by hand")
    inc = w.incident()
    assert inc.status == IncidentStatus.RESOLVED and "closed manually by alice" in inc.status_timeline[-1]["note"]
    print("✅ PASS: rejection needs a reason, creates no PR; manual close is recorded")


def test_legacy_escalation_path_refused_after_rejection():
    from api.database import get_db
    from api.main import app as real_app

    w = World()
    wf.decide(w.SF, w.incident_id, w.proposal_id, wf.REJECTED, ACTOR, "not this fix")
    assert w.incident().status == IncidentStatus.ESCALATED

    def _get_db():
        db = w.SF()
        try:
            yield db
        finally:
            db.close()

    real_app.dependency_overrides[get_db] = _get_db
    try:
        resp = TestClient(real_app).post(f"/api/v1/escalations/{w.incident_id}/approve")
        assert resp.status_code == 409 and "REMEDIATION_REJECTED" in resp.text, resp.text
        ctx = TestClient(real_app).get(f"/api/v1/incidents/{w.incident_id}/context").json()["incident"]
        assert ctx["source"] == "alertmanager" and [e["status"] for e in ctx["status_timeline"]][-1] == "ESCALATED"
    finally:
        real_app.dependency_overrides.pop(get_db, None)
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: a rejected remediation cannot be pushed through the legacy escalation path")


def test_kubectl_arguments_are_fixed_and_validated():
    for bad in ({"namespace": "autofixops; rm -rf /"}, {"container": "$(whoami)"}, {"name": "a b"}):
        ref = {"kind": "Deployment", "namespace": "autofixops", "name": "autofixops-target-app",
               "container": "target-app", "field_path": "spec.template.spec.containers[0].resources.limits.memory",
               **bad}
        try:
            dep.target_from_proposal(ref, {"op": "replace_scalar", "old_value": "100Mi", "new_value": "125Mi",
                                           "field_path": ref["field_path"]})
            raise AssertionError(f"accepted {bad}")
        except dep.DeployBlocked as exc:
            assert exc.code == "TARGET_INVALID"
    for env in ({"DEPLOY_MODE": "kubectl"}, {"DEPLOY_MODE": "kubectl", "DEPLOY_KUBE_CONTEXT": "x"},
                {"DEPLOY_MODE": "shell", "DEPLOY_KUBE_CONTEXT": "x", "DEPLOY_ALLOWED_TARGETS": "a/b"}):
        try:
            dep.deploy_config(env)
            raise AssertionError(f"accepted {env}")
        except dep.DeployBlocked as exc:
            assert exc.code == "DEPLOY_CONFIG_INVALID"
    cfg = dep.deploy_config({"DEPLOY_MODE": "kubectl", "DEPLOY_KUBE_CONTEXT": "x", "DEPLOY_ALLOWED_TARGETS": "kube-system/dns"})
    try:
        dep.check_allowed(cfg, dep.Target("kube-system", "dns", "c", "memory", "1Mi", "2Mi"))
        raise AssertionError("restricted namespace allowed")
    except dep.DeployBlocked as exc:
        assert exc.code == "RESTRICTED_NAMESPACE"

    w = World()
    w.to_verifying()
    for argv in w.kube.argvs:
        assert argv[0] == "kubectl" and all(isinstance(a, str) for a in argv)
        if "--patch" in argv:
            ops = json.loads(argv[argv.index("--patch") + 1])
            assert [o["op"] for o in ops] == ["test", "test", "replace"]
            assert {o["path"] for o in ops} <= {"/spec/template/spec/containers/0/name",
                                                 "/spec/template/spec/containers/0/resources/limits/memory"}
    print("✅ PASS: kubectl gets fixed verbs and validated values only; patch touches one field")


def _client(w, host="127.0.0.1"):
    app = FastAPI()
    app.include_router(api_module.router)
    app.dependency_overrides[api_module.get_session_factory] = lambda: w.SF
    dispatched = []
    app.dependency_overrides[api_module.get_dispatcher] = lambda: dispatched.append
    return TestClient(app, base_url="http://127.0.0.1:8010", client=(host, 50000)), dispatched


def test_api_approver_auth_and_json_only():
    w = World()
    body = {"proposal_id": str(w.proposal_id), "reason": "ok"}
    url = f"/api/v1/incidents/{w.incident_id}/remediation/approve"
    remote, _ = _client(w, host="10.0.0.5")
    assert remote.post(url, json=body).status_code == 403          # remote, no tokens configured
    local, dispatched = _client(w)
    assert local.post(url, data=body).status_code == 415          # form post (cross-site style)
    assert local.post(url, json={**body, "confidence": 1.0}).status_code == 422   # client fields refused

    os.environ["APPROVER_TOKENS"] = "alice:0123456789abcdef0123"
    try:
        assert local.post(url, json=body).status_code == 401
        assert local.post(url, json=body, headers={"Authorization": "Bearer wrong-token-000000"}).status_code == 401
        resp = local.post(url, json=body, headers={"Authorization": "Bearer 0123456789abcdef0123"})
        assert resp.status_code == 200, resp.text
        run = resp.json()["run"]
        assert run["decided_by"]["authenticated"] is True and run["decided_by"]["identity"] == "alice"
        assert dispatched == [run["id"]]
        assert local.get(f"/api/v1/incidents/{w.incident_id}/remediation").json()["approver_auth"] == "token"
    finally:
        del os.environ["APPROVER_TOKENS"]
    view = local.get(f"/api/v1/incidents/{w.incident_id}/remediation").json()
    assert view["run"]["stage"] == wf.APPROVED and not view["can_decide"] and view["approver_auth"] == "local-only"
    print("✅ PASS: remote approvals refused without tokens; token identity recorded; JSON only; no extra fields")


def test_api_local_approval_is_recorded_unauthenticated():
    w = World()
    local, dispatched = _client(w)
    resp = local.post(f"/api/v1/incidents/{w.incident_id}/remediation/approve",
                      json={"proposal_id": str(w.proposal_id)})
    assert resp.status_code == 200, resp.text
    who = resp.json()["run"]["decided_by"]
    assert who["authenticated"] is False and who["identity"] is None and who["client_host"] == "127.0.0.1"
    print("✅ PASS: local demo approval is recorded as unauthenticated, with no invented identity")


def test_api_local_mode_refuses_dns_rebinding():
    w = World()
    local, _ = _client(w)
    url = f"/api/v1/incidents/{w.incident_id}/remediation/approve"
    body = {"proposal_id": str(w.proposal_id)}
    assert local.post(url, json=body, headers={"Host": "attacker.example:8010"}).status_code == 403
    assert local.post(url, json=body, headers={"Origin": "http://attacker.example"}).status_code == 403
    assert local.post(url, json=body, headers={"Origin": "http://localhost:3000"}).status_code == 200
    print("✅ PASS: loopback-only mode also needs a local Host and the dashboard Origin (DNS rebinding)")


# ─── Failure handling found by the independent review ───

def _ready_to_deploy(w, authorize=True):
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    assert w.advance(run["id"])["stage"] == wf.READY_TO_DEPLOY
    if authorize:
        w.authorize(run["id"])
    return run["id"]


def test_crash_during_rollout_is_reconciled_and_rolled_back():
    class CrashingKube(FakeKube):
        def __call__(self, argv, timeout):
            if argv[5:7] == ["rollout", "status"] and not getattr(self, "crashed", False):
                self.crashed = True
                raise UnicodeDecodeError("cp1252", b"\x81", 0, 1, "undefined")   # e.g. undecodable kubectl output
            return super().__call__(argv, timeout)

    w = World(kube=CrashingKube())
    view = w.advance(_ready_to_deploy(w))
    assert view["stage"] == wf.ROLLED_BACK, (view["stage"], view["blocked_code"])
    assert w.kube.memory == "100Mi" and w.runs()[0].deploy_lock is None
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: a crash after the patch is reconciled from the live state and rolled back; lock released")


def test_run_left_in_deploying_is_recovered():
    w = World()
    run_id = _ready_to_deploy(w, authorize=False)
    db = w.SF()
    db.query(RemediationRun).update({"stage": wf.DEPLOYING, "deploy_lock": True})   # worker died mid-deploy
    db.commit()
    db.close()
    view = w.advance(run_id)                               # live value unchanged -> back to READY_TO_DEPLOY
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] == "DEPLOY_INTERRUPTED"
    assert w.runs()[0].deploy_lock is None
    assert w.advance(run_id)["stage"] == wf.VERIFYING      # ACTIVE, approved in ACTIVE: retried automatically
    print("✅ PASS: a run stuck in DEPLOYING is reconciled; deploying again needs an explicit authorization")


def test_patch_applied_despite_client_error_is_rolled_back():
    class TimeoutAfterApplyKube(FakeKube):
        def __call__(self, argv, timeout):
            result = super().__call__(argv, timeout)
            if argv[5] == "patch" and "--dry-run=server" not in argv and len(self.applied) == 1:
                return dep.CommandResult(124, "", "timed out after 30s")   # applied, but the client gave up
            return result

    w = World(kube=TimeoutAfterApplyKube())
    view = w.advance(_ready_to_deploy(w))
    assert view["stage"] == wf.ROLLED_BACK and w.kube.memory == "100Mi", view["stage"]
    print("✅ PASS: a patch hidden by a client timeout is detected by re-reading and rolled back")


def test_unobserved_gap_does_not_count_as_stable():
    w = World(env={"VERIFY_TIMEOUT_SECONDS": "300"})
    run_id = w.to_verifying()
    w.clock.tick(10)
    assert w.advance(run_id)["verification"]["stable_since"]
    w.clock.tick(100)                                      # nobody checked for 100s (worker/Redis down)
    view = w.advance(run_id)
    assert view["stage"] == wf.VERIFYING, "a gap must restart the stabilization window"
    w.clock.tick(10); w.advance(run_id)
    w.clock.tick(10); w.advance(run_id)
    w.clock.tick(10)
    assert w.advance(run_id)["stage"] == wf.RESOLVED
    print("✅ PASS: time without observations never counts towards the stabilization window")


def test_step_errors_and_kill_switch_keep_verification_scheduled():
    w = World()
    run_id = w.to_verifying()
    w.scheduled.clear()
    db = w.SF()
    db.merge(SystemConfig(id="global", system_mode=SystemMode.DISABLED))
    db.commit()
    view = w.advance(run_id)
    assert view["blocked_code"] == "SYSTEM_DISABLED" and w.scheduled, "verification must keep being scheduled"
    db.merge(SystemConfig(id="global", system_mode=SystemMode.ACTIVE))
    db.commit()
    db.close()
    w.scheduled.clear()
    original = w.deps.prom_query
    w.deps.prom_query = lambda q: (_ for _ in ()).throw(RuntimeError("boom"))
    w.clock.tick(10)
    view = w.advance(run_id)
    assert view["stage"] == wf.VERIFYING and w.scheduled          # a failed round, not a stopped run
    w.deps.prom_query = original
    print("✅ PASS: kill switch and errors during verification never stop the scheduled checks")


def test_incident_state_conflict_does_not_leave_the_run_claimed():
    w = World()
    run, _ = w.approve()
    db = w.SF()
    db.query(Incident).update({"status": IncidentStatus.FAILED})    # e.g. a stray legacy task (kept FAILED)
    db.commit()
    db.close()
    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN and not view["step_in_progress"]
    assert any(e["event"] == "INCIDENT_STATE_CONFLICT" for e in view["audit_log"])
    print("✅ PASS: an incident moved elsewhere is recorded; the run outcome is kept and the claim cleared")


# ─── Verification failures, GitHub errors, audit timeline (final audit follow-ups) ───

def _verify_until_final(w, run_id, rounds=14):
    view = None
    for _ in range(rounds):
        w.clock.tick(10)
        view = w.advance(run_id)
        if view["final"]:
            break
    return view


def test_health_endpoint_failing_alone_rolls_back_and_escalates():
    w = World(health=503)                                   # everything else is healthy
    run_id = w.to_verifying()
    view = _verify_until_final(w, run_id)
    assert view["stage"] == wf.ROLLED_BACK and w.kube.memory == "100Mi", view["stage"]
    failing = {c["name"] for c in view["verification"]["rounds"][-1]["checks"] if not c["ok"]}
    assert failing == {"app_health"}, failing
    assert w.incident().status == IncidentStatus.ESCALATED
    assert view["verification"]["result"] == "FAILED" and view["rollback"]["ok"]
    print("✅ PASS: health endpoint failing alone → never stable → rollback, incident ESCALATED")


def test_pods_never_ready_after_rollout_rolls_back():
    w = World()
    run_id = w.to_verifying()
    w.kube.healthy = False                                  # the new pod is not ready / CrashLoopBackOff
    view = _verify_until_final(w, run_id)
    assert view["stage"] == wf.ROLLED_BACK, view["stage"]
    checks = {c["name"]: c for c in view["verification"]["rounds"][-1]["checks"]}
    assert not checks["pods_healthy"]["ok"] and "CrashLoopBackOff" in checks["pods_healthy"]["detail"]
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: pod not ready after the rollout → rollback, incident ESCALATED")


def test_dead_pod_records_are_ignored_but_a_pod_dying_during_verification_fails():
    live = {"metadata": {"name": "live"}, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                                                     "containerStatuses": [{"restartCount": 0, "state": {}}]}}
    evicted = {"metadata": {"name": "old"}, "status": {"phase": "Failed"}}

    def pods_check(items, baseline):
        class Kube(FakeKube):
            def __call__(self, argv, timeout):
                if argv[5:7] == ["get", "pods"]:
                    return dep.CommandResult(0, json.dumps({"items": items}), "")
                return super().__call__(argv, timeout)

        w = World(kube=Kube())
        run_id = w.to_verifying()
        w.clock.tick(10)
        view = w.advance(run_id)
        if baseline is not None:
            items[:] = baseline
            w.clock.tick(10)
            view = w.advance(run_id)
        return {c["name"]: c for c in view["verification"]["rounds"][-1]["checks"]}["pods_healthy"]

    assert pods_check([evicted, live], None)["ok"]
    assert not pods_check([evicted], None)["ok"]                       # only dead records: no pods found
    died = {"metadata": {"name": "live"}, "status": {"phase": "Failed"}}
    assert not pods_check([live], [died])["ok"]                        # seen alive, then died
    print("✅ PASS: old dead pod records ignored; a pod that dies during verification still fails it")


def test_github_api_error_while_opening_the_pr_blocks_and_retries():
    from engine.github_gateway import GitHubError

    w = World()
    real_create = w.github.create_pr
    failures = []

    def flaky_create(*a, **kw):
        if not failures:
            failures.append(1)
            raise GitHubError("GITHUB_API_ERROR", "create pull request: HTTP 502 Bad Gateway")
        return real_create(*a, **kw)

    w.github.create_pr = flaky_create
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.APPROVED and view["blocked_code"] == "GITHUB_API_ERROR" and w.github.prs == []
    assert w.incident().status == IncidentStatus.POLICY_APPROVED
    view = w.advance(run["id"])                              # retry: the branch already holds the patch
    assert view["stage"] == wf.PR_OPEN and len(w.github.prs) == 1, view
    assert [c[0] for c in w.github.calls].count("put_file") == 1
    print("✅ PASS: a GitHub API error while opening the PR changes nothing and the retry opens one PR")


def test_events_use_observed_times_and_notes_are_appended():
    w = World()
    run, _ = w.approve()
    real_get_pr = w.github.get_pr

    def slow_get_pr(number):
        w.clock.tick(7)                                     # the merge is seen 7 s after the step started
        return real_get_pr(number)

    w.github.get_pr = slow_get_pr
    w.advance(run["id"])
    w.github.merge(1)
    started = w.clock()
    view = w.advance(run["id"])
    merged = next(e for e in view["audit_log"] if e["event"] == "PR_MERGED")
    assert merged["at"] == wf._iso(started + datetime.timedelta(seconds=7)), (merged["at"], started)
    assert view["github"]["merged_seen_at"] == merged["at"]
    notes = [e for e in w.incident().status_timeline if e.get("event") == "NOTE"]
    assert len(notes) >= 3 and all(n.get("note") for n in notes)          # approved, PR opened, merged
    assert len({n["note"] for n in notes}) == len(notes)                  # none overwritten
    print("✅ PASS: PR_MERGED is stamped when observed; timeline notes are appended, never overwritten")


def test_escalated_incident_can_be_closed_by_a_human():
    w = World(kube=FakeKube(rollout_ok=False))
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.advance(run["id"])
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["final"] and w.incident().status == IncidentStatus.ESCALATED
    wf.close_incident(w.SF, w.incident_id, ACTOR, "fixed the image by hand")
    assert w.incident().status == IncidentStatus.RESOLVED
    print("✅ PASS: a failed remediation escalates; a human can close it with a reason")


def test_celery_redelivers_tasks_lost_with_a_worker():
    from workers.celery_app import celery_app

    conf = celery_app.conf
    assert conf.task_acks_late is True and conf.task_reject_on_worker_lost is True
    assert conf.worker_prefetch_multiplier == 1
    timeout = conf.broker_transport_options["visibility_timeout"]
    assert timeout > 900 and timeout > 600 + 60                      # > longest countdown and longest task
    assert wf._pr_poll_s(wf.Deps(github=None, env={"REMEDIATION_PR_POLL_SECONDS": "99999"})) == 900
    print("✅ PASS: tasks are acknowledged after completion; countdowns stay below the visibility timeout")


def test_proposal_changed_after_approval_blocks_every_step():
    w = World()
    run, _ = w.approve()
    from api.models import PatchProposal
    db = w.SF()
    db.query(PatchProposal).update({"unified_diff": "--- tampered\n"})
    db.commit()
    db.close()
    view = w.advance(run["id"])
    assert view["blocked_code"] == "PROPOSAL_CHANGED" and w.github.prs == []
    print("✅ PASS: a proposal altered after approval blocks the run before any PR or deployment")


# ─── Configurable PR base branch (REMEDIATION_BASE_BRANCH) ───

DEMO_BASE = "demo/crashloop-base"


def _world_with_demo_base(**kw):
    w = World(env={"REMEDIATION_BASE_BRANCH": DEMO_BASE}, **kw)
    w.github.heads[DEMO_BASE] = "c0"                                   # created from main's commit
    w.github.branches[DEMO_BASE] = dict(w.github.commits["c0"])
    return w


def test_pr_and_revert_pr_target_the_configured_base_branch_never_main():
    w = _world_with_demo_base(prom=FakeProm(firing=True))             # verification will fail -> revert PR
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN, view
    assert w.github.prs[0]["base_ref"] == DEMO_BASE and view["github"]["base_branch"] == DEMO_BASE
    assert view["github"]["base_commit_sha"] == "c0"
    w.github.merge(1)
    assert w.github.heads["main"] == "c0" and w.github.heads[DEMO_BASE] != "c0"   # merged into the demo branch only
    w.advance(run["id"])
    w.authorize(run["id"])
    view = w.advance(run["id"])
    assert view["stage"] == wf.VERIFYING, view["stage"]
    view = _verify_until_final(w, run["id"])
    assert view["stage"] == wf.ROLLED_BACK and view["rollback"]["git_revert"]["created"], view["rollback"]
    revert = w.github.prs[1]
    assert revert["head_ref"].startswith("autofixops/revert-") and revert["base_ref"] == DEMO_BASE
    assert w.github.branches[revert["head_ref"]][base.REL] == base.MANIFEST_LF.encode()
    assert w.github.heads["main"] == "c0" and w.github.branches["main"][base.REL] == base.MANIFEST_LF.encode()
    assert {p["base_ref"] for p in w.github.prs} == {DEMO_BASE}
    print("✅ PASS: REMEDIATION_BASE_BRANCH → remediation PR and revert PR both target it; main untouched")


def test_default_branch_is_used_when_no_base_branch_is_configured():
    w = World()
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert w.github.prs[0]["base_ref"] == "main" and view["github"]["base_branch"] == "main"
    assert wf.config_summary({})["base_branch"] == "(repository default branch)"
    assert wf.config_summary({"REMEDIATION_BASE_BRANCH": DEMO_BASE})["base_branch"] == DEMO_BASE
    print("✅ PASS: without REMEDIATION_BASE_BRANCH the repository default branch is the base (unchanged behaviour)")


def test_missing_or_invalid_base_branch_blocks_without_any_change():
    w = World(env={"REMEDIATION_BASE_BRANCH": DEMO_BASE})            # branch not created
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.APPROVED and view["blocked_code"] == "BASE_BRANCH_MISSING", view
    assert w.github.prs == [] and w.github.calls == []                # no branch, commit or PR anywhere
    w.github.heads[DEMO_BASE], w.github.branches[DEMO_BASE] = "c0", dict(w.github.commits["c0"])
    view = w.advance(run["id"])                                       # created later: the run resumes
    assert view["stage"] == wf.PR_OPEN and w.github.prs[0]["base_ref"] == DEMO_BASE

    for bad in ("../main", "-x", "a b", "/main", "x.lock", "a//b", "main/"):
        w2 = World(env={"REMEDIATION_BASE_BRANCH": bad})
        run2, _ = w2.approve()
        view = w2.advance(run2["id"])
        assert view["blocked_code"] == "BASE_BRANCH_INVALID" and w2.github.prs == [] and w2.github.calls == [], bad
        assert wf.config_summary({"REMEDIATION_BASE_BRANCH": bad})["base_branch_problem"].startswith("BASE_BRANCH_INVALID")
    print("✅ PASS: a missing or malformed base branch blocks the PR step and changes nothing on GitHub")


def test_manifest_is_compared_against_the_configured_base_branch():
    w = _world_with_demo_base()
    w.github._commit(DEMO_BASE, {base.REL: b"kind: Changed\n"})       # the demo branch drifted; main did not
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and w.github.prs == []
    assert any(e.get("code") == "BASE_CHANGED" for e in view["audit_log"])
    print("✅ PASS: BASE_CHANGED is checked against the configured base branch, not main")


def test_legacy_remediation_engine_uses_the_configured_base_branch():
    from engine.patch_generator import PatchGenerator
    from engine.remediation import RemediationEngine

    class Obj:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class LegacyRepo:
        default_branch = "main"

        def __init__(self):
            self.refs, self.pulls, self.reads = [], [], []

        def get_contents(self, path, ref):
            self.reads.append(ref)
            return Obj(decoded_content=base.MANIFEST_LF.encode(), sha="blob0")

        def get_branch(self, name):
            return Obj(commit=Obj(sha=f"head-of-{name}"))

        def create_git_ref(self, ref, sha):
            self.refs.append((ref, sha))

        def update_file(self, **kw):
            return {"commit": Obj(sha="c1")}

        def create_pull(self, **kw):
            self.pulls.append(kw)
            return Obj(number=len(self.pulls), html_url=f"https://github.test/pr/{len(self.pulls)}")

    repo = LegacyRepo()
    engine = RemediationEngine.__new__(RemediationEngine)
    engine.github, engine.github_repo = Obj(get_repo=lambda name: repo), "o/r"
    engine.manifest_path, engine.shadow_mode, engine.patch_generator = base.REL, False, PatchGenerator()
    os.environ["REMEDIATION_BASE_BRANCH"] = DEMO_BASE
    try:
        engine._execute_real_pr("12345678-aaaa", {"type": "INCREASE_MEMORY_LIMIT", "patch_value": "125Mi"},
                                {"root_cause_classification": "HIGH_MEMORY", "confidence": 0.9}, "summary")
        engine.execute_rollback("12345678-aaaa", {"memory_limit": "100Mi"})
    finally:
        del os.environ["REMEDIATION_BASE_BRANCH"]
    assert [p["base"] for p in repo.pulls] == [DEMO_BASE, DEMO_BASE], repo.pulls
    assert set(repo.reads) == {DEMO_BASE} and all(sha == f"head-of-{DEMO_BASE}" for _, sha in repo.refs)
    print("✅ PASS: the legacy escalation path's PR and rollback PR also target REMEDIATION_BASE_BRANCH")


if __name__ == "__main__":
    print("\n" + "=" * 60 + "\nSTAGES 3-4: approval, PR, deployment, verification\n" + "=" * 60 + "\n")
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("\n🎯 ALL CHECKS PASSED\n")
