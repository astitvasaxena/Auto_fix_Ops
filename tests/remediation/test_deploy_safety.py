"""
P0 deployment safety drill: no remediation run deploys without an explicit, authenticated,
per-run deployment authorization; the system mode can only be changed by an approver; and a
missing or unreadable mode configuration is SHADOW, never ACTIVE.

Uses the in-memory fakes of test_remediation_workflow (GitHub, kubectl, Prometheus, SQLite).
No network, cluster, GitHub token, Celery, Redis or Postgres is used.

Run: python tests/remediation/test_deploy_safety.py   (or under pytest)
"""
import os
import sys
import time
import uuid
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests" / "ai"))
sys.path.insert(0, str(HERE))

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import test_remediation_workflow as wft
from api import remediation as api_module
from api.database import Base
from api.models import RemediationRun, SystemConfig, SystemMode, SystemModeChange
from engine import deployer as dep
from engine import patch_proposer as pp
from engine import remediation_workflow as wf

# The developer's .env (loaded by api.database) may configure real APPROVER_TOKENS. These tests model the
# "no tokens configured" local mode unless a test sets its own token, so drop it from this process only.
os.environ.pop("APPROVER_TOKENS", None)

TOKEN = "0123456789abcdef0123"


# ─── Helpers ───

def _set_mode(w, mode):
    db = w.SF()
    db.merge(SystemConfig(id="global", system_mode=SystemMode(mode)))
    db.commit()
    db.close()


def _merged_in_shadow(w):
    """Approved, PR opened and merged while the global mode is SHADOW (the 30 Nov sequence)."""
    _set_mode(w, "SHADOW")
    run, _ = w.approve()
    view = w.advance(run["id"])
    pr = w.github.prs[0]
    assert view["stage"] == wf.PR_OPEN and pr["draft"] is True and pr["title"].startswith("[SHADOW]")
    w.github.merge(1)
    w.scheduled.clear()
    view = w.advance(run["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED", view
    assert w.scheduled == [], "a merge must not schedule a deployment"
    return run["id"]


def _run_row(w):
    db = w.SF()
    try:
        return db.query(RemediationRun).first()
    finally:
        db.close()


def _events(w, kind):
    return [e for e in (_run_row(w).audit_log or []) if e.get("event") == kind]


def _client(w, host="127.0.0.1", sync=True):
    """The remediation API with a dispatcher that runs the worker step synchronously (like Celery would)."""
    app = FastAPI()
    app.include_router(api_module.router)
    app.dependency_overrides[api_module.get_session_factory] = lambda: w.SF
    dispatched = []

    def dispatch(run_id):
        dispatched.append(run_id)
        if sync:
            w.advance(run_id)

    app.dependency_overrides[api_module.get_dispatcher] = lambda: dispatch
    return TestClient(app, base_url="http://127.0.0.1:8010", client=(host, 50000)), dispatched


def _untouched(w):
    return w.kube.argvs == [] and w.kube.applied == [] and w.kube.memory == "100Mi"


# ─── Deployment authorization: nothing deploys without it ───

def test_shadow_approved_and_merged_run_cannot_deploy_after_switching_to_active():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    _set_mode(w, "ACTIVE")                                 # the global switch seen three times on 30 Nov
    for _ in range(3):
        w.clock.tick(30)
        view = w.advance(run_id)                           # Retry, a late task, anything
        assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED"
    w.env["SHADOW_MODE"] = "false"
    assert w.advance(run_id)["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED"
    assert _untouched(w) and w.scheduled == [] and _events(w, wf.DEPLOY_AUTHORIZED) == []
    print("✅ PASS: approved + merged in SHADOW, then ACTIVE: still no deployment without an explicit authorization")


def test_retry_button_cannot_deploy():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    _set_mode(w, "ACTIVE")
    client, dispatched = _client(w)
    for _ in range(2):
        resp = client.post(f"/api/v1/incidents/{w.incident_id}/remediation/advance", json={},
                           headers={"Origin": "http://localhost:3000"})
        assert resp.status_code == 200, resp.text
    assert dispatched == [run_id, run_id]
    run = _run_row(w)
    assert run.stage == wf.READY_TO_DEPLOY and run.blocked_code == "DEPLOY_AUTHORIZATION_REQUIRED"
    assert _untouched(w)
    print("✅ PASS: 'Retry this step' (POST /remediation/advance) never deploys, whatever the global mode")


def test_automatic_scheduling_cannot_deploy():
    # 1. PR merged in SHADOW: nothing is scheduled, and any step that does run later is refused.
    w = wft.World(mode="SHADOW")
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.scheduled.clear()
    view = w.advance(run["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and w.scheduled == []
    for _ in range(4):
        w.clock.tick(60)
        assert w.advance(run["id"])["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED"
    assert _untouched(w) and w.scheduled == []

    # 2. PR requirement disabled: the run stops at READY_TO_DEPLOY instead of deploying at once.
    w2 = wft.World(github=False, env={"REMEDIATION_REQUIRE_PR": "false"})
    run2, _ = w2.approve()
    w2.scheduled.clear()
    view = w2.advance(run2["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["github"]["mode"] == "skipped"
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and w2.scheduled == [] and _untouched(w2)

    # 3. The one automatic retry left (target busy) only carries out a pending authorization, never past expiry.
    w3 = wft.World(mode="SHADOW", env={"DEPLOY_AUTHORIZATION_TTL_SECONDS": "120"})
    run_id = wft._ready_to_deploy(w3)                     # authorized
    db = w3.SF()
    db.add(RemediationRun(incident_id=w3.incident_id, proposal_id=uuid.uuid4(), report_sha256="x", diff_sha256="y",
                          target_key=_run_row(w3).target_key, stage=wf.VERIFYING, deploy_lock=True, audit_log=[]))
    db.commit()
    db.close()
    w3.scheduled.clear()
    view = w3.advance(run_id)
    assert view["blocked_code"] == "TARGET_BUSY" and w3.scheduled == [30] and view["deploy_authorization"]["status"] == "pending"
    w3.clock.tick(121)                                    # the scheduled retry arrives after the authorization expired
    view = w3.advance(run_id)
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_EXPIRED" and _untouched(w3)
    print("✅ PASS: merges and skipped PRs schedule no deployment; scheduled retries never outlive an authorization")


def test_celery_redelivery_cannot_deploy():
    # A duplicate of the authorized deploy task: the run is already VERIFYING, so it only verifies.
    w = wft.World()
    run_id = wft._ready_to_deploy(w)
    assert w.advance(run_id)["stage"] == wf.VERIFYING
    view = w.advance(run_id)                               # redelivered copy of the same task
    assert view["stage"] == wf.VERIFYING and len(w.kube.applied) == 1
    assert len(_events(w, "DEPLOYED")) == 1 and len(_events(w, wf.AUTHORIZATION_CONSUMED)) == 1

    # A task redelivered after the authorization was used by an attempt that changed nothing.
    class UnreachableOnce(wft.FakeKube):
        def __call__(self, argv, timeout):
            if argv[5:7] == ["get", "deployment"] and not getattr(self, "failed", False):
                self.failed = True
                self.argvs.append(argv)
                return dep.CommandResult(1, "", "Unable to connect to the server")
            return super().__call__(argv, timeout)

    w2 = wft.World(mode="SHADOW", kube=UnreachableOnce())   # SHADOW: explicit authorization is the only path
    run_id = wft._ready_to_deploy(w2)
    view = w2.advance(run_id)
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] == "CLUSTER_UNREACHABLE"
    assert view["deploy_authorization"]["status"] == "used" and w2.kube.applied == []
    for _ in range(2):                                     # redelivered task, Retry
        view = w2.advance(run_id)
        assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_USED" and w2.kube.applied == []
    assert w2.kube.memory == "100Mi"
    print("✅ PASS: redelivered tasks never deploy twice and never reuse a spent authorization")


def test_active_mode_deploys_automatically_only_for_runs_approved_in_active():
    # Approved in ACTIVE, merged in ACTIVE: the merge starts the deployment, recorded as automatic.
    w = wft.World()
    run, _ = w.approve()
    w.advance(run["id"])
    assert w.github.prs[0]["draft"] is False
    w.github.merge(1)
    w.scheduled.clear()
    view = w.advance(run["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["blocked_code"] is None and w.scheduled == [0]
    view = w.advance(run["id"])                            # the step the merge scheduled
    assert view["stage"] == wf.VERIFYING and w.kube.memory == w.new_value and len(w.kube.applied) == 1
    (auto,) = _events(w, "DEPLOY_AUTOMATIC")
    assert auto["system_mode"] == "ACTIVE" and _events(w, wf.DEPLOY_AUTHORIZED) == []

    # Approved in ACTIVE, but the system is SHADOW when the PR is merged: explicit authorization needed.
    w2 = wft.World()
    run2, _ = w2.approve()
    w2.advance(run2["id"])
    _set_mode(w2, "SHADOW")
    w2.github.merge(1)
    w2.scheduled.clear()
    view = w2.advance(run2["id"])
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and w2.scheduled == [] and _untouched(w2)
    assert w2.advance(run2["id"])["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and _untouched(w2)

    # Approved in SHADOW: never automatic, whatever the mode becomes later (the 30 Nov sequence).
    w3 = wft.World()
    run3 = _merged_in_shadow(w3)
    _set_mode(w3, "ACTIVE")
    assert w3.advance(run3)["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and _untouched(w3)

    # The automatic path can be switched off, and the env shadow flag also stops it.
    for env in ({"AUTO_DEPLOY_IN_ACTIVE": "false"}, {"SHADOW_MODE": "true"}):
        w4 = wft.World(env=env)
        run4, _ = w4.approve()
        w4.advance(run4["id"])
        w4.github.merge(1)
        view = w4.advance(run4["id"])
        assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_REQUIRED" and _untouched(w4), env
    print("PASS: ACTIVE deploys after merge only for runs approved in ACTIVE; SHADOW-approved runs never do")


def test_authorization_permits_only_its_bound_run_and_exact_patch():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    good = w.deploy_request(run_id)
    for field, bad in (("merge_commit_sha", "c999"), ("diff_sha256", "0" * 64),
                       ("target", "autofixops/Deployment/other-app"), ("old_value", "200Mi"), ("new_value", "4Gi")):
        try:
            w.authorize(run_id, **{field: bad})
            raise AssertionError(f"accepted a wrong {field}")
        except wf.WorkflowError as exc:
            assert exc.code == "AUTHORIZATION_MISMATCH" and field in exc.detail, (field, exc)
    try:
        wf.authorize_deploy(w.SF, w.incident_id, {**good, "run_id": str(uuid.uuid4())}, wft.ACTOR, "x",
                            now=w.clock(), env=w.env)
        raise AssertionError("accepted another run id")
    except wf.WorkflowError as exc:
        assert exc.code == "RUN_NOT_FOUND"
    assert _events(w, wf.DEPLOY_AUTHORIZED) == [] and _untouched(w)

    run = w.authorize(run_id)                              # exact binding, in SHADOW
    auth = run["deploy_authorization"]
    assert auth["status"] == "pending" and auth["by"]["identity"] == "alice"
    assert (auth["merge_commit_sha"], auth["target"], auth["new_value"]) == \
        (good["merge_commit_sha"], good["target"], good["new_value"])
    view = w.advance(run_id)
    assert view["stage"] == wf.VERIFYING and w.kube.memory == w.new_value
    (ops,) = w.kube.applied
    assert [o for o in ops if o["op"] == "replace"] == [
        {"op": "replace", "path": "/spec/template/spec/containers/0/resources/limits/memory", "value": w.new_value}]
    assert view["deployment"]["authorization_id"] == auth["authorization_id"] and view["deployment"]["shadow"] is True
    (used,) = _events(w, wf.AUTHORIZATION_CONSUMED)
    assert used["authorization_id"] == auth["authorization_id"] and used["system_mode"] == "SHADOW"

    # An authorization that names another run is never usable, even if it got onto this run.
    w2 = wft.World(mode="SHADOW")
    run2 = wft._ready_to_deploy(w2)
    db = w2.SF()
    row = db.query(RemediationRun).first()
    log = [dict(e) for e in row.audit_log]
    next(e for e in log if e["event"] == wf.DEPLOY_AUTHORIZED)["run_id"] = str(uuid.uuid4())
    row.audit_log = log
    db.commit()
    db.close()
    assert w2.advance(run2)["blocked_code"] == "DEPLOY_AUTHORIZATION_INVALID" and _untouched(w2)
    print("✅ PASS: an authorization deploys only its run, merge commit, diff, target and exact value")


def test_authorization_cannot_be_reused():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    w.authorize(run_id)
    try:
        w.authorize(run_id)
        raise AssertionError("a second authorization was accepted while one is pending")
    except wf.WorkflowError as exc:
        assert exc.code == "ALREADY_AUTHORIZED"
    assert w.advance(run_id)["stage"] == wf.VERIFYING
    for _ in range(4):
        w.clock.tick(10)
        view = w.advance(run_id)
    assert view["stage"] == wf.RESOLVED and view["deploy_authorization"]["status"] == "used"
    try:                                     # the exact same request again, now that the run is finished
        request = {"run_id": run_id, "merge_commit_sha": view["github"]["merge_commit_sha"],
                   "diff_sha256": _run_row(w).diff_sha256, "target": _run_row(w).target_key,
                   "old_value": "100Mi", "new_value": w.new_value}
        wf.authorize_deploy(w.SF, w.incident_id, request, wft.ACTOR, "again", now=w.clock(), env=w.env)
        raise AssertionError("a finished run was authorized again")
    except wf.WorkflowError as exc:
        assert exc.code == "DEPLOY_NOT_READY"
    assert len(w.kube.applied) == 1 and len(_events(w, wf.AUTHORIZATION_CONSUMED)) == 1
    print("✅ PASS: one pending authorization per run, used once; a finished run cannot be authorized again")


def test_authorization_is_invalidated_when_the_merge_or_patch_changes():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    w.authorize(run_id)
    db = w.SF()
    row = db.query(RemediationRun).first()
    row.github = {**row.github, "merge_commit_sha": "c-other"}          # a different merge commit
    db.commit()
    db.close()
    view = w.advance(run_id)
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_INVALID" and "merge_commit_sha" in view["blocked_detail"]
    assert _untouched(w)

    w2 = wft.World()
    run2 = wft._ready_to_deploy(w2)
    from api.models import PatchProposal
    db = w2.SF()
    db.query(PatchProposal).update({"unified_diff": "--- tampered\n"})  # the approved patch changed
    db.commit()
    db.close()
    assert w2.advance(run2)["blocked_code"] == "PROPOSAL_CHANGED" and _untouched(w2)
    print("✅ PASS: a different merge commit or approved patch voids the authorization; nothing deployed")


def test_authorization_expires():
    w = wft.World(env={"DEPLOY_AUTHORIZATION_TTL_SECONDS": "60"})
    run_id = _merged_in_shadow(w)
    run = w.authorize(run_id)
    assert run["deploy_authorization"]["expires_at"] == wf._iso(w.clock() + wf.datetime.timedelta(seconds=60))
    w.clock.tick(61)
    view = w.advance(run_id)
    assert view["blocked_code"] == "DEPLOY_AUTHORIZATION_EXPIRED" and _untouched(w)
    assert view["deploy_authorization"]["status"] == "expired"
    w.authorize(run_id)                                    # a fresh one works
    assert w.advance(run_id)["stage"] == wf.VERIFYING
    print("✅ PASS: an unused authorization expires; a new explicit authorization is needed")


def test_kill_switch_refuses_authorization_and_deployment():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    _set_mode(w, "DISABLED")
    try:
        w.authorize(run_id)
        raise AssertionError("authorized while DISABLED")
    except wf.WorkflowError as exc:
        assert exc.code == "SYSTEM_DISABLED"
    _set_mode(w, "SHADOW")
    w.authorize(run_id)
    _set_mode(w, "DISABLED")
    assert w.advance(run_id)["blocked_code"] == "SYSTEM_DISABLED" and _untouched(w)
    print("✅ PASS: DISABLED refuses deployment authorizations and stops an authorized deployment")


def test_deploy_endpoint_is_authenticated_json_only_and_bound():
    w = wft.World()
    run_id = _merged_in_shadow(w)
    body = w.deploy_request(run_id)
    url = f"/api/v1/incidents/{w.incident_id}/remediation/deploy"
    remote, _ = _client(w, host="10.0.0.5")
    assert remote.post(url, json=body).status_code == 403                       # remote, no tokens configured
    local, dispatched = _client(w)
    assert local.post(url, data=body).status_code == 415                        # form post
    assert local.post(url, content=str(body), headers={"Content-Type": "text/plain"}).status_code == 415
    assert local.post(url, json=body, headers={"Host": "attacker.example:8010"}).status_code == 403
    assert local.post(url, json=body, headers={"Origin": "http://attacker.example"}).status_code == 403
    assert local.post(url, json={**body, "confidence": 1.0}).status_code == 422   # no extra fields
    resp = local.post(url, json={**body, "new_value": "4Gi"})
    assert resp.status_code == 409 and "AUTHORIZATION_MISMATCH" in resp.json()["detail"]
    assert dispatched == [] and _untouched(w)

    os.environ["APPROVER_TOKENS"] = f"alice:{TOKEN}"
    try:
        assert local.post(url, json=body).status_code == 401
        assert local.post(url, json=body, headers={"Authorization": "Bearer wrong-token-000000"}).status_code == 401
        resp = local.post(url, json={**body, "reason": "fix the OOM crash loop"},
                          headers={"Authorization": f"Bearer {TOKEN}"})
        assert resp.status_code == 200, resp.text
    finally:
        del os.environ["APPROVER_TOKENS"]
    data = resp.json()
    assert data["authorized"] and data["dispatched"] and dispatched == [run_id]
    (auth,) = _events(w, wf.DEPLOY_AUTHORIZED)
    assert auth["by"]["authenticated"] is True and auth["by"]["identity"] == "alice" and auth["reason"] == "fix the OOM crash loop"
    assert _run_row(w).stage == wf.VERIFYING and w.kube.memory == w.new_value
    print("✅ PASS: /remediation/deploy: approver auth, JSON only, local Host/Origin, exact binding, then dispatch")


# ─── System mode endpoint ───

def _mode_app(seed="SHADOW"):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    SF = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    if seed:
        db = SF()
        db.add(SystemConfig(id="global", system_mode=SystemMode(seed)))
        db.commit()
        db.close()
    return SF


def _mode(SF):
    db = SF()
    try:
        return db.query(SystemConfig).first().system_mode.value, db.query(SystemModeChange).order_by(SystemModeChange.id).all()
    finally:
        db.close()


class _ModeAPI:
    """The real API app with config_helpers on an in-memory database and no Redis."""

    def __init__(self, SF):
        import api.config_helpers as ch
        import api.main as api_main

        self.SF, self.ch, self.api_main = SF, ch, api_main
        self.patches = [patch.object(ch, "SessionLocal", SF), patch("api.events.emit_sync", lambda *a, **k: None)]

    def __enter__(self):
        for p in self.patches:
            p.start()
        self.ch._system_cache.clear()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()
        self.ch._system_cache.clear()

    def client(self, host="127.0.0.1"):
        return TestClient(self.api_main.app, base_url="http://127.0.0.1:8010", client=(host, 50000))


def test_mode_endpoint_rejects_unauthorized_requests():
    SF = _mode_app("SHADOW")
    body = {"mode": "ACTIVE", "reason": "demo"}
    with _ModeAPI(SF) as api:
        local, remote = api.client(), api.client("10.0.0.5")
        assert remote.post("/api/v1/system/mode", json=body).status_code == 403          # not loopback
        assert local.post("/api/v1/system/mode", data=body).status_code == 415          # form post
        simple = local.post("/api/v1/system/mode", content='{"mode": "ACTIVE", "reason": "x"}',
                            headers={"Content-Type": "text/plain"})                     # cross-site "simple" request
        assert simple.status_code == 415
        assert local.post("/api/v1/system/mode", json=body, headers={"Host": "attacker.example:8010"}).status_code == 403
        assert local.post("/api/v1/system/mode", json=body, headers={"Origin": "http://attacker.example"}).status_code == 403
        assert local.post("/api/v1/system/mode", json={**body, "extra": 1}).status_code == 422
        for reason in (None, "", "   "):
            resp = local.post("/api/v1/system/mode", json={"mode": "ACTIVE", "reason": reason})
            assert resp.status_code == 422 and "REASON_REQUIRED" in resp.json()["detail"], resp.text
        assert local.post("/api/v1/system/mode", json={"mode": "ON", "reason": "x"}).status_code == 400
        os.environ["APPROVER_TOKENS"] = f"alice:{TOKEN}"
        try:
            assert local.post("/api/v1/system/mode", json=body).status_code == 401
            assert local.post("/api/v1/system/mode", json=body,
                              headers={"Authorization": "Bearer wrong-token-000000"}).status_code == 401
        finally:
            del os.environ["APPROVER_TOKENS"]
        mode, changes = _mode(SF)
        assert mode == "SHADOW" and changes == [], (mode, changes)
        assert local.get("/api/v1/system/mode").json() == {"system_mode": "SHADOW"}
    print("✅ PASS: mode changes refused for remote, form/text, foreign Host/Origin, no reason, no/wrong token")


def test_mode_change_records_actor_reason_and_request_metadata():
    SF = _mode_app("SHADOW")
    with _ModeAPI(SF) as api:
        local = api.client()
        resp = local.post("/api/v1/system/mode", json={"mode": "ACTIVE", "reason": "operator demo"},
                          headers={"Origin": "http://localhost:3000", "Referer": "http://localhost:3000/incidents/x",
                                   "User-Agent": "test-browser"})
        assert resp.status_code == 200 and resp.json()["previous_mode"] == "SHADOW", resp.text
        os.environ["APPROVER_TOKENS"] = f"alice:{TOKEN}"
        try:
            resp = local.post("/api/v1/system/mode", json={"mode": "shadow"}, headers={"Authorization": f"Bearer {TOKEN}"})
            assert resp.status_code == 200, resp.text                               # SHADOW needs no reason
        finally:
            del os.environ["APPROVER_TOKENS"]
        mode, (first, second) = _mode(SF)
        assert mode == "SHADOW"
        assert (first.from_mode, first.to_mode, first.reason) == ("SHADOW", "ACTIVE", "operator demo")
        assert first.actor["authenticated"] is False and first.actor["client_host"] == "127.0.0.1"
        assert first.actor["origin"] == "http://localhost:3000" and first.actor["referer"].endswith("/incidents/x")
        assert first.actor["user_agent"] == "test-browser" and first.changed_at is not None
        assert (second.from_mode, second.to_mode) == ("ACTIVE", "SHADOW") and second.actor["identity"] == "alice"
        with patch.object(api.api_main, "set_system_mode", lambda *a, **k: None):   # the write failed
            resp = local.post("/api/v1/system/mode", json={"mode": "DISABLED", "reason": "x"})
            assert resp.status_code == 503 and "MODE_NOT_SAVED" in resp.json()["detail"]
    print("✅ PASS: every mode change is recorded with actor, reason, time, Origin/Referer; failed writes say so")


# ─── Fail-closed mode configuration ───

def test_missing_mode_configuration_is_shadow():
    SF = _mode_app(seed=None)
    with _ModeAPI(SF) as api:
        assert api.ch.get_system_mode() == "SHADOW"
        assert _mode(SF)[0] == "SHADOW"                                     # auto-created as SHADOW
    SF2 = _mode_app(seed=None)
    db = SF2()
    assert wf._system_mode(db) == "SHADOW" and pp._system_mode(db) == "SHADOW"
    db.add(SystemConfig(id="global"))                                       # model default
    db.commit()
    assert db.query(SystemConfig).first().system_mode == SystemMode.SHADOW
    db.close()
    w = wft.World(mode=None)                                                # workflow with no mode row
    run, _ = w.approve()
    w.advance(run["id"])
    assert w.github.prs[0]["draft"] is True and w.github.prs[0]["title"].startswith("[SHADOW]")
    print("✅ PASS: no mode configuration means SHADOW everywhere (helpers, workflow, proposer, model default)")


def test_unreadable_mode_configuration_is_shadow_never_active():
    import api.config_helpers as ch

    def broken_session():
        raise OperationalError("SELECT 1", {}, Exception("database is down"))

    with patch.object(ch, "SessionLocal", broken_session):
        for cached, expected in ((None, "SHADOW"), ("ACTIVE", "SHADOW"), ("SHADOW", "SHADOW"), ("DISABLED", "DISABLED")):
            ch._system_cache.clear()
            if cached:
                ch._system_cache["global"] = (cached, time.time() - 3600)  # expired: a read is attempted
            assert ch.get_system_mode() == expected, (cached, expected)
        ch._system_cache.clear()
        assert ch.is_system_disabled() is False and ch.get_system_mode() != "ACTIVE"

    class BrokenDB:
        def query(self, *a, **k):
            raise OperationalError("SELECT 1", {}, Exception("database is down"))

        def rollback(self):
            pass

    assert wf._system_mode(BrokenDB()) == "SHADOW"
    print("✅ PASS: an unreadable mode is SHADOW (or the last DISABLED), never ACTIVE")


def test_change_reverted_on_the_base_branch_is_never_deployed():
    # 2 Dec 2026, PR #25: the remediation PR was merged and, 90 seconds later, a "Revert" PR was merged too.
    w = wft.World()
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    original = w.github.commits["c0"][wft.base.REL]
    w.github._commit("main", {**w.github.branches["main"], wft.base.REL: original})      # the revert lands on the base
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and _untouched(w), view
    assert view["github"]["change_still_on_base"] is False
    (event,) = _events(w, "CHANGE_REVERTED_ON_BASE")
    assert event["base_branch"] == "main"
    assert view["failure"]["code"] == "CHANGE_REVERTED_ON_BASE" and view["failure"]["step"] == "merge"
    assert w.incident().status == wft.IncidentStatus.ESCALATED

    # Unrelated commits on the base that leave the manifest as merged do not block the deployment.
    w2 = wft.World()
    run2, _ = w2.approve()
    w2.advance(run2["id"])
    w2.github.merge(1)
    w2.github._commit("main", {**w2.github.branches["main"], "README.md": b"docs"})
    view = w2.advance(run2["id"])
    assert view["stage"] == wf.READY_TO_DEPLOY and view["github"]["change_still_on_base"] is True
    print("PASS: a change reverted on the base branch after the merge is not deployed; other commits do not block")


def test_ci_status_falls_back_to_the_commit_check_runs():
    # GitHub's workflow-run search returned nothing for a commit whose run had finished (PR #25).
    from engine.github_gateway import PyGithubGateway

    class Obj:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class Repo:
        def __init__(self, runs, checks):
            self.runs, self.checks = runs, checks

        def get_workflow_runs(self, head_sha):
            return self.runs

        def get_commit(self, sha):
            return Obj(get_check_runs=lambda: self.checks)

    def gateway(runs, checks):
        g = PyGithubGateway.__new__(PyGithubGateway)
        g.repo_full_name, g._repo = "o/r", Repo(runs, checks)
        return g

    run = Obj(name="CI", event="pull_request", status="completed", conclusion="success", html_url="u")
    ok = Obj(name="Python tests", status="completed", conclusion="success", html_url="c1")
    busy = Obj(name="Dashboard build", status="in_progress", conclusion=None, html_url="c2")
    bad = Obj(name="Config validation", status="completed", conclusion="failure", html_url="c3")

    assert wf.ci_summary(gateway([run], [bad]).ci_runs("a" * 40)) == "success"      # workflow runs win when listed
    assert wf.ci_summary(gateway([], [ok, ok]).ci_runs("a" * 40)) == "success"      # fallback: all checks passed
    assert wf.ci_summary(gateway([], [ok, busy]).ci_runs("a" * 40)) == "pending"
    assert wf.ci_summary(gateway([], [ok, bad]).ci_runs("a" * 40)) == "failure"
    assert wf.ci_summary(gateway([], []).ci_runs("a" * 40)) == "pending"            # nothing reported yet
    print("PASS: CI status uses the commit's check runs when the workflow-run search is empty")


def test_worker_start_resumes_only_runs_that_schedule_themselves():
    from workers.tasks import open_run_ids

    w = wft.World()
    run, _ = w.approve()
    assert open_run_ids(w.SF) == [run["id"]]                 # APPROVED: the PR step is still owed
    w.advance(run["id"])
    assert open_run_ids(w.SF) == [run["id"]]                 # PR_OPEN: polling
    w2 = wft.World(mode="SHADOW")
    run2 = _merged_in_shadow(w2)
    assert open_run_ids(w2.SF) == []                         # READY_TO_DEPLOY waits for a person
    run_id = wft.World().to_verifying()
    w3 = wft.World()
    done = w3.to_verifying()
    for _ in range(6):
        w3.clock.tick(10)
        view = w3.advance(done)
    assert view["stage"] == wf.RESOLVED and open_run_ids(w3.SF) == []
    print("PASS: a starting worker resumes runs in APPROVED/PR_OPEN/DEPLOYING/VERIFYING only")


def test_rollback_with_unconfirmed_rollout_still_opens_the_revert_pr():
    # The deployment's rollout fails, the rollback patch is applied, but its rollout cannot be confirmed either.
    w = wft.World(kube=wft.FakeKube(rollout_ok=False))
    run, _ = w.approve()
    w.advance(run["id"])
    w.github.merge(1)
    w.advance(run["id"])                                    # merged -> READY_TO_DEPLOY (scheduled)
    view = w.advance(run["id"])
    for _ in range(3):
        if view["stage"] in (wf.ROLLED_BACK, wf.ROLLBACK_FAILED):
            break
        w.clock.tick(1000)
        view = w.advance(run["id"])
    assert view["stage"] == wf.ROLLBACK_FAILED, view["stage"]
    assert w.kube.memory == "100Mi"                          # the previous value is back in the cluster
    assert view["rollback"]["patch_returncode"] == 0 and view["rollback"]["git_revert"]["created"] is True
    revert = [p for p in w.github.prs if p["head_ref"].startswith("autofixops/revert-")]
    assert len(revert) == 1 and revert[0]["base_ref"] == "main"
    print("PASS: a rollback whose rollout cannot be confirmed still opens the revert PR, so Git follows the cluster")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    print(f"\n{len(tests)} deploy-safety tests passed")
