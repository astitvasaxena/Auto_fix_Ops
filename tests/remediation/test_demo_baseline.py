"""
Demo baseline restore drill (engine/demo_baseline.py).
======================================================
Fakes only: an in-memory GitHub, a fake kubectl and an in-memory database. No network or cluster.

Run: python tests/remediation/test_demo_baseline.py   (or under pytest)
"""
import datetime
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT / "tests" / "ai"))

import test_remediation_workflow as wft
from api.models import Incident, RemediationRun, SystemConfig, SystemMode
from engine import demo_baseline as db_mod
from engine import deployer as dep
from engine.patch_safety import TARGET_MANIFEST

BRANCH = "demo/crashloop-base"
ENV = {"DEMO_BASELINE_RESET": "true", "DEPLOY_MODE": "kubectl", "DEPLOY_KUBE_CONTEXT": "docker-desktop",
       "DEPLOY_ALLOWED_TARGETS": "autofixops/autofixops-target-app", "REMEDIATION_BASE_BRANCH": BRANCH}
NOW = datetime.datetime(2026, 12, 2, 18, 0, 0)
MANIFEST = (REPO_ROOT / TARGET_MANIFEST).read_bytes().replace(b"\r\n", b"\n")


def _manifest(memory="1600Mi", cpu="1", flag="true") -> bytes:
    text = MANIFEST.decode()
    text = text.replace('memory: "200Mi"', f'memory: "{memory}"').replace('cpu: "500m"', f'cpu: "{cpu}"')
    text = text.replace('value: "true"', f'value: "{flag}"')
    assert f'memory: "{memory}"' in text and f'cpu: "{cpu}"' in text and f'value: "{flag}"' in text
    return text.encode()


class Kube(wft.FakeKube):
    """FakeKube plus the chaos ConfigMap and a feature flag."""

    def __init__(self, memory="1600Mi", cpu="1", flag="true", chaos=None, **kw):
        super().__init__(memory=memory, **kw)
        c = self.deployment["spec"]["template"]["spec"]["containers"][0]
        c["resources"]["limits"]["cpu"] = cpu
        c["env"] = [{"name": "RESPONSE_CACHE_ENABLED", "value": flag}]
        self.chaos = chaos or {}

    def __call__(self, argv, timeout):
        if argv[5:7] == ["get", "configmap"]:
            self.argvs.append(argv)
            return dep.CommandResult(0, json.dumps({"data": self.chaos}), "")
        return super().__call__(argv, timeout)

    @property
    def limits(self):
        c = self.deployment["spec"]["template"]["spec"]["containers"][0]
        return c["resources"]["limits"]["memory"], c["resources"]["limits"]["cpu"], c["env"][0]["value"]


class World:
    def __init__(self, mode="ACTIVE", kube=None, manifest=None, quiet_h=5, env=None):
        self.SF = wft.base._factory()
        self.env = {**ENV, **(env or {})}
        self.kube = kube or Kube()
        self.github = wft.FakeGitHub(_manifest() if manifest is None else manifest)
        self.github.branches[BRANCH] = dict(self.github.branches["main"])
        self.github.heads[BRANCH] = "c0"
        db = self.SF()
        db.merge(SystemConfig(id="global", system_mode=SystemMode(mode)))
        db.commit()
        db.close()
        self.incident_id = wft.base._add_incident(self.SF, report=wft.base._report(confidence=0.9))
        self.touch(NOW - datetime.timedelta(hours=quiet_h))

    def touch(self, when):
        db = self.SF()
        db.query(Incident).update({"created_at": when, "updated_at": when})
        db.commit()
        db.close()

    def add_run(self, stage, when):
        import uuid
        db = self.SF()
        db.add(RemediationRun(incident_id=self.incident_id, proposal_id=uuid.uuid4(), report_sha256="0" * 64,
                              diff_sha256="0" * 64, target_key="autofixops/Deployment/autofixops-target-app",
                              stage=stage, created_at=when, updated_at=when))
        db.commit()
        db.close()

    def tick(self, now=NOW):
        return db_mod.tick(self.SF, lambda: (self.github, {"configured": True}), self.kube, self.env, now)

    def remote(self, branch=BRANCH) -> str:
        return self.github.branches[branch][TARGET_MANIFEST].decode()

    def untouched(self) -> bool:
        return self.kube.applied == [] and not any(c[0] == "put_file" for c in self.github.calls)


def test_restores_github_and_cluster_after_the_quiet_period():
    w = World(kube=Kube(memory="1600Mi", cpu="1", flag="false"), manifest=_manifest("1600Mi", "1", "false"))
    main_before = w.remote("main")
    result = w.tick()
    assert result["status"] == "RESTORED", result
    assert w.kube.limits == ("800Mi", "500m", "true")
    assert len(w.kube.applied) == 1                                   # one patch -> one rollout
    assert 'memory: "800Mi"' in w.remote() and 'cpu: "500m"' in w.remote() and 'value: "true"' in w.remote()
    assert w.remote("main") == main_before                            # the default branch is never written
    (commit,) = [c for c in w.github.calls if c[0] == "put_file"]
    assert commit[1] == BRANCH and "restore target baseline" in commit[2]
    assert result["github"]["changed"]["memory"] == ["1600Mi", "800Mi"]
    # Only the three values changed in the manifest.
    before, after = _manifest("1600Mi", "1", "false").decode().split("\n"), w.remote().split("\n")
    assert len(before) == len(after) and sum(a != b for a, b in zip(before, after)) == 3

    # Running again changes nothing.
    again = w.tick()
    assert again["status"] == "IN_SYNC" and len(w.kube.applied) == 1
    assert len([c for c in w.github.calls if c[0] == "put_file"]) == 1
    print("PASS: after the quiet period GitHub and the cluster return to the baseline, once")


def test_custom_baseline_and_partial_drift():
    # GitHub already at the baseline, the cluster is not: only the cluster is changed.
    w = World(kube=Kube(memory="3200Mi", cpu="500m"), manifest=_manifest("400Mi", "500m"),
              env={"DEMO_BASELINE_MEMORY_LIMIT": "400Mi"})
    result = w.tick()
    assert result["status"] == "RESTORED" and w.kube.limits == ("400Mi", "500m", "true")
    assert result["github"]["commit_sha"] is None and not any(c[0] == "put_file" for c in w.github.calls)
    print("PASS: a custom baseline is honoured and only the side that drifted is written")


def test_never_runs_when_it_should_not():
    cases = {
        "DISABLED": World(env={"DEMO_BASELINE_RESET": "false"}),
        "NOT_ACTIVE": World(mode="SHADOW"),
        "NOT_QUIET_YET": World(quiet_h=1),
        "CHAOS_ACTIVE": World(kube=Kube(chaos={"STARTUP_MEMORY_MB": "1600",
                                               "CHAOS_EXPIRES_AT": str(int(db_mod._epoch(NOW)) + 600)})),
        "BASE_BRANCH_REQUIRED": World(env={"REMEDIATION_BASE_BRANCH": ""}),
        "DEPLOY_DISABLED": World(env={"DEPLOY_MODE": "disabled"}),
        "TARGET_NOT_ALLOWLISTED": World(env={"DEPLOY_ALLOWED_TARGETS": "autofixops/other"}),
        "CONFIG_INVALID": World(env={"DEMO_BASELINE_MEMORY_LIMIT": "lots"}),
    }
    for code, w in cases.items():
        result = w.tick()
        assert result["status"] == "SKIPPED" and result["code"] == code, (code, result)
        assert w.untouched(), code

    # An open remediation run blocks it; a recently finished one restarts the quiet period.
    w = World()
    w.add_run("PR_OPEN", NOW - datetime.timedelta(hours=4))
    assert w.tick()["code"] == "RUN_IN_PROGRESS" and w.untouched()
    w = World()
    w.add_run("RESOLVED", NOW - datetime.timedelta(minutes=30))
    assert w.tick()["code"] == "NOT_QUIET_YET" and w.untouched()
    assert w.tick(NOW + datetime.timedelta(hours=2))["status"] == "RESTORED"

    # An expired fault does not block it.
    w = World(kube=Kube(chaos={"STARTUP_MEMORY_MB": "1600", "CHAOS_EXPIRES_AT": str(int(db_mod._epoch(NOW)) - 5)}))
    assert w.tick()["status"] == "RESTORED"
    print("PASS: off by default; waits for ACTIVE, quiet, no open run, no live fault, an explicit base branch")


def test_quiet_period_is_configurable():
    w = World(quiet_h=2.5, env={"DEMO_BASELINE_RESET_HOURS": "3"})
    assert w.tick()["code"] == "NOT_QUIET_YET" and w.untouched()
    w = World(quiet_h=2.5)                                           # default: 2 hours
    assert w.tick()["status"] == "RESTORED"
    print("PASS: DEMO_BASELINE_RESET_HOURS sets the quiet period (default 2)")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("\nALL DEMO BASELINE TESTS PASSED")
