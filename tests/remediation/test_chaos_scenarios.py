"""
Chaos scenarios drill: each Kubernetes fault, its evidence, its own remediation, verified recovery.
===================================================================================================
- CPU Spike: background work above the CPU limit -> backlog -> /ready fails -> pod Running, 0/1 Ready.
  Evidence: readiness-probe failures, no restarts/OOM, CPU measured at the limit. Fix: CPU limit (2x).
- Memory Leak: the response cache grows while RESPONSE_CACHE_ENABLED is "true". Evidence: memory still
  growing + the live flag. Fix: DISABLE_FEATURE_FLAG ("true" -> "false" in deployment.yaml), never a
  larger memory limit. Verification also requires memory to stop growing after the deployment.
- Crash Loop is covered by test_crash_loop.py and must keep working unchanged.
Every flow goes through the real proposer, approval, PR, CI gate, merge check, kubectl JSON patch and
verification, with fakes for GitHub, kubectl and Prometheus. No network, cluster or LLM.

Run: python tests/remediation/test_chaos_scenarios.py   (or under pytest)
"""
import os
import sys
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests" / "ai"))
sys.path.insert(0, str(HERE))

import test_crash_loop as cl
import test_patch_proposals as base
import test_remediation_workflow as wft
from api.models import Incident, IncidentStatus
from engine import deployer as dep
from engine import k8s_chaos, k8s_evidence, recovery_verifier as rv
from engine import patch_proposer as pp
from engine import remediation_workflow as wf
from engine.ai_diagnostics import AIIncidentReport, build_evidence_query
from engine.baseline import RuleBasedDiagnosisEngine
from engine.patch_diff import PatchDiffError, check_diff_policy, parse_unified_diff_strict, make_unified_diff
from engine.patch_generator import HARD_CAPS, PatchBoundsError, PatchGenerator, format_cpu, parse_cpu

MIB = 1024 ** 2
FLAG_LINE = '          value: "true"'
FLAG_MANIFEST = base.MANIFEST_LF.replace(
    "        - containerPort: 8000\n",
    "        - containerPort: 8000\n        env:\n        - name: RESPONSE_CACHE_ENABLED\n" + FLAG_LINE + "\n", 1)
REAL_MANIFEST = base.REAL_MANIFEST.read_bytes().decode("utf-8").replace("\r\n", "\n")
POD = "autofixops-target-app-7d9-x1"
READINESS_EVENT = {"reason": "Unhealthy", "message": "Readiness probe failed: HTTP probe failed with statuscode: 503",
                   "count": 6, "involvedObject": {"name": POD}, "lastTimestamp": "2026-10-31T12:01:00Z"}


def _load_app():
    """The target app, loaded once per process (it registers Prometheus collectors on import)."""
    import importlib.util
    app = sys.modules.get("target_app_under_test")
    if app is None:
        spec = importlib.util.spec_from_file_location(
            "target_app_under_test", str(REPO_ROOT / "kubernetes_integration" / "target_app" / "app.py"))
        app = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app)
        sys.modules["target_app_under_test"] = app
    return app


def _real_container():
    """The real manifest's container as it is now. A merged remediation PR changes its CPU limit or its
    feature flag, so tests that run against it take those values from it (as base.real_manifest_report does)."""
    import yaml

    return yaml.safe_load(REAL_MANIFEST)["spec"]["template"]["spec"]["containers"][0]


def _evidence(**cluster):
    return k8s_evidence.collect(cl.LABELS, env=cl.ENV, runner=cl.FakeCluster(**cluster))


def _starved_evidence(readiness_events=(READINESS_EVENT,), **cluster):
    """A pod that is running, not ready, never restarted (the CPU Spike outage)."""
    kw = dict(reason=None, restarts=0, waiting=None, extra_events=readiness_events)
    kw.update(cluster)
    return _evidence(**kw)


def _leak_evidence(**cluster):
    kw = dict(reason=None, restarts=0, waiting=None)
    kw.update(cluster)
    return _evidence(**kw)


def _raw(evidence, growth=0.0):
    return {"labels": cl.LABELS, "raw_context": {
        "telemetry": {"cpu_available": True, "memory_available": True, "memory_growth_mib_per_min": growth},
        "kubernetes": evidence}}


def _down_cpu_report(cpu_peak=0.49, **overrides):
    report = base._cpu_report(incident_type="TARGET_APP_DOWN", incident_summary="The target is out of service.",
                              rule_engine={"root_cause_classification": "CPU_RESOURCE_STARVATION",
                                           "action": {"type": "INCREASE_CPU_LIMIT", "patch_value": "1"}})
    report["incident_context"]["alert"]["name"] = "TargetAppDown"
    report["incident_context"]["telemetry"]["summary"]["cpu_peak"] = cpu_peak
    report.update(overrides)
    return report


def _leak_report(**overrides):
    report = base._report(
        incident_summary="Memory keeps growing.",
        proposed_action={"type": "DISABLE_FEATURE_FLAG", "target": "target-app", "rationale": "leak in the cache"},
        rule_engine={"root_cause_classification": "MEMORY_LEAK_OOM_RISK",
                     "action": {"type": "DISABLE_FEATURE_FLAG", "flag": "RESPONSE_CACHE_ENABLED", "patch_value": "false"}})
    report["incident_context"]["alert"]["name"] = "TargetAppMemoryLeak"
    report.update(overrides)
    return report


def _llm():
    return base.MenuStubLLM(rationale="Memory keeps growing while the response cache is on; turning it off stops it.")


# ─── Target app: genuine faults ───

def test_cpu_work_backlog_grows_only_when_cpu_is_short_and_fails_readiness():
    from fastapi import Response

    app = _load_app()
    samples = {}

    def run(millicores, seconds, cpu_share):
        # cpu_share < 1 models a CPU limit (as a cgroup quota would): only that share of the thread's
        # real CPU time counts as work done, so the work needs proportionally more CPU than it gets.
        stop = time.time() + seconds
        clock = (lambda: time.thread_time() * cpu_share) if cpu_share < 1 else time.thread_time
        worker = threading.Thread(target=app._process_work, args=(millicores, stop),
                                  kwargs={"cpu_clock": clock}, daemon=True)
        worker.start()
        time.sleep(seconds - 0.25)
        backlog = app.work["backlog_s"]
        worker.join(2)
        return backlog

    samples["enough_cpu"] = run(300, 1.2, cpu_share=1)
    samples["starved"] = run(900, 1.6, cpu_share=0.5)    # 900m of work, half a core: backlog ~0.4s/s
    assert samples["enough_cpu"] < 0.15, samples
    assert samples["starved"] > 0.25, samples
    assert app.work["backlog_s"] == 0.0                                  # stops (and clears) at its expiry
    app.work["backlog_s"] = app.READY_MAX_BACKLOG_S + 5
    response = Response()
    assert app.ready(response)["status"] == "overloaded" and response.status_code == 503
    assert app.health() == {"status": "ok"}                             # liveness unaffected: no restarts
    app.work["backlog_s"] = 0.2
    response = Response()
    assert app.ready(response)["status"] == "ready" and response.status_code == 200
    print(f"✅ PASS: work backlog {samples['enough_cpu']:.2f}s with CPU to spare, {samples['starved']:.2f}s when "
          f"starved; /ready 503 above {app.READY_MAX_BACKLOG_S:g}s, /health stays 200")


def test_response_cache_flag_controls_the_leak():
    from unittest.mock import patch

    app = _load_app()
    env = {"LEAK_MB_PER_MIN": "40", "CHAOS_EXPIRES_AT": str(time.time() + 60)}
    with patch.dict(os.environ, {**env, "RESPONSE_CACHE_ENABLED": "true"}):
        assert app.chaos_settings()["leak_mb_per_min"] == 40
    with patch.dict(os.environ, {**env, "RESPONSE_CACHE_ENABLED": "false"}):
        s = app.chaos_settings()
        assert s["leak_mb_per_min"] == 0 and s["response_cache_enabled"] is False and s["active"]
    print("✅ PASS: the leak runs only while RESPONSE_CACHE_ENABLED is true; the fault itself stays set")


def test_manifest_has_the_flag_and_a_separate_readiness_probe():
    c = _real_container()
    # "true" until a merged leak remediation turns it off; either way a quoted string the proposer can patch.
    flags = [e.get("value") for e in c["env"] if e.get("name") == "RESPONSE_CACHE_ENABLED"]
    assert flags in (["true"], ["false"]), flags
    assert '- name: RESPONSE_CACHE_ENABLED\n          value: "' in REAL_MANIFEST
    assert c["readinessProbe"]["httpGet"]["path"] == "/ready" and c["livenessProbe"]["httpGet"]["path"] == "/health"
    print(f"✅ PASS: deployment.yaml: feature flag RESPONSE_CACHE_ENABLED={flags[0]!r}, readiness /ready, liveness /health")


# ─── Chaos injection guards ───

def test_chaos_faults_refuse_a_cluster_that_cannot_show_them():
    cfg = dep.read_config(cl.ENV)
    target = dep.Target("autofixops", "autofixops-target-app", "target-app", "memory", "0", "0")

    def refused(fault, **cluster):
        c = cl.FakeCluster(restarts=0, **cluster)
        try:
            k8s_chaos.inject(cfg, target, fault, runner=c)
        except dep.DeployBlocked as exc:
            assert exc.code == "CHAOS_INVALID" and all(a[5] == "get" for a in c.argvs), c.argvs   # nothing written
            return exc.detail
        raise AssertionError(f"{fault} {cluster} was not refused")

    assert "revert the remediation PR" in refused("memory_leak", flag="false")
    assert "apply the current deployment.yaml" in refused("memory_leak", flag=None)
    assert "readiness probe is not /ready" in refused("cpu_spike", readiness="/health")
    assert "too high" in refused("cpu_spike", cpu="1")                  # 1300m of work cannot run in one thread
    c = cl.FakeCluster(restarts=0)
    assert k8s_chaos.inject(cfg, target, "cpu_spike", runner=c)["cpu_demand_millicores"] == 650
    st = k8s_chaos.status(cfg, target, runner=c)
    assert st["feature_flags"] == {"RESPONSE_CACHE_ENABLED": "true"} and st["readiness_path"] == "/ready"
    print("✅ PASS: leak needs the cache flag on, CPU spike needs /ready and a limit one thread can exceed")


# ─── Evidence, rule engine, analyst query ───

def test_evidence_reports_readiness_failures_and_feature_flags():
    s = _starved_evidence(readiness_events=(READINESS_EVENT, {
        "reason": "Unhealthy", "message": "Liveness probe failed: timeout", "count": 2,
        "involvedObject": {"name": POD}, "lastTimestamp": "2026-10-31T12:01:01Z"}))["summary"]
    assert (s["ready_pods"], s["restart_count"], s["readiness_failures"], s["liveness_failures"]) == (0, 0, 6, 2)
    assert s["feature_flags"] == {"RESPONSE_CACHE_ENABLED": "true"} and s["live_cpu_limit"] == "500m"
    print("✅ PASS: evidence: 0/1 ready, 6 readiness / 2 liveness probe failures, live feature flags")


def test_rule_engine_tells_the_three_faults_apart_from_evidence():
    engine = RuleBasedDiagnosisEngine()
    cpu = [{"metric": {}, "value": [0, "0.49"]}]
    starved = engine.analyze("TargetAppDown", {"kubernetes": _starved_evidence(), "metrics": {"cpu": cpu}})
    assert (starved["root_cause_classification"], starved["action"]["type"], starved["action"]["patch_value"]) == (
        "CPU_RESOURCE_STARVATION", "INCREASE_CPU_LIMIT", "1")
    leak = engine.analyze("TargetAppMemoryLeak", {"kubernetes": _leak_evidence(),
                                                  "telemetry": {"memory_growth_mib_per_min": 30.0}})
    assert leak["action"] == {"type": "DISABLE_FEATURE_FLAG", "target": None, "flag": "RESPONSE_CACHE_ENABLED",
                              "patch_value": "false"}
    crash = engine.analyze("TargetAppDown", {"kubernetes": _evidence(), "metrics": {"cpu": []}})
    assert crash["root_cause_classification"] == "CRASH_LOOP_BACKOFF"            # unchanged for the crash loop
    flag_off = engine.analyze("TargetAppMemoryLeak", {"kubernetes": _leak_evidence(flag="false"),
                                                      "telemetry": {"memory_growth_mib_per_min": 30.0}})
    assert flag_off["action"]["type"] == "INCREASE_MEMORY_LIMIT"                  # alert-name rule; Stage 2 refuses it
    low = engine.analyze("TargetAppDown", {"kubernetes": _starved_evidence(), "metrics": {"cpu": [
        {"metric": {}, "value": [0, "0.2"]}]}})
    assert low["root_cause_classification"] == "CRASH_LOOP_BACKOFF"               # not near the CPU limit
    assert engine.analyze("SomethingElse", {"kubernetes": _starved_evidence(),
                                            "metrics": {"cpu": cpu}})["action"]["type"] == "ESCALATE"
    print("✅ PASS: rule engine: starved+not ready -> CPU limit, growing+flag on -> flag off, OOM crash loop unchanged")


def test_analyst_vocabulary_and_evidence_query():
    report = {k: v for k, v in _leak_report().items() if k in AIIncidentReport.model_fields}
    assert AIIncidentReport.model_validate(report).proposed_action.type == "DISABLE_FEATURE_FLAG"

    def ctx(evidence, growth=None, cpu_peak=0.1):
        return {"telemetry": {"summary": {"cpu_peak": cpu_peak}, "memory_growth_mib_per_min": growth},
                "kubernetes": {"summary": evidence["summary"]}}

    assert build_evidence_query(ctx(_starved_evidence(), cpu_peak=0.49)) == (
        "CPU usage at its CPU limit, CPU throttling. Pod running but not ready, readiness probe failing under load")
    assert build_evidence_query(ctx(_leak_evidence(), growth=30.0)) == "memory growing, memory leak suspected"
    assert build_evidence_query(ctx(_evidence())) is None                       # crash loop: main query only
    print("✅ PASS: DISABLE_FEATURE_FLAG is in the analyst vocabulary; evidence-only runbook query for CPU/leak")


# ─── Proposer: CPU Spike outage ───

def test_cpu_starved_down_target_gets_the_bounded_cpu_maximum():
    llm = base.MenuStubLLM()
    result, _, SF, _ = base.run_case(report=_down_cpu_report(), raw_payload=_raw(_starved_evidence()), llm=llm)
    assert result["status"] == pp.VALIDATED, (result["reason_code"], result.get("reason_detail"))
    row = base._rows(SF)[0]
    assert row.candidates["values"] == ["1"] and row.proposed_values["new_value"] == "1"
    facts = {f["id"]: f["text"] for f in row.evidence["facts_offered"]}
    assert "not ready" in facts["K1"] and "6 readiness probe failures" in facts["K1"] and "98%" in facts["F4"]
    assert "MENU for the cpu limit: 1" in llm.prompts[0]
    llm = base.MenuStubLLM()                        # 92%: outside the saturation band, still only the maximum
    result, _, SF3, _ = base.run_case(report=_down_cpu_report(cpu_peak=0.46), raw_payload=_raw(_starved_evidence()),
                                      llm=llm)
    assert result["status"] == pp.VALIDATED and base._rows(SF3)[0].candidates["values"] == ["1"], result
    # The real manifest at its current CPU limit: the pod ran with it and peaked at 98% of it.
    real_cpu = _real_container()["resources"]["limits"]["cpu"]
    real_mc = parse_cpu(real_cpu)
    expected = format_cpu(min(2 * real_mc, parse_cpu(HARD_CAPS["cpu"])))
    rule = {"root_cause_classification": "CPU_RESOURCE_STARVATION",
            "action": {"type": "INCREASE_CPU_LIMIT", "patch_value": expected}}
    real, _, SF2, _ = base.run_case(report=_down_cpu_report(cpu_peak=0.98 * real_mc / 1000, rule_engine=rule),
                                    raw_payload=_raw(_starved_evidence(cpu=real_cpu)),
                                    llm=base.MenuStubLLM(), manifest=REAL_MANIFEST)
    assert real["status"] == pp.VALIDATED and base._rows(SF2)[0].proposed_values["new_value"] == expected, (real_cpu, real)
    print(f"✅ PASS: TARGET_APP_DOWN + running-not-ready + CPU at 98% of 500m -> VALIDATED 1 core "
          f"(real manifest: {real_cpu} -> {expected})")


def test_cpu_outage_needs_starvation_evidence():
    cases = [
        ("no readiness failures", _down_cpu_report(), _starved_evidence(readiness_events=()), "INCONSISTENT_DIAGNOSIS"),
        ("restarting (OOMKilled)", _down_cpu_report(), _starved_evidence(reason="OOMKilled", restarts=3),
         "INCONSISTENT_DIAGNOSIS"),
        ("restarted (no reason)", _down_cpu_report(), _starved_evidence(restarts=2), "INCONSISTENT_DIAGNOSIS"),
        ("CPU far below the limit", _down_cpu_report(cpu_peak=0.3), _starved_evidence(), "INSUFFICIENT_EVIDENCE"),
        ("CPU at 85%: busy, not starved", _down_cpu_report(cpu_peak=0.425), _starved_evidence(),
         "INSUFFICIENT_EVIDENCE"),
        ("ran with another limit", _down_cpu_report(), _starved_evidence(cpu="400m"), "INSUFFICIENT_EVIDENCE"),
    ]
    for name, report, evidence, code in cases:
        result, llm, _, _ = base.run_case(report=report, raw_payload=_raw(evidence), llm=base.MenuStubLLM())
        assert (result["reason_code"], bool(llm.prompts)) == (code, False), (name, result)
    print("✅ PASS: a down target gets a CPU increase only when running, not ready, unrestarted and CPU near the limit")


# ─── Proposer: Memory Leak ───

def test_leak_turns_the_feature_flag_off_and_nothing_else():
    llm = _llm()
    result, _, SF, _ = base.run_case(report=_leak_report(), raw_payload=_raw(_leak_evidence(), growth=30.0),
                                     llm=llm, manifest=FLAG_MANIFEST)
    assert result["status"] == pp.VALIDATED, (result["reason_code"], result.get("reason_detail"))
    row = base._rows(SF)[0]
    assert row.candidates["values"] == ["false"] and row.candidates["hard_cap"] is None
    assert row.proposed_values == {"op": "replace_scalar", "old_value": "true", "new_value": "false",
                                   "old_text": '"true"', "new_text": '"false"',
                                   "field_path": "spec.template.spec.containers[0].env[name=RESPONSE_CACHE_ENABLED].value"}
    assert row.previous_values == {"env_target-app_RESPONSE_CACHE_ENABLED": "true"}
    changed = [l for l in row.unified_diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    assert changed == ["-" + FLAG_LINE, '+          value: "false"'], changed
    assert row.model_info["prompt_version"] == "flag-decision/1"
    assert "MENU for the RESPONSE_CACHE_ENABLED feature flag: false" in llm.prompts[0]
    facts = {f["id"]: f["text"] for f in row.evidence["facts_offered"]}
    assert "30.0 MiB/min" in facts["F3"] and 'RESPONSE_CACHE_ENABLED="true"' in facts["F4"]
    # The real manifest with its current flag, which the pod also runs with.
    real_flag = next(e["value"] for e in _real_container()["env"] if e["name"] == "RESPONSE_CACHE_ENABLED")
    real, real_llm, SF2, _ = base.run_case(report=_leak_report(), llm=_llm(), manifest=REAL_MANIFEST,
                                           raw_payload=_raw(_leak_evidence(flag=real_flag), growth=30.0))
    if real_flag == "true":
        assert real["status"] == pp.VALIDATED and base._rows(SF2)[0].proposed_values["new_value"] == "false", real
    else:   # a merged leak remediation already turned it off: nothing left to turn off
        assert (real["status"], real["reason_code"], bool(real_llm.prompts)) == (
            pp.NOT_GENERATED, "INSUFFICIENT_EVIDENCE", False), real
    print(f"✅ PASS: leak + flag on -> VALIDATED one-line diff RESPONSE_CACHE_ENABLED \"true\" -> \"false\" "
          f"(real manifest: flag {real_flag!r})")


def test_flag_is_turned_off_only_for_a_measured_leak_in_that_feature():
    no_flag = base.MANIFEST_LF
    already_off = FLAG_MANIFEST.replace(FLAG_LINE, '          value: "false"')
    cases = [
        ("not growing", _leak_report(), _raw(_leak_evidence(), growth=4.9), FLAG_MANIFEST, "INSUFFICIENT_EVIDENCE"),
        ("growth unknown", _leak_report(), _raw(_leak_evidence(), growth=None), FLAG_MANIFEST, "INSUFFICIENT_EVIDENCE"),
        ("live flag off", _leak_report(), _raw(_leak_evidence(flag="false"), growth=30.0), FLAG_MANIFEST,
         "INSUFFICIENT_EVIDENCE"),
        ("no k8s evidence", _leak_report(), {"labels": cl.LABELS, "raw_context": {"telemetry": {
            "memory_growth_mib_per_min": 30.0}}}, FLAG_MANIFEST, "INSUFFICIENT_EVIDENCE"),
        ("CPU diagnosis", _leak_report(incident_type="HIGH_CPU"), _raw(_leak_evidence(), growth=30.0), FLAG_MANIFEST,
         "INCONSISTENT_DIAGNOSIS"),
        ("manifest already off", _leak_report(), _raw(_leak_evidence(), growth=30.0), already_off, "AT_BOUND"),
        ("manifest has no flag", _leak_report(), _raw(_leak_evidence(), growth=30.0), no_flag, "CURRENT_VALUE_MISSING"),
    ]
    for name, report, raw, manifest, code in cases:
        result, llm, _, _ = base.run_case(report=report, raw_payload=raw, llm=_llm(), manifest=manifest)
        assert (result["reason_code"], bool(llm.prompts)) == (code, False), (name, result)
    bad = base.StubLLM(response=base._decision(new_value="true", fact_ids=("F3",),
                                               runbook_ids=("k8s-oomkilled-memory-pressure",), rationale="keep it on"))
    result, _, _, _ = base.run_case(report=_leak_report(), raw_payload=_raw(_leak_evidence(), growth=30.0),
                                    llm=bad, manifest=FLAG_MANIFEST)
    assert (result["status"], result["reason_code"]) == (pp.REJECTED, "LLM_INVALID_CHOICE"), result
    # Defence in depth: even if the model's menu were wider, the bounds check refuses anything but "false".
    from unittest.mock import patch
    real_model = pp.build_decision_model
    with patch.object(pp, "build_decision_model", lambda f, r, c: real_model(f, r, c + ["true"])):
        result, _, _, _ = base.run_case(report=_leak_report(), raw_payload=_raw(_leak_evidence(), growth=30.0),
                                        llm=bad, manifest=FLAG_MANIFEST)
    assert (result["status"], result["reason_code"]) == (pp.REJECTED, "BOUNDS_VIOLATION"), result
    memory, llm, _, _ = base.run_case(report=base._report(), raw_payload=_raw(_leak_evidence(), growth=30.0),
                                      llm=base.MenuStubLLM())
    assert memory["reason_code"] == "LEAK_SUSPECTED" and not llm.prompts            # never a larger memory limit
    print("✅ PASS: flag off needs growth >= 5 MiB/min, the live flag on, a memory diagnosis and the flag in the "
          "manifest; the model can only pick \"false\"; a leak never gets more memory")


def test_flag_patch_primitives_are_bounded_and_reversible():
    import copy

    import yaml

    doc = yaml.safe_load(FLAG_MANIFEST)
    before = copy.deepcopy(doc)
    gen = PatchGenerator()
    patched, previous = gen.generate({"type": "DISABLE_FEATURE_FLAG", "flag": "RESPONSE_CACHE_ENABLED",
                                      "patch_value": "false"}, doc)
    assert doc == before and previous == {"env_target-app_RESPONSE_CACHE_ENABLED": "true"}
    assert patched["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"] == "false"
    assert gen.apply_rollback(patched, previous) == before
    for action, manifest in (({"flag": "PATH", "patch_value": "false"}, doc),
                             ({"flag": "RESPONSE_CACHE_ENABLED", "patch_value": "true"}, doc),
                             ({"flag": "RESPONSE_CACHE_ENABLED", "patch_value": "false"}, patched),
                             ({"flag": "RESPONSE_CACHE_ENABLED", "patch_value": "false"}, yaml.safe_load(base.MANIFEST_LF))):
        try:
            gen.generate({"type": "DISABLE_FEATURE_FLAG", **action}, manifest)
            raise AssertionError(action)
        except PatchBoundsError:
            pass
    lines = FLAG_MANIFEST.split("\n")
    at = lines.index(FLAG_LINE) + 1
    for new in ("          value: false", '          value: "maybe"', '          name: "false"'):
        diff = make_unified_diff(base.REL, FLAG_MANIFEST, FLAG_MANIFEST.replace(FLAG_LINE, new))
        try:
            check_diff_policy(parse_unified_diff_strict(diff, base.REL), lines, at, "value")
            raise AssertionError(new)
        except PatchDiffError as exc:
            assert exc.code == "DIFF_POLICY_VIOLATION"
    for path, values in ((("spec.template.spec.containers[0].env[name=PATH].value"), ("true", "false")),
                         ("spec.template.spec.containers[0].env[name=RESPONSE_CACHE_ENABLED].value", ("false", "true")),
                         ("spec.template.spec.containers[0].env[name=RESPONSE_CACHE_ENABLED].value", ("true", "rm"))):
        try:
            dep.target_from_proposal({"kind": "Deployment", "namespace": "autofixops", "name": "autofixops-target-app",
                                      "container": "target-app"},
                                     {"op": "replace_scalar", "field_path": path, "old_value": values[0],
                                      "new_value": values[1]})
            raise AssertionError(path)
        except dep.DeployBlocked as exc:
            assert exc.code == "TARGET_INVALID"
    print("✅ PASS: flag patch: input untouched, exact rollback; other flags/values/lines refused by generator, "
          "diff policy and deployer")


def test_verification_windows_cover_the_delayed_faults():
    cfg = rv.VerifyConfig(health_url="http://x/health", interval_s=10, stabilization_s=60, timeout_s=300)
    t = lambda resource: dep.Target("autofixops", "autofixops-target-app", "target-app", resource, "a", "b")
    assert rv.windows_for(t("memory"), cfg) == (60, 300)
    assert rv.windows_for(t("cpu"), cfg) == (180, 330 + rv.CPU_ALERT_KEEP_FIRING_S) == (180, 450)
    assert rv.windows_for(t("env"), cfg) == (180, 450)   # the leak alert also has keep_firing_for: 2m
    print("✅ PASS: CPU-limit and feature-flag fixes are verified for at least 180s (memory keeps the configured 60s); "
          "a CPU fix also waits out the 2-minute keep_firing_for of its alert")


# ─── Stages 3-4, end to end with fakes ───

class ScenarioProm:
    def __init__(self, memory=60 * MIB, growth_mib_per_min=0.0, cpu=0.66, firing=False):
        self.memory, self.growth, self.cpu, self.firing, self.queries = memory, growth_mib_per_min, cpu, firing, []

    def __call__(self, query):
        self.queries.append(query)
        if query.startswith("ALERTS"):
            return [{"metric": {}, "value": [0, "1"]}] if self.firing else []
        if query.startswith("max(deriv(process_resident_memory_bytes"):
            return [{"metric": {}, "value": [0, str(self.growth * MIB / 60)]}]
        if "process_resident_memory_bytes" in query:
            return [{"metric": {}, "value": [0, str(self.memory)]}]
        if "process_cpu_seconds_total" in query:
            return [{"metric": {}, "value": [0, str(self.cpu)]}]
        return []


class ScenarioWorld(wft.World):
    """wft.World for any VALIDATED proposal: report, incident payload, manifest, alert and fakes."""

    def __init__(self, report, raw, manifest, alert, kube, prom, llm):
        self.SF = base._factory()
        self.incident_id = base._add_incident(self.SF, report=report, raw_payload=raw)
        db = self.SF()
        db.query(Incident).filter(Incident.id == self.incident_id).update({"alert_name": alert})
        db.commit()
        db.close()
        with base.temp_repo(manifest) as root:
            result = pp.run_for_incident(self.SF, self.incident_id, root, llm=llm.runnable, env={}, settings=base.FAST)
        assert result["status"] == pp.VALIDATED, result
        self.proposal_id = uuid.UUID(str(result["proposal_id"]))
        self.new_value = base._rows(self.SF)[0].proposed_values["new_value"]
        self.github = wft.FakeGitHub(manifest.encode("utf-8"))
        self.kube, self.prom, self.clock = kube, prom, wft.Clock()
        self.health, self.scheduled = 200, []
        self.env = dict(wft.ENV)
        self.deps = wf.Deps(github=lambda: (self.github, {"configured": True, "repo": "o/r", "missing": []}),
                            kube_runner=self.kube, http_get=lambda url: self.health, prom_query=self.prom,
                            schedule=lambda run_id, delay: self.scheduled.append(delay), env=self.env, now=self.clock)


def _flag_kube():
    kube = wft.FakeKube()
    kube.deployment["spec"]["template"]["spec"]["containers"][0]["env"] = [
        {"name": "RESPONSE_CACHE_ENABLED", "value": "true"}]
    return kube


def _flag(kube):
    return kube.deployment["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"]


def _cpu(kube):
    return kube.deployment["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["cpu"]


def _leak_world(prom):
    return ScenarioWorld(_leak_report(), _raw(_leak_evidence(), growth=30.0), FLAG_MANIFEST, "TargetAppMemoryLeak",
                         _flag_kube(), prom, _llm())


def _cpu_world(prom):
    return ScenarioWorld(_down_cpu_report(), _raw(_starved_evidence()), base.MANIFEST_LF, "TargetAppDown",
                         wft.FakeKube(), prom, base.MenuStubLLM())


def _verify(w, run_id, max_rounds=60):
    view = None
    for i in range(max_rounds):
        w.clock.tick(10)
        view = w.advance(run_id)
        if view["final"]:
            return view, (i + 1) * 10
    raise AssertionError(f"not final after {max_rounds} rounds: {view['stage']}")


def test_memory_leak_flow_turns_the_cache_off_and_resolves_after_memory_stops_growing():
    w = _leak_world(ScenarioProm(growth_mib_per_min=0.0))
    run_id = w.to_verifying()
    pr = w.github.prs[0]
    assert "DISABLE_FEATURE_FLAG: RESPONSE_CACHE_ENABLED flag true -> false" in pr["title"], pr["title"]
    assert b'value: "false"' in w.github.branches["main"][base.REL]                    # merged before deploying
    assert _flag(w.kube) == "false" and len(w.kube.applied) == 1
    assert {"op": "test", "path": "/spec/template/spec/containers/0/env/0/name",
            "value": "RESPONSE_CACHE_ENABLED"} in w.kube.applied[0]
    view, elapsed = _verify(w, run_id)
    assert view["stage"] == wf.RESOLVED, view["stage"]
    assert view["verification"]["stabilization_s"] == 180 and elapsed >= 60 + 180, elapsed
    checks = {c["name"]: c for c in view["verification"]["rounds"][-1]["checks"]}
    assert checks["flag_applied"]["ok"] and checks["memory_stable"]["ok"] and "0.0 MiB/min" in checks["memory_stable"]["detail"]
    assert "of the memory limit 100Mi" in checks["resource_headroom"]["detail"]
    early = view["verification"]["rounds"][0]["checks"]
    assert any(c["name"] == "memory_stable" and not c["ok"] and "collecting data" in c["detail"] for c in early)
    inc = w.incident()
    assert inc.status == IncidentStatus.RESOLVED
    notes = [e["note"] for e in inc.status_timeline if e.get("event") == "NOTE"]
    assert any("deployed RESPONSE_CACHE_ENABLED flag true -> false" in n for n in notes), notes
    print(f"✅ PASS: leak: approve → PR → CI → merge → flag off → memory stable → RESOLVED after {elapsed}s")


def test_memory_leak_flow_rolls_back_when_memory_keeps_growing():
    w = _leak_world(ScenarioProm(growth_mib_per_min=40.0))
    run_id = w.to_verifying()
    view, elapsed = _verify(w, run_id)
    assert view["stage"] == wf.ROLLED_BACK and elapsed >= 330, (view["stage"], elapsed)
    assert _flag(w.kube) == "true" and view["rollback"]["git_revert"]["created"]
    failing = [c["name"] for c in view["verification"]["rounds"][-1]["checks"] if not c["ok"]]
    assert failing == ["memory_stable"], failing
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: leak still growing after the flag change → rolled back to \"true\", revert PR, ESCALATED")


def test_cpu_spike_flow_doubles_the_cpu_limit_and_resolves_after_the_longer_window():
    w = _cpu_world(ScenarioProm(cpu=0.66))
    run_id = w.to_verifying()
    assert _cpu(w.kube) == "1" and "INCREASE_CPU_LIMIT: cpu limit 500m -> 1" in w.github.prs[0]["title"]
    view, elapsed = _verify(w, run_id)
    assert view["stage"] == wf.RESOLVED and elapsed >= 180, (view["stage"], elapsed)
    checks = {c["name"]: c for c in view["verification"]["rounds"][-1]["checks"]}
    assert "66% of the new cpu limit 1" in checks["resource_headroom"]["detail"] and "memory_stable" not in checks
    assert w.incident().status == IncidentStatus.RESOLVED
    print(f"✅ PASS: CPU spike: approve → PR → CI → merge → 500m→1 → RESOLVED after {elapsed}s (>= 180s)")


class KeepFiringProm(ScenarioProm):
    """ALERTS reports the incident's alert firing for the first `rounds` verification rounds: after a
    CPU fix ends the starvation, keep_firing_for (2 min) plus a scrape and a rule evaluation."""

    def __init__(self, rounds, **kw):
        super().__init__(**kw)
        self.left = rounds

    def __call__(self, query):
        if query.startswith("ALERTS"):
            self.queries.append(query)
            self.left -= 1
            return [{"metric": {}, "value": [0, "1"]}] if self.left >= 0 else []
        return super().__call__(query)


def test_cpu_fix_is_not_rolled_back_while_its_alert_keeps_firing_after_recovery():
    # The alert keeps firing for 160 s after the fix (rounds 1-16): stable from 170 s, RESOLVED at 350 s.
    # With the 330 s timeout from before keep_firing_for, this good fix would have been rolled back.
    w = _cpu_world(KeepFiringProm(16, cpu=0.66))
    run_id = w.to_verifying()
    view, elapsed = _verify(w, run_id)
    assert view["stage"] == wf.RESOLVED and 170 + 180 <= elapsed < 450, (view["stage"], elapsed)
    assert view["verification"]["timeout_s"] == 450 and _cpu(w.kube) == "1"
    first = {c["name"]: c for c in view["verification"]["rounds"][0]["checks"]}
    assert not first["alert_cleared"]["ok"] and "still firing" in first["alert_cleared"]["detail"]
    assert w.incident().status == IncidentStatus.RESOLVED
    print(f"✅ PASS: a CPU fix whose alert keeps firing 160 s after recovery is RESOLVED at {elapsed}s, not rolled back")


def test_cpu_spike_flow_rolls_back_when_still_starved():
    w = _cpu_world(ScenarioProm(cpu=0.97))
    run_id = w.to_verifying()
    view, _ = _verify(w, run_id)
    assert view["stage"] == wf.ROLLED_BACK and _cpu(w.kube) == "500m"
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: CPU still at the new limit → rolled back to 500m, ESCALATED")


def test_no_step_is_skipped_for_the_new_remediations():
    for make in (lambda: _leak_world(ScenarioProm()), lambda: _cpu_world(ScenarioProm())):
        w = make()
        run, _ = w.approve()
        assert w.advance(run["id"])["stage"] == wf.PR_OPEN and w.kube.applied == []
        w.github.ci = [{"name": "CI", "status": "in_progress", "conclusion": None, "url": "u"}]
        w.github.merge(1)
        assert w.advance(run["id"])["stage"] == wf.PR_OPEN and w.kube.applied == []       # CI still running
        w.github.ci = [{"name": "CI", "status": "completed", "conclusion": "success", "url": "u"}]
        assert w.advance(run["id"])["stage"] == wf.READY_TO_DEPLOY and w.kube.applied == []
        assert w.incident().status != IncidentStatus.RESOLVED
    print("✅ PASS: flag and CPU remediations still wait for approval, PR, CI and merge before any deployment")



# ─── CPU Spike: the degradation is real, measured by Prometheus and reported as it is ───

STARVED_PEAK = 0.4998   # cores: what Prometheus measured for incident 57c58d94 at the 500m limit


def _samples(app):
    return {s.name: s.value for fam in app.ContainerLimitCollector().collect() for s in fam.samples}


def test_cpu_spike_puts_real_cpu_demand_on_the_allowlisted_target_only():
    import json

    cfg = dep.read_config(cl.ENV)
    target = dep.Target("autofixops", "autofixops-target-app", "target-app", "memory", "0", "0")
    c = cl.FakeCluster(restarts=0)
    result = k8s_chaos.inject(cfg, target, "cpu_spike", runner=c, now=1_000_000.0, env={"CHAOS_TTL_MINUTES": "30"})
    writes = [a[5:] for a in c.argvs if a[5] != "get"]
    assert [w[:2] for w in writes] == [["patch", "configmap"], ["delete", "pods"]], writes
    data = json.loads(writes[0][writes[0].index("--patch") + 1])["data"]
    assert data == {"STARTUP_MEMORY_MB": "0", "LEAK_MB_PER_MIN": "0", "CPU_DEMAND_MILLICORES": "650",
                    "CHAOS_EXPIRES_AT": str(1_000_000 + 30 * 60)}, data
    assert result["cpu_demand_millicores"] == 650 and result["cpu_limit"] == "500m"   # 130% of the live limit
    # The target turns the ConfigMap into a work thread only while the fault has not expired.
    app = _load_app()
    keys = ("CPU_DEMAND_MILLICORES", "CHAOS_EXPIRES_AT")
    saved = {k: os.environ.get(k) for k in keys}
    try:
        os.environ.update({"CPU_DEMAND_MILLICORES": "650", "CHAOS_EXPIRES_AT": "1001800"})
        assert app.chaos_settings(now=1_000_000.0)["cpu_demand_millicores"] == 650
        assert app.chaos_settings(now=1_001_800.0)["cpu_demand_millicores"] == 0         # expired: no load
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    print("✅ PASS: CPU Spike = 650m of work for the 500m target (ConfigMap + pod restart only), until it expires")


def test_cpu_starvation_fails_readiness_and_the_metric_then_recovers_after_expiry():
    from fastapi import Response

    app = _load_app()
    saved = app.READY_MAX_BACKLOG_S
    app.READY_MAX_BACKLOG_S = 0.15              # the live 15 s threshold, scaled down for a 1.5 s run
    app.work["backlog_s"] = 0.0                 # no work outstanding before the fault starts
    degraded = None
    try:
        assert app.readiness()[0] and _samples(app)["target_app_ready"] == 1
        expires = time.time() + 1.5
        worker = threading.Thread(target=app._process_work, args=(900, expires),
                                  kwargs={"cpu_clock": lambda: time.thread_time() * 0.5}, daemon=True)
        worker.start()                           # 900m of work, half a core: the backlog grows ~0.4 s/s
        while worker.is_alive() and degraded is None:
            time.sleep(0.05)
            ready, backlog = app.readiness()
            if not ready:
                response = Response()
                body = app.ready(response)
                degraded = (response.status_code, body["status"], _samples(app)["target_app_ready"], backlog)
        worker.join(5)
        assert degraded is not None, "the backlog never crossed the readiness threshold"
        code, status, metric, backlog = degraded
        assert (code, status, metric) == (503, "overloaded", 0) and backlog > app.READY_MAX_BACKLOG_S, degraded
        assert app.health() == {"status": "ok"}                     # liveness is kept: no restart is caused
        # The fault expired: the work stops, the backlog is cleared and the pod is ready again.
        response = Response()
        assert app.ready(response)["status"] == "ready" and response.status_code == 200
        assert _samples(app)["target_app_ready"] == 1 and _samples(app)["target_app_work_backlog_seconds"] == 0
    finally:
        app.READY_MAX_BACKLOG_S = saved
        app.work["backlog_s"] = 0.0
    print(f"✅ PASS: starved → backlog {degraded[3]}s > threshold, /ready 503, target_app_ready 0, /health ok; "
          f"after expiry /ready 200 and target_app_ready 1")


def test_cpu_throttling_is_exported_from_the_cgroup():
    app = _load_app()
    stat = ("usage_usec 667810000\nuser_usec 660000000\nsystem_usec 7810000\n"
            "nr_periods 13200\nnr_throttled 12950\nthrottled_usec 655000000\n")
    assert app.cpu_throttling(stat) == (13200, 12950, 655.0)
    assert app.cpu_throttling("usage_usec 1\n") is None and app.cpu_throttling(None) is None
    files = {"/sys/fs/cgroup/memory.max": "419430400", "/sys/fs/cgroup/cpu.max": "50000 100000",
             "/sys/fs/cgroup/cpu.stat": stat}
    saved = app._read
    app._read = files.get
    try:
        samples = _samples(app)
    finally:
        app._read = saved
    assert samples["target_app_cpu_limit_cores"] == 0.5 and samples["target_app_memory_limit_bytes"] == 419430400
    assert samples["target_app_cpu_periods_total"] == 13200
    assert samples["target_app_cpu_throttled_periods_total"] == 12950
    assert samples["target_app_cpu_throttled_seconds_total"] == 655.0
    print("✅ PASS: CPU throttling (cgroup cpu.stat) is exported next to the CPU limit")


def test_prometheus_keeps_scraping_a_not_ready_pod_and_alerts_on_cpu_starvation():
    import re

    import yaml

    from api.main import _ALERT_GROUPS, TARGET_READY_MAX_BACKLOG_S
    from engine.baseline import CPU_STARVED_SHARE

    svc = yaml.safe_load((REPO_ROOT / "kubernetes_integration/target_app/service-nodeport.yaml").read_text())
    pod_labels = yaml.safe_load(REAL_MANIFEST)["spec"]["template"]["metadata"]["labels"]
    assert svc["spec"]["publishNotReadyAddresses"] is True           # a not-ready pod is still scraped
    assert svc["spec"]["selector"].items() <= pod_labels.items()
    assert svc["spec"]["ports"][0]["nodePort"] == 30081               # the Prometheus target is unchanged
    groups = yaml.safe_load((REPO_ROOT / "monitoring/alert_rules.yml").read_text())["groups"]
    rules = {r["alert"]: r for g in groups for r in g["rules"]}
    starved = rules["TargetAppCPUStarved"]
    app = _load_app()
    threshold = float(re.search(r"target_app_work_backlog_seconds\{[^}]*\}\s*>\s*([\d.]+)", starved["expr"]).group(1))
    share = float(re.search(r"target_app_cpu_limit_cores\{[^}]*\}\s*>\s*([\d.]+)", starved["expr"]).group(1))
    assert threshold == app.READY_MAX_BACKLOG_S == TARGET_READY_MAX_BACKLOG_S       # fires exactly when /ready fails
    assert share == CPU_STARVED_SHARE and starved["for"] == "15s" and starved["labels"]["severity"] == "critical"
    assert rules["TargetAppDown"]["expr"].strip() == 'up{job="autofixops-target"} == 0'
    group = next(g for g in _ALERT_GROUPS if "TargetAppDown" in g)
    assert "TargetAppCPUStarved" in group and "HighCPUUsage" in group           # one outage, one incident
    verdict = RuleBasedDiagnosisEngine().analyze("TargetAppCPUStarved", {
        "kubernetes": _starved_evidence(), "metrics": {"cpu": [{"metric": {}, "value": [0, str(STARVED_PEAK)]}]}})
    assert (verdict["root_cause_classification"], verdict["action"]["type"], verdict["action"]["patch_value"]) == (
        "CPU_RESOURCE_STARVATION", "INCREASE_CPU_LIMIT", "1"), verdict
    print("✅ PASS: the not-ready pod stays scraped; TargetAppCPUStarved fires at the /ready threshold")


def test_alert_rules_detect_cpu_starvation_in_prometheus():
    """Evaluates monitoring/alert_rules.yml with Prometheus' own engine (promtool) when it is installed.
    The same file runs with the prom/prometheus image: promtool test rules promtool_alert_rules.test.yml"""
    import shutil
    import subprocess

    tool = shutil.which("promtool")
    if tool is None:
        print("⏭ SKIP: promtool not installed (run tests/remediation/promtool_alert_rules.test.yml with it)")
        return
    out = subprocess.run([tool, "test", "rules", str(HERE / "promtool_alert_rules.test.yml")],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    print("✅ PASS: promtool: CPU starvation fires TargetAppCPUStarved, not TargetAppDown; recovery clears it")


def test_target_health_reports_a_starved_pod_as_degraded_not_down():
    from api.main import target_health_status

    def r(*values):
        return [{"metric": {"instance": "172.20.0.3:30081"}, "value": [0, str(v)]} for v in values]

    assert target_health_status(r(1), r(1), r(0.0))["status"] == "HEALTHY"
    assert target_health_status(r(1), r(0), r(323.1))["status"] == "DEGRADED"        # 57c58d94, now scraped
    assert target_health_status(r(1), [], r(323.1))["status"] == "DEGRADED"           # image without the metric
    assert target_health_status(r(1), [], r(3.0))["status"] == "HEALTHY"
    assert target_health_status(r(0), [], [])["status"] == "DOWN"                     # no process answers
    assert target_health_status([], [], [])["status"] == "UNKNOWN"
    print("✅ PASS: target health is HEALTHY / DEGRADED (alive, not ready) / DOWN (no process) from measurements")


def test_down_target_that_is_cpu_starved_is_classified_as_cpu_starvation():
    from engine.ai_diagnostics import correct_incident_type
    from engine.k8s_evidence import prompt_view

    def ctx(peak, evidence):
        return {"telemetry": {"summary": {"cpu_peak": peak}}, "kubernetes": prompt_view(evidence)}

    data = {"incident_type": "TARGET_APP_DOWN"}
    fix = correct_incident_type(data, ctx(STARVED_PEAK, _starved_evidence()))
    assert data["incident_type"] == "HIGH_CPU" and fix["rule"] == "TARGET_DOWN_BUT_CPU_STARVED", fix
    assert (fix["from"], fix["to"], fix["evidence"]["restart_count"], fix["evidence"]["live_cpu_limit"]) == (
        "TARGET_APP_DOWN", "HIGH_CPU", 0, "500m")
    assert "not down" in fix["reason"] and "100% of its 500m limit" in fix["reason"]
    for name, peak, evidence in (("CPU at 85%", 0.425, _starved_evidence()),
                                 ("restarted once", STARVED_PEAK, _starved_evidence(restarts=1)),
                                 ("no readiness failures", STARVED_PEAK, _starved_evidence(readiness_events=())),
                                 ("no CPU measured", None, _starved_evidence())):
        data = {"incident_type": "TARGET_APP_DOWN"}
        assert correct_incident_type(data, ctx(peak, evidence)) is None, name
        assert data["incident_type"] == "TARGET_APP_DOWN", name
    data = {"incident_type": "TARGET_APP_DOWN"}                      # an OOM crash loop is still a crash loop
    assert correct_incident_type(data, ctx(0.1, cl._evidence(restarts=3)))["to"] == "CRASH_LOOP"
    # The corrected report keeps every CPU-starvation check in the proposer (stricter, never weaker).
    result, _, SF, _ = base.run_case(report=_down_cpu_report(incident_type="HIGH_CPU", cpu_peak=STARVED_PEAK),
                                     raw_payload=_raw(_starved_evidence()), llm=base.MenuStubLLM())
    assert result["status"] == pp.VALIDATED and base._rows(SF)[0].proposed_values["new_value"] == "1", result
    assert any(f["id"] == "K1" for f in base._rows(SF)[0].evidence["facts_offered"])
    result, _, _, _ = base.run_case(report=_down_cpu_report(incident_type="HIGH_CPU", cpu_peak=STARVED_PEAK),
                                    raw_payload=_raw(_starved_evidence(cpu="400m")), llm=base.MenuStubLLM())
    assert (result["status"], result["reason_code"]) == (pp.NOT_GENERATED, "INSUFFICIENT_EVIDENCE"), result
    print("✅ PASS: running + not ready + unrestarted + CPU at the limit → HIGH_CPU, with the starvation checks kept")


def test_legacy_cpu_spike_never_creates_an_incident_by_itself():
    import api.main as main
    from fastapi.testclient import TestClient

    from api.database import get_db

    SF = base._factory()

    def _get_db():
        db = SF()
        try:
            yield db
        finally:
            db.close()

    class Healthy:
        status_code = 200

        def raise_for_status(self):
            return None

    class FakeAsyncClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, **kw):
            return Healthy()

    async def no_spin(url):
        return None

    saved = (main.is_system_disabled, main.httpx.AsyncClient, main._run_blocking_cpu_chaos)
    main.is_system_disabled, main.httpx.AsyncClient, main._run_blocking_cpu_chaos = (lambda: False), FakeAsyncClient, no_spin
    main.app.dependency_overrides[get_db] = _get_db
    main.CHAOS_RATE_LIMIT.clear()
    try:
        resp = TestClient(main.app).post("/api/v1/chaos/inject", json={
            "fault_type": "cpu_spike", "target_url": "http://localhost:8001", "confirmation": "CONFIRM"})
    finally:
        main.is_system_disabled, main.httpx.AsyncClient, main._run_blocking_cpu_chaos = saved
        main.app.dependency_overrides.pop(get_db, None)
        main.CHAOS_RATE_LIMIT.clear()
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["incident_created"] is False and body["incident_id"] is None, body
    db = SF()
    try:
        assert db.query(Incident).count() == 0
    finally:
        db.close()
    print("✅ PASS: the legacy CPU spike creates no incident; only a Prometheus measurement can")



# ─── CPU Spike remediation after an earlier remediation was merged into the PR base (incident 57c58d94) ───

DEMO_BASE = "demo/crashloop-base"
# The Crash Loop remediation (PR #20) doubled the memory limit on the demo base branch; the local checkout
# (the working tree the proposer used to read) still has the file from before that merge.
MERGED_BASE = base.MANIFEST_LF.replace('memory: "100Mi"', 'memory: "200Mi"', 1)


class PrBaseCpuWorld(ScenarioWorld):
    """The CPU Spike proposal and Stages 3-4 with REMEDIATION_BASE_BRANCH=demo/crashloop-base, whose manifest
    already differs from main and from the working tree. use_pr_base=False is the behaviour before the fix."""

    def __init__(self, use_pr_base=True, reader=None, env=None):
        from engine.github_gateway import pr_base_reader

        assert MERGED_BASE != base.MANIFEST_LF
        self.SF = base._factory()
        self.incident_id = base._add_incident(self.SF, report=_down_cpu_report(cpu_peak=STARVED_PEAK),
                                              raw_payload=_raw(_starved_evidence()))
        db = self.SF()
        db.query(Incident).filter(Incident.id == self.incident_id).update({"alert_name": "TargetAppDown"})
        db.commit()
        db.close()
        self.env = {**wft.ENV, "REMEDIATION_BASE_BRANCH": DEMO_BASE, **(env or {})}
        self.github = wft.FakeGitHub(base.MANIFEST_LF.encode("utf-8"))
        self.github._commit(DEMO_BASE, {base.REL: MERGED_BASE.encode("utf-8")})
        self.main_before = dict(self.github.branches["main"])
        if reader is None and use_pr_base:
            reader = pr_base_reader(self.github, self.env)
        self.result = self.propose(reader)
        self.proposal_id = (uuid.UUID(str(self.result["proposal_id"])) if self.result["status"] == pp.VALIDATED
                            else None)
        self.kube, self.prom, self.clock = wft.FakeKube(), ScenarioProm(cpu=STARVED_PEAK), wft.Clock()
        self.health, self.scheduled = 200, []
        self.deps = wf.Deps(github=lambda: (self.github, {"configured": True, "repo": "o/r", "missing": []}),
                            kube_runner=self.kube, http_get=lambda url: self.health, prom_query=self.prom,
                            schedule=lambda run_id, delay: self.scheduled.append(delay), env=self.env, now=self.clock)

    def propose(self, reader):
        with base.temp_repo(base.MANIFEST_LF) as root:          # the working tree: the pre-merge file
            return pp.run_for_incident(self.SF, self.incident_id, root, llm=base.MenuStubLLM().runnable, env={},
                                       settings=base.FAST, base_reader=reader)

    def writes(self):
        return [c[0] for c in self.github.calls]


def test_proposal_from_the_working_tree_fails_once_the_pr_base_moved_on():
    """The 57c58d94 failure, reproduced: validated against the working tree, refused at the PR step."""
    w = PrBaseCpuWorld(use_pr_base=False)
    row = base._rows(w.SF)[0]
    assert w.result["status"] == pp.VALIDATED and row.base["source"] == "working_tree"
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.FAILED and view["blocked_code"] is None, view
    failure = view["failure"]
    assert (failure["step"], failure["event"], failure["code"]) == ("pr", "PR_FAILED", "BASE_CHANGED"), failure
    assert DEMO_BASE in failure["detail"] and "nothing was pushed" in failure["detail"]
    assert row.base["git_blob_sha"][:12] in failure["detail"]
    assert w.writes() == [] and w.github.prs == [] and w.github.branches["main"] == w.main_before
    assert w.incident().status == IncidentStatus.ESCALATED
    print("✅ PASS: reproduced: working-tree proposal → BASE_CHANGED at the PR step, nothing written, reason shown")


def test_cpu_proposal_is_validated_against_the_pr_base_and_its_pr_keeps_the_earlier_merge():
    from engine.patch_safety import git_blob_sha

    w = PrBaseCpuWorld()
    assert w.result["status"] == pp.VALIDATED, w.result
    row = base._rows(w.SF)[0]
    assert (row.base["source"], row.base["branch"], row.base["commit_sha"]) == ("pr_base", DEMO_BASE,
                                                                                 w.github.heads[DEMO_BASE])
    assert row.base["git_blob_sha"] == git_blob_sha(MERGED_BASE.encode()) == row.base["remote_blob_sha"]
    assert (row.action_type, row.proposed_values["old_value"], row.proposed_values["new_value"]) == (
        "INCREASE_CPU_LIMIT", "500m", "1")
    assert row.target_ref["field_path"] == "spec.template.spec.containers[0].resources.limits.cpu"
    assert row.unified_diff.count("\n-") == 1 and '-            cpu: "500m"' in row.unified_diff
    assert '+            cpu: "1"' in row.unified_diff
    assert any(f"PR base branch {DEMO_BASE}" in n for n in row.review_notes)
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.PR_OPEN and view["failure"] is None and view["blocked_code"] is None, view
    pr = w.github.prs[0]
    assert pr["base_ref"] == DEMO_BASE and pr["head_ref"] == f"autofixops/remediation-{str(w.proposal_id)[:8]}"
    committed = w.github.branches[pr["head_ref"]][base.REL].decode()
    assert committed == MERGED_BASE.replace(base.CPU_LINE, '            cpu: "1"')     # memory 200Mi is kept
    assert git_blob_sha(committed.encode()) == row.patched_git_blob_sha
    assert view["github"]["base_branch"] == DEMO_BASE and view["github"]["base_commit_sha"] == row.base["commit_sha"]
    assert w.writes() == ["create_branch", "put_file", "create_pr"]
    assert w.github.branches["main"] == w.main_before                                    # main is never touched
    print("✅ PASS: validated against demo/crashloop-base → PR there with cpu 500m → 1 and the merged memory kept")


def test_unreadable_or_moving_pr_base_never_falls_back_to_the_working_tree():
    from engine.github_gateway import GitHubError, pr_base_reader

    def unreachable(rel):
        raise GitHubError("GITHUB_UNREACHABLE", f"read {rel}@{DEMO_BASE}: ConnectionError")

    w = PrBaseCpuWorld(reader=unreachable)
    assert (w.result["status"], w.result["reason_code"]) == (pp.FAILED, "BASE_UNAVAILABLE"), w.result
    assert "GITHUB_UNREACHABLE" in w.result["reason_detail"] and base._rows(w.SF)[0].unified_diff is None
    # A FAILED proposal does not use up the diagnosis: once GitHub answers, a new run validates on the PR base.
    again = w.propose(pr_base_reader(w.github, w.env))
    assert again["status"] == pp.VALIDATED, again
    assert next(r for r in base._rows(w.SF) if r.status == pp.VALIDATED).base["branch"] == DEMO_BASE

    missing = PrBaseCpuWorld(env={"REMEDIATION_BASE_BRANCH": "demo/does-not-exist"})
    assert (missing.result["status"], missing.result["reason_code"]) == (pp.FAILED, "BASE_UNAVAILABLE")
    assert "BASE_BRANCH_MISSING" in missing.result["reason_detail"]

    class Tampered(wft.FakeGitHub):
        def get_file(self, path, ref):                                  # content does not match its blob
            return MERGED_BASE.encode(), "0" * 40

    gateway = Tampered(base.MANIFEST_LF.encode())
    gateway._commit(DEMO_BASE, {base.REL: MERGED_BASE.encode()})
    tampered = PrBaseCpuWorld(reader=pr_base_reader(gateway, {"REMEDIATION_BASE_BRANCH": DEMO_BASE})).result
    assert (tampered["status"], tampered["reason_code"]) == (pp.FAILED, "BASE_UNAVAILABLE"), tampered
    assert "BASE_UNREADABLE" in tampered["reason_detail"]

    reads = []

    def moving(rel):            # the base branch changes while the proposal is being validated
        reads.append(rel)
        text = MERGED_BASE if len(reads) == 1 else MERGED_BASE.replace('memory: "200Mi"', 'memory: "300Mi"')
        return text.encode(), (("source", "pr_base"), ("branch", DEMO_BASE), ("commit_sha", f"c{len(reads)}"))

    moved = PrBaseCpuWorld(reader=moving)
    assert (moved.result["status"], moved.result["reason_code"]) == (pp.FAILED, "BASE_CHANGED"), moved.result
    print("✅ PASS: PR base unreachable, missing, tampered or moving → FAILED, never a working-tree diff")


def test_github_errors_at_every_pr_step_block_then_retry_without_duplicates():
    from engine.github_gateway import GitHubError

    for op in ("find_pr", "branch_head", "get_file", "create_branch", "put_file", "create_pr"):
        w = PrBaseCpuWorld()
        real, failed = getattr(w.github, op), []

        def flaky(*a, _real=real, _op=op, **kw):
            if not failed:
                failed.append(_op)
                raise GitHubError("GITHUB_API_ERROR", f"{_op}: HTTP 502 Bad Gateway")
            return _real(*a, **kw)

        setattr(w.github, op, flaky)
        run, _ = w.approve()
        view = w.advance(run["id"])
        assert view["stage"] == wf.APPROVED and view["blocked_code"] == "GITHUB_API_ERROR", (op, view["stage"])
        assert "HTTP 502" in view["blocked_detail"] and view["failure"] is None and w.github.prs == [], op
        view = w.advance(run["id"])                                    # the retry continues where it stopped
        assert view["stage"] == wf.PR_OPEN and view["blocked_code"] is None, (op, view)
        assert len(w.github.prs) == 1 and w.github.prs[0]["base_ref"] == DEMO_BASE, op
        assert w.writes().count("create_branch") == 1 and w.writes().count("put_file") == 1, (op, w.writes())
        assert w.advance(run["id"])["stage"] == wf.PR_OPEN and len(w.github.prs) == 1, op       # no duplicate PR
        branch = w.github.prs[0]["head_ref"]
        assert w.github.branches[branch][base.REL].decode() == MERGED_BASE.replace(base.CPU_LINE,
                                                                                   '            cpu: "1"'), op
        assert w.github.branches["main"] == w.main_before, op
        blocked = [e for e in view["audit_log"] if e["event"] == "STEP_BLOCKED"]
        assert blocked and blocked[0]["code"] == "GITHUB_API_ERROR", op
    print("✅ PASS: a GitHub error at find/base/read/branch/commit/PR blocks, then one branch, one commit, one PR")


def test_partial_branch_with_unexpected_content_is_never_reused():
    w = PrBaseCpuWorld()
    branch = f"autofixops/remediation-{str(w.proposal_id)[:8]}"
    w.github._commit(branch, {base.REL: b"apiVersion: apps/v1\nkind: Deployment\n"})   # someone else's commit
    run, _ = w.approve()
    view = w.advance(run["id"])
    assert view["stage"] == wf.APPROVED and view["blocked_code"] == "BRANCH_CONFLICT", view
    assert w.github.prs == [] and "put_file" not in w.writes()
    print("✅ PASS: a leftover branch with other content blocks (BRANCH_CONFLICT); nothing is overwritten")


def test_human_approval_is_mandatory_and_bound_to_the_displayed_diff():
    from pydantic import ValidationError

    from api.remediation import DecisionIn

    w = PrBaseCpuWorld()
    row = base._rows(w.SF)[0]
    assert w.runs() == [] and w.writes() == []                     # a VALIDATED proposal alone does nothing
    assert w.incident().status == IncidentStatus.DIAGNOSED
    try:
        wf.decide(w.SF, w.incident_id, w.proposal_id, wf.APPROVED, wft.ACTOR, None, now=w.clock(),
                  diff_sha256="0" * 64)
        raise AssertionError("a different diff was approved")
    except wf.WorkflowError as exc:
        assert exc.code == "PROPOSAL_CHANGED", exc.code
    assert w.runs() == [] and w.incident().status == IncidentStatus.DIAGNOSED
    run, changed = wf.decide(w.SF, w.incident_id, w.proposal_id, wf.APPROVED, wft.ACTOR, None, now=w.clock(),
                             diff_sha256=row.diff_sha256)
    assert changed and run["stage"] == wf.APPROVED and run["proposal_id"] == str(w.proposal_id)
    audit = run["audit_log"][0]
    assert (audit["event"], audit["diff_sha256"], audit["proposal_id"]) == ("HUMAN_APPROVED", row.diff_sha256,
                                                                            str(w.proposal_id))
    for bad in ("x" * 64, "ABC", "0" * 63):
        try:
            DecisionIn(proposal_id=w.proposal_id, diff_sha256=bad)
            raise AssertionError(bad)
        except ValidationError:
            pass
    print("✅ PASS: no run without a human decision; approval refused unless it names the displayed diff")


def test_telemetry_ignores_readings_from_before_the_last_restart():
    from engine import telemetry as tel

    def fetcher(uptime):
        seen = []

        def fetch(query):
            seen.append(query)
            if query.startswith("time() - process_start_time_seconds"):
                return [] if uptime is None else [{"metric": {}, "value": [0, str(uptime)]}]
            if "container_memory" in query or "container_cpu" in query:
                return []
            if query.startswith("deriv("):
                return [{"metric": {}, "value": [0, str(40 * 1024 * 1024 / 60)]}]
            return [{"metric": {}, "value": [0, "100000000"]}]
        return fetch, seen

    # A process that started 150 s ago: both windows shrink to its lifetime minus a margin.
    fetch, seen = fetcher(150)
    out = tel.collect_telemetry(fetch, {"namespace": "autofixops"}, job="autofixops-target")
    assert out["source"] == "process_metrics" and out["process_uptime_s"] == 150
    assert "[130s]" in out["queries"]["memory"] and "[130s]" in out["queries"]["memory_growth"]
    assert out["memory_growth_mib_per_min"] == 40.0

    # Older than the slope window but younger than the peak window: only the peak window shrinks.
    fetch, _ = fetcher(260)
    q = tel.collect_telemetry(fetch, {"namespace": "autofixops"}, job="autofixops-target")["queries"]
    assert "[240s]" in q["memory"] and f"[{tel.GROWTH_WINDOW}]" in q["memory_growth"]

    # Long-running, unknown, or too young to measure: the usual windows.
    for uptime in (3600, None, 10):
        fetch, _ = fetcher(uptime)
        q = tel.collect_telemetry(fetch, {"namespace": "autofixops"}, job="autofixops-target")["queries"]
        assert f"[{tel.WINDOW}]" in q["memory"] and f"[{tel.GROWTH_WINDOW}]" in q["memory_growth"], uptime
    print("PASS: memory peak and growth are measured over the current process only after a recent restart")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
