from fastapi import BackgroundTasks, FastAPI, Response
import asyncio
import os
import threading
import time
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

app = FastAPI(title="AutoFixOps Target App")
work = {"backlog_s": 0.0}   # unprocessed background work (CPU Spike chaos), see _process_work
READY_MAX_BACKLOG_S = 15.0   # /ready fails above this much unprocessed work (seconds of arrivals)


def readiness():
    """(ready, backlog seconds): the one readiness decision, used by /ready and target_app_ready."""
    backlog = round(work["backlog_s"], 1)
    return backlog <= READY_MAX_BACKLOG_S, backlog


class PortableProcessCollector:
    """prometheus_client's built-in process collector reads Linux /proc only, so on
    Windows/macOS /metrics had no memory or CPU series and the memory/crash alerts
    could never fire. This exports the same standard metric names via psutil."""

    def collect(self):
        import psutil

        proc = psutil.Process()
        mem, cpu = proc.memory_info(), proc.cpu_times()
        yield GaugeMetricFamily("process_resident_memory_bytes", "Resident memory size in bytes.", value=mem.rss)
        yield GaugeMetricFamily("process_virtual_memory_bytes", "Virtual memory size in bytes.", value=mem.vms)
        yield CounterMetricFamily("process_cpu_seconds_total", "Total user and system CPU time spent in seconds.",
                                  value=cpu.user + cpu.system)
        yield GaugeMetricFamily("process_start_time_seconds", "Start time of the process since unix epoch in seconds.",
                                value=proc.create_time())


if not os.path.exists("/proc/self/stat"):   # not Linux: the built-in collector exports nothing
    REGISTRY.register(PortableProcessCollector())


def _read(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def cpu_throttling(cpu_stat):
    """cgroup v2 cpu.stat -> (periods, throttled periods, throttled seconds), or None. The kernel counts
    every CFS period in which the container used its whole CPU quota and had to wait."""
    values = {}
    for line in (cpu_stat or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    if "nr_periods" not in values or "nr_throttled" not in values or "throttled_usec" not in values:
        return None
    return values["nr_periods"], values["nr_throttled"], values["throttled_usec"] / 1e6


def cpu_limit_cores(cpu_max):
    """cgroup v2 cpu.max ("50000 100000" -> 0.5 cores; "max 100000" -> None)."""
    parts = (cpu_max or "").split()
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
        return int(parts[0]) / int(parts[1])
    return None


class ContainerLimitCollector:
    """Exports the container's memory and CPU limits (cgroup v2, memory also v1) so alert rules
    compare usage with the limits actually in force, which change when a remediation raises them."""

    def collect(self):
        for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
            value = _read(path)
            if value is None:
                continue
            if value.isdigit() and int(value) < 2 ** 60:   # "max" / huge = no limit: export nothing
                yield GaugeMetricFamily("target_app_memory_limit_bytes", "Container memory limit in bytes.",
                                        value=int(value))
            break
        cores = cpu_limit_cores(_read("/sys/fs/cgroup/cpu.max"))
        if cores:
            yield GaugeMetricFamily("target_app_cpu_limit_cores", "Container CPU limit in cores.", value=cores)
            throttling = cpu_throttling(_read("/sys/fs/cgroup/cpu.stat"))
            if throttling:
                periods, throttled, seconds = throttling
                yield CounterMetricFamily("target_app_cpu_periods", "CFS periods with CPU use (cgroup cpu.stat).",
                                          value=periods)
                yield CounterMetricFamily("target_app_cpu_throttled_periods",
                                          "CFS periods in which the CPU limit stopped the container.", value=throttled)
                yield CounterMetricFamily("target_app_cpu_throttled_seconds",
                                          "Time the container waited because of its CPU limit.", value=seconds)
        yield GaugeMetricFamily("target_app_work_backlog_seconds",
                                "Unprocessed background work, in seconds of arrivals.", value=work["backlog_s"])
        yield GaugeMetricFamily("target_app_ready", "1 while /ready answers 200, 0 while it answers 503.",
                                value=1 if readiness()[0] else 0)


REGISTRY.register(ContainerLimitCollector())

# Global variables for chaos memory
data = []
cpu_stress_flag = False

# ─── Kubernetes chaos (set through the optional ConfigMap "target-app-chaos", engine/k8s_chaos.py) ───
# Read once at start-up, so a fault persists in every new container and pod until the ConfigMap is
# reset. Every fault is ignored unless CHAOS_EXPIRES_AT (unix time) is set and still in the future,
# and the background ones stop at that time: a forgotten experiment ends by itself.
#   STARTUP_MEMORY_MB      memory needed at start-up (a cache loaded before serving). Above the
#                          memory limit every start is OOMKilled -> CrashLoopBackOff.
#   LEAK_MB_PER_MIN        the response cache stops evicting and grows this fast while the app runs
#                          -> OOMKilled, again after every restart. Only while the response cache
#                          is enabled (RESPONSE_CACHE_ENABLED, below).
#   CPU_DEMAND_MILLICORES  background work arriving continuously, processed by one thread (at most
#                          1000m). Above the CPU limit it cannot keep up: the backlog grows, /ready
#                          fails and Kubernetes takes the pod out of service (Running, 0/1 Ready).
#
# RESPONSE_CACHE_ENABLED is a feature flag set in deployment.yaml (version-controlled, default
# true), not by chaos. Turning the cache off is a reviewed change to the manifest that stops the
# leak while the fault is still set. READY_MAX_BACKLOG_S (top of the file) is the readiness threshold.


def response_cache_enabled():
    return (os.getenv("RESPONSE_CACHE_ENABLED", "true") or "true").strip().lower() != "false"


def _int_env(name):
    try:
        return max(0, int(os.getenv(name, "0") or 0))
    except ValueError:
        return 0


def chaos_settings(now=None):
    now = time.time() if now is None else now
    try:
        expires = float(os.getenv("CHAOS_EXPIRES_AT", "0") or 0)
    except ValueError:
        expires = 0.0
    active = expires > now
    cache = response_cache_enabled()
    return {"expires_at": expires, "active": active, "response_cache_enabled": cache,
            "startup_memory_mb": _int_env("STARTUP_MEMORY_MB") if active else 0,
            "leak_mb_per_min": _int_env("LEAK_MB_PER_MIN") if active and cache else 0,
            "cpu_demand_millicores": min(1000, _int_env("CPU_DEMAND_MILLICORES")) if active else 0}


CHAOS = chaos_settings()
STARTUP_MEMORY_MB = CHAOS["startup_memory_mb"]
startup_cache = b""
leaked = []          # response-cache entries that are never evicted


def _leak_forever(mb_per_min, expires_at):
    pause = 60.0 / mb_per_min
    while time.time() < expires_at:
        leaked.append(b"\x01" * (1024 * 1024))   # written, so really resident
        time.sleep(pause)


def _process_work(millicores, expires_at, chunk=0.01, cpu_clock=time.thread_time):
    """Work arrives at `millicores` of CPU time per second and this thread processes it. The backlog
    is the CPU time that has arrived but not been spent yet, in seconds of arrivals: it stays near
    zero while the CPU limit leaves room for the work and grows without end when it does not.
    cpu_clock is this thread's CPU time (replaceable in tests to model a CPU limit)."""
    rate = millicores / 1000.0
    start, cpu_start = time.monotonic(), cpu_clock()
    while time.time() < expires_at:
        backlog = rate * (time.monotonic() - start) - (cpu_clock() - cpu_start)
        work["backlog_s"] = max(0.0, backlog) / rate
        if backlog > 0:
            until = cpu_clock() + chunk
            while cpu_clock() < until:
                pass
        else:
            time.sleep(chunk)
    work["backlog_s"] = 0.0


@app.on_event("startup")
def load_startup_cache():
    global startup_cache
    if STARTUP_MEMORY_MB > 0:
        print(f"[target-app] loading start-up cache: {STARTUP_MEMORY_MB} MB", flush=True)
        startup_cache = b"\x01" * (STARTUP_MEMORY_MB * 1024 * 1024)   # written, so really resident
        print("[target-app] start-up cache loaded", flush=True)
    if CHAOS["leak_mb_per_min"] > 0:
        print(f"[target-app] chaos: leaking {CHAOS['leak_mb_per_min']} MB/min", flush=True)
        threading.Thread(target=_leak_forever, args=(CHAOS["leak_mb_per_min"], CHAOS["expires_at"]),
                         daemon=True).start()
    if CHAOS["cpu_demand_millicores"] > 0:
        print(f"[target-app] chaos: background work needs {CHAOS['cpu_demand_millicores']}m of CPU", flush=True)
        threading.Thread(target=_process_work, args=(CHAOS["cpu_demand_millicores"], CHAOS["expires_at"]),
                         daemon=True).start()


@app.get("/health")
def health():
    """Liveness: the process is serving requests."""
    return {"status": "ok"}


@app.get("/ready")
def ready(response: Response):
    """Readiness: not ready while the background work is too far behind to serve traffic."""
    is_ready, backlog = readiness()
    if not is_ready:
        response.status_code = 503
        print(f"[target-app] not ready: {backlog}s of background work is waiting for CPU", flush=True)
        return {"status": "overloaded", "work_backlog_seconds": backlog}
    return {"status": "ready", "work_backlog_seconds": backlog}


@app.get("/metrics")
def metrics():
    """Exposes the standard process metrics Prometheus scrapes."""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.get("/leak")
def leak():
    """
    Simulates a memory leak by continuously appending data to a global list.
    Each call adds ~10MB of string data.
    """
    global data
    data.append("x" * 10**7)
    return {"status": "leaking", "current_mb_leaked": len(data) * 10}

@app.get("/cpu")
def cpu():
    """
    Simulates a CPU spike by pinning a worker thread in an infinite loop.
    This will also block the health endpoint from responding if run synchronously,
    intentionally failing the liveness probe.
    """
    global cpu_stress_flag
    cpu_stress_flag = True
    while cpu_stress_flag:
        pass
    return {"status": "cpu_spiking"}


async def _terminate_after_response():
    """Lets the chaos caller receive its acknowledgement before process exit."""
    await asyncio.sleep(0.1)
    os._exit(1)


@app.get("/_chaos/crash", status_code=202)
async def crash(background_tasks: BackgroundTasks):
    """Existing crash-loop chaos hook used by the dashboard and API wrapper."""
    background_tasks.add_task(_terminate_after_response)
    return {"status": "crashing"}

@app.get("/recover")
def recover():
    """
    Simulates successful recovery/state neutralization.
    """
    global data
    global cpu_stress_flag
    data = []
    cpu_stress_flag = False
    return {"status": "recovered"}
