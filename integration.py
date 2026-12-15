"""Integration test for a disposable, public Windows 2025 hosted runner only."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile

HERE = Path(__file__).resolve().parent
module = importlib.util.spec_from_file_location("checker", HERE / "check.py")
check = importlib.util.module_from_spec(module)
module.loader.exec_module(check)
require = check.require
DIST = "Ubuntu-24.04"
WSL = ["wsl.exe", "--distribution", DIST, "--user", "root", "--cd", "/tmp", "--exec"]
K = [*WSL, "/tmp/k3s", "kubectl", "--kubeconfig=/etc/rancher/k3s/k3s.yaml", "--request-timeout=10s"]
PIPE = "//./pipe/integer-test-cri"
ENDPOINT = "npipe:////./pipe/integer-test-cri"
PAUSE = "registry.k8s.io/pause@sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4"
FILES = {
    "node.tar.gz": ("https://dl.k8s.io/v1.37.3/kubernetes-node-windows-amd64.tar.gz",
        "903d76918439023413caaed50ffa096b40fe58bf8d2a4e50f56db60befcbc610bae4d8c0f1de30c213f8517d14c78a68f443e1d6b33dc97883511404991a1f06"),
    "k3s": ("https://github.com/k3s-io/k3s/releases/download/v1.37.3%2Bk3s1/k3s",
        "08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c"),
    "runtime.tar.gz": ("https://github.com/containerd/containerd/releases/download/v2.4.3/containerd-2.4.3-windows-amd64.tar.gz",
        "5bfd01a0f19604b6d8e06cdeeed5bb9add98eb72c3dc1a13533d0f35ce673966"),
    "cni.zip": ("https://github.com/microsoft/windows-container-networking/releases/download/v0.3.3/windows-container-networking-cni-amd64-v0.3.3.zip",
        "12ce767c9bc5b8088021339bedd119a85d40bc2e18df5c55ca629b1ef4d346c5"),
    "cri.tar.gz": ("https://github.com/kubernetes-sigs/cri-tools/releases/download/v1.37.0/crictl-v1.37.0-windows-amd64.tar.gz",
        "d83d0955008a841a4cb3291bcf78e8e2b897212250b90f75fbd14bdb3bf9a28d")
}
PROCS = {}
DENIED = ("permission denied", "access denied", "access is denied", "forbidden", "unauthorized",
          "operation not permitted", "access refused", "failed to verify certificate", "certificate signed by unknown")
TERMS = DENIED + ("not found", "unknown flag", "config", "error", "not supported", "invalid",
        "failed", "unavailable", "unsupported", "network", "timeout", "cannot", "no such file",
        "hns", "cni", "already exists", "certificate", "failed to create", "runtime", "service",
        "connection refused", "no matching manifest", "mismatch", "x509", "no match", "no space",
        "requires", "register", "taint", "unreachable", "sandbox", "not ready", "no route", "image",
        "failed to pull", "failed to create pod sandbox", "signature", "not running", "unknown field",
        "insufficient", "node status", "cgroup", "fatal", "panic", "v1beta1", "ambiguous", "not implemented",
        "cannot find", "parameter", "cannot be found", "invalid argument", "pipe", "kubeconfig",
        "network plugin", "cloud provider", "address already in use", "tls handshake", "advertise",
        "does not exist", "invalid reference", "no response", "invalid value", "parse", "context deadline",
        "unable to load", "hostname", "feature gate", "flag provided", "cannot unmarshal", "error response",
        "no endpoints", "kubelet", "pod ip", "not initialized", "not set", "does not support", "interface")


def report(event, **values):
    print(event, json.dumps(values, sort_keys=True), flush=True)


def scan(data):
    s = data.decode(errors="replace").lower()
    terms = [t for t in TERMS if t in s]
    if any(t in DENIED for t in terms):
        report("ACCESS_STOP", categories=terms)
        raise RuntimeError("access refusal")
    return terms


def run(args, *, inp=None, timeout=60, pending=False):
    result = sp.run(args, input=inp, capture_output=True, timeout=timeout)
    if result.returncode:
        hints = scan(result.stderr + b"\n" + result.stdout)
        if pending:
            return None
        report("COMMAND_FAILED", program=Path(args[0]).name, code=result.returncode, terms=hints,
               public_codes=sorted(set(re.findall(r'\b(?:0x[0-9a-fA-F]{5,12}|[45][0-9]{2}|E[A-Z]{3,14})\b', result.stderr.decode(errors='replace'))))[:6])
        raise RuntimeError("command failed")
    return result.stdout


def launch(name, args):
    with (work / (name + ".log")).open("xb") as fp:
        PROCS[name] = sp.Popen(args, stdin=sp.DEVNULL, stdout=fp, stderr=sp.STDOUT)


def diagnostics(name):
    lines = (work / (name + ".log")).read_bytes().splitlines()
    clues = []
    for line in lines[-100:]:
        if re.search(rb"(?i)error|failed|fatal|invalid|panic|cannot|unable|unknown|not found|denied|refused", line):
            tags = scan(line)
            if tags not in clues:
                clues.append(tags)
    report("PROCESS_DIAG", name=name, exit=PROCS[name].poll(), categories=clues[-6:])


def waitfor(stage, fn, seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        for name, proc in PROCS.items():
            if proc.poll() is not None:
                diagnostics(name)
                raise RuntimeError(name + " stopped")
        result = fn()
        if result:
            report("READY", stage=stage)
            return result
        time.sleep(3)
    raise TimeoutError(stage)


def install():
    for name, (url, wanted) in FILES.items():
        dest = work / name
        report("DOWNLOAD",name=name)
        run(["curl.exe", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=https", "--proto-redir", "=https", "--max-time", "120", "--output", dest, url], timeout=130)
        with dest.open("rb") as src:
            h = hashlib.file_digest(src, "sha512" if len(wanted) == 128 else "sha256").hexdigest()
        require(h == wanted, "download integrity " + name)
        report("VERIFIED", name=name, digest=h)
    for n in ["bin", "cni", "conf", "state", "root", "node", "pki"]:
        (work/n).mkdir()
    files = {"node.tar.gz":["kubelet.exe"], "runtime.tar.gz":["containerd.exe", "ctr.exe",
             "containerd-shim-runhcs-v1.exe"], "cri.tar.gz":["crictl.exe"]}
    for archive, wanted in files.items():
        with tarfile.open(work/archive, "r:gz") as t:
            for member in t:
                name = Path(member.name).name
                if not member.isreg() or name not in wanted:
                    continue
                with t.extractfile(member) as src, (work/"bin"/name).open("xb") as dst:
                    shutil.copyfileobj(src, dst)
        for name in wanted:
            require((work/"bin"/name).is_file(), "missing binary " + name)
    with zipfile.ZipFile(work/"cni.zip") as z:
        member, = [p for p in z.namelist() if Path(p).name.lower() == "nat.exe"]
        with z.open(member) as src, (work/"cni/nat.exe").open("xb") as dst:
            shutil.copyfileobj(src, dst)
    os.environ["PATH"] = str(work/"bin") + os.pathsep + os.environ["PATH"]
    version = run([work/"bin/kubelet.exe","--version"]).decode().strip()
    require("v1.37.3" in version, "kubelet version")
    report("KUBELET", version=version)


def prepare_host():
    # Only the stock engine on the disposable runner can supply its default NAT.
    # Do not create a network, change service settings, publish ports or add rules.
    script = ("$ErrorActionPreference='Stop'; $s=Get-Service -Name docker; "
              "if ($s.Status -eq 'Stopped') { Start-Service -Name docker }; "
              "$s.WaitForStatus('Running',[TimeSpan]::FromSeconds(45)); "
              "(Get-Service -Name docker).Status.ToString()")
    state = run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],timeout=55)
    require(state.decode().strip().endswith("Running"), "stock engine status")
    engine = ["docker.exe", "--host", "npipe:////./pipe/docker_engine"]
    platform = waitfor("stock engine", lambda:run([*engine, "info", "--format", "{{.OSType}}"],
                                                pending=True, timeout=15), 40)
    require(platform.strip() == b"windows", "expected Windows engine")
    drivers = run([*engine, "network", "ls", "--format", "{{.Driver}}"]).decode().split()
    report("ENGINE_NETWORKS", nat=drivers.count("nat"), total=len(drivers))


def network_id(obj):
    require(isinstance(obj, dict), "expected one NAT network")
    props = {k.casefold():v for k,v in obj.items()}
    require(len(props)==len(obj) and str(props.get("name")).lower()=="nat" and
            str(props.get("type")).lower()=="nat" and re.fullmatch(
                r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", str(props.get("id"))),
            "expected unique NAT with GUID")
    return dict(Name=props["name"], Type=props["type"], Id=props["id"])


def hns():
    query = ('Get-HnsNetwork -ErrorAction Stop | Where-Object { $_.Type -eq "NAT" -and $_.Name -eq "nat" } '
             '| Select-Object Name,Id,Type | ConvertTo-Json -Compress')
    value = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query])
    if not value.strip():
        return None
    return network_id(json.loads(value))


def cri(*args):
    return [work/"bin/crictl.exe", "--runtime-endpoint", ENDPOINT, "--image-endpoint", ENDPOINT, *args]


def runtime(network):
    cfg = work/"config.toml"
    (work/"conf/10-nat.conf").write_text(json.dumps(dict(cniVersion="0.3.0", name=network["Name"], type="nat")), "utf8")
    cfg.write_text(
        "version = 3\n" +
        "root = '" + str(work/"root") + "'\nstate = '" + str(work/"state") + "'\n" +
        "[grpc]\n  address = '" + PIPE + "'\n" +
        "[plugins.'io.containerd.cri.v1.images'.pinned_images]\n  sandbox = '" + PAUSE + "'\n" +
        "[plugins.'io.containerd.cri.v1.runtime'.cni]\n  bin_dirs = ['" + str(work/"cni") +
        "']\n  conf_dir = '" + str(work/"conf") + "'\n", "utf8")
    require(tomllib.loads(cfg.read_text("utf8"))["grpc"]["address"] == PIPE, "pipe")
    launch("runtime", [work/"bin/containerd.exe", "--config", cfg])
    waitfor("CRI", lambda:run(cri("version"), pending=True, timeout=14), 45)
    info = json.loads(run(cri("info")))
    flags = {f["type"]: f["status"] for f in info["status"]["conditions"]}
    report("CRI_STATUS", ready=flags.get("RuntimeReady"), network=flags.get("NetworkReady"))
    require(flags.get("RuntimeReady") and flags.get("NetworkReady"), "CRI readiness")
    for image in (PAUSE, check.IMAGE):
        report("PULL", image=image)
        run(cri("pull", image), timeout=150)
        obj = json.loads(run(cri("inspecti", image)))
        require(image in obj["status"]["repoDigests"], "pulled digest")
    require(hns() == network, "network changed")


def control():
    source = run([*WSL, "wslpath", "-a", (work/"k3s").as_posix()]).decode().strip()
    run([*WSL, "install", "-m", "0700", source, "/tmp/k3s"])
    require(run([*WSL, "sha256sum", "/tmp/k3s"]).decode().split()[0] == FILES["k3s"][1], "Linux hash")
    launch("control", [*WSL,"/tmp/k3s","server","--disable-agent",
            "--disable=traefik,servicelb,local-storage,coredns,metrics-server",
            "--disable-cloud-controller","--flannel-backend=none","--egress-selector-mode=disabled",
            "--bind-address=127.0.0.1","--tls-san=127.0.0.1","--write-kubeconfig-mode=600"])
    waitfor("API", lambda:run([*K,"get","--raw=/readyz"], pending=True, timeout=18) in (b"ok",b"ok\n",b"ok\r\n"), 105)
    version = json.loads(run([*K,"version","-o","json"]))["serverVersion"]["gitVersion"]
    require(version.startswith("v1.37.3"), "server version")
    require(not json.loads(run([*K,"get","nodes","-o","json"]))["items"], "empty fresh cluster")
    report("CONTROL", version=version, agent=False, endpoint="loopback")


def create(obj):
    return json.loads(run([*K, "create", "-f", "-", "-o", "json"], inp=json.dumps(obj).encode()))


def get(*args, pending=False):
    s = run([*K, "get", *args, "-o", "json"], pending=pending)
    return json.loads(s) if s else None


def credentials():
    # All identities live only inside the fresh runner. No existing kubeconfig is read.
    user = "system:node:" + check.NODE
    name = "integer-test-node"
    key = "/tmp/integer-test-key.pem"
    csr = run([*WSL, "openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc",
               "-keyout", key, "-subj", "/O=system:nodes/CN=" + user])
    encoded = base64.b64encode(csr).decode()
    signer = "kubernetes.io/kube-apiserver-client-kubelet"
    request = create(dict(apiVersion="certificates.k8s.io/v1", kind="CertificateSigningRequest",
                     metadata=dict(name=name), spec=dict(request=encoded, signerName=signer,
                     expirationSeconds=1800, usages=["digital signature", "key encipherment", "client auth"])))
    current = get("csr", name)
    require(current["metadata"]["uid"] == request["metadata"]["uid"] and
            current["spec"]["request"] == encoded and current["spec"]["signerName"] == signer, "CSR binding")
    run([*K, "certificate", "approve", name])
    cert = waitfor("node certificate", lambda:get("csr", name)["status"].get("certificate"), 30)
    ca = run([*WSL, "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt"])
    keydata = run([*WSL, "cat", key])
    cluster = {"server":"https://127.0.0.1:6443", "certificate-authority-data":base64.b64encode(ca).decode()}
    identity = {"client-certificate-data":cert,"client-key-data":base64.b64encode(keydata).decode()}
    cfg = {"kind":"Config","apiVersion":"v1","clusters":[dict(name="local",cluster=cluster)],
           "contexts":[dict(name="node",context=dict(cluster="local",user=user))],
           "current-context":"node","users":[dict(name=user,user=identity)]}
    path = work / "node-client.conf"
    with path.open("x", encoding="utf8") as f:
        json.dump(cfg, f)
    return path


def ready_node():
    obj = get("node", check.NODE, pending=True)
    if obj and check.condition(obj, "Ready"):
        return obj


def start_node():
    cfg = credentials()
    opts = dict(apiVersion="kubelet.config.k8s.io/v1beta1", kind="KubeletConfiguration",
                address="127.0.0.1", healthzBindAddress="127.0.0.1", readOnlyPort=0,
                resolvConf="", cgroupsPerQOS=False, enforceNodeAllocatable=[],
                containerRuntimeEndpoint=ENDPOINT,
                authentication=dict(anonymous=dict(enabled=False), webhook=dict(enabled=True)),
                authorization=dict(mode="Webhook"))
    fp = work / "node.json"
    fp.write_text(json.dumps(opts), "utf8")
    launch("worker", [work/"bin/kubelet.exe", "--windows-service=false", "--kubeconfig=" + str(cfg),
            "--config=" + str(fp), "--hostname-override=" + check.NODE, "--root-dir=" + str(work/"node"),
            "--cert-dir=" + str(work/"pki")])
    node = waitfor("Windows node", ready_node, 90)
    info = node["status"]["nodeInfo"]
    require(info["operatingSystem"] == node["metadata"]["labels"][check.LABEL] == "windows", "node OS")
    require("windows server 2025" in info["osImage"].lower(), "Windows Server 2025")
    report("NODE", name=check.NODE, system=info["osImage"], kubelet=info["kubeletVersion"],
           os=info["operatingSystem"], runtime=info["containerRuntimeVersion"], ready=True)


def job():
    ns = check.NAMESPACE
    create(dict(apiVersion="v1", kind="Namespace", metadata={"name":ns,
                "labels":{"pod-security.kubernetes.io/enforce":"baseline"}}))
    create(dict(apiVersion="v1", kind="ResourceQuota", metadata=dict(namespace=ns, name="budget"),
                spec={"hard":{"pods":"1","limits.cpu":"1","limits.memory":"512Mi","count/jobs.batch":"1"}}))
    waitfor("namespace", lambda:get("serviceaccount", "default", "-n", ns, pending=True), 30)
    waitfor("quota", lambda:get("resourcequota", "budget", "-n", ns).get("status",{}).get("hard"), 30)
    launched = create(check.spec())
    report("JOB", uid=launched["metadata"]["uid"], namespace=ns, name=check.JOB,
           selector="windows", hostProcess=False, user="ContainerUser", image=check.IMAGE)
    last = [None]

    def result():
        obj = get("job", check.JOB, "-n", ns)
        require(obj["metadata"]["uid"] == launched["metadata"]["uid"], "job changed")
        pods = get("pods", "-n", ns)["items"]
        require(len(pods) <= 1, "unexpected pod count")
        require(not check.condition(obj, "Failed"), "job failed")
        if not pods:
            return
        pod, = pods
        states = pod["status"].get("containerStatuses", [])
        waiting = states[0]["state"].get("waiting", {}).get("reason") if states else None
        stage = [pod["status"]["phase"], waiting, pod["spec"].get("nodeName")]
        if last[0] != stage:
            report("POD", phase=stage[0], waiting=stage[1], node=stage[2])
            last[0] = stage
        if pod["status"]["phase"] == "Failed":
            raise RuntimeError("pod failed")
        if check.condition(obj, "Complete") and pod["status"]["phase"] == "Succeeded":
            return obj, pod

    obj, pod = waitfor("completion", result, 155)
    status, = pod["status"]["containerStatuses"]
    cid = status["containerID"]
    require(re.fullmatch(r"containerd://[0-9a-f]{64}", cid), "container ID format")
    raw = run(cri("logs", cid.split("//")[1]))
    node = get("node", check.NODE)
    proof = check.validate(node, obj, pod, raw)
    report("WINDOWS_JOB_RESULT", **proof)


def events():
    obj = get("events", "-A", pending=True)
    for e in (obj or {}).get("items", [])[-15:]:
        if e["type"] != "Warning":
            continue
        reason = e["reason"]
        report("WARNING", reason=reason if re.fullmatch("[A-Za-z]{1,48}", reason) else "other",
               categories=scan(e.get("message", "").encode()))


def main():
    global work
    require(sys.version_info >= (3, 11), "Python version")
    require(sys.platform == "win32" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == "M3ND031R4/windows-job-verifier"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "hosted manual run required")
    require(sys.getwindowsversion().build == 26100 and sys.getwindowsversion().product_type == 3, "server build")
    report("HOST", build=sys.getwindowsversion().build, type=sys.getwindowsversion().product_type)
    os.environ["WSL_UTF8"] = "1"
    banners = run(["wsl.exe","--list","--verbose"]).decode("utf8","replace").replace("\x00","")
    require(re.search(r"Ubuntu-24\.04\s+\S+\s+2\s*$", banners, re.M), "WSL2 distro required")
    work = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"], prefix="integer-"))
    phase = "network"
    try:
        prepare_host()
        phase = "installation"
        install()
        phase = "initial network"
        network = waitfor("HNS nat", hns, 40)
        report("NETWORK", existing=True, type="NAT")
        phase = "containerd"
        runtime(network)
        phase = "control plane"
        control()
        phase = "worker"
        start_node()
        require(hns() == network, "network changed")
        phase = "job"
        job()
        require(hns() == network, "network changed")
        report("INTEGRATION", verified=True, network_preserved=True)
    except Exception as exc:
        # Restrict diagnostics to public stages, categorical errors and code line numbers.
        import traceback
        failure = str(exc)
        safe = failure if type(exc) in (RuntimeError, ValueError, TimeoutError, KeyError) and re.fullmatch(
            r"[a-zA-Z0-9 '\-_.]{1,75}", failure) else "see categories"
        report("STOP", stage=phase, reason=safe, kind=type(exc).__name__,
               lines=[t.lineno for t in traceback.extract_tb(exc.__traceback__)])
        if failure != "access refusal":
            for name in PROCS:
                diagnostics(name)
            if phase in ("worker", "job"):
                events()
        return 1
    finally:
        for proc in reversed(list(PROCS.values())):
            if proc.poll() is None:
                proc.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
