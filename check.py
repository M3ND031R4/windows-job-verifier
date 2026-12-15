"""Check a Windows Kubernetes arithmetic Job using API objects and its CRI log."""
import copy
import hashlib
import json
import re
import sys
from pathlib import Path

IMAGE = "mcr.microsoft.com/windows/nanoserver@sha256:5e25ac4f0c269f789c99cc3ba1334652d80241656b1159c8b4b38150e6dc5687"
NAMESPACE = "integer-example"
NODE = "wincheck"
JOB = "addition"
COMMAND = ["cmd.exe", "/d", "/c", "set /a 2+3"]
LABEL = "kubernetes.io/os"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def spec():
    c = dict(name="add", image=IMAGE, imagePullPolicy="Never", command=COMMAND,
             resources=dict(requests=dict(cpu="100m", memory="128Mi"),
                            limits=dict(cpu="1", memory="512Mi")))
    pod = dict(os={"name": "windows"}, nodeSelector={LABEL: "windows"},
               securityContext=dict(windowsOptions=dict(hostProcess=False, runAsUserName="ContainerUser")),
               automountServiceAccountToken=False, enableServiceLinks=False,
               restartPolicy="Never", dnsPolicy="Default", containers=[c])
    return dict(apiVersion="batch/v1", kind="Job", metadata=dict(name=JOB, namespace=NAMESPACE),
                spec=dict(backoffLimit=0, completions=1, parallelism=1, activeDeadlineSeconds=150,
                          template=dict(spec=pod)))


def condition(obj, typ):
    return any(c.get("type") == typ and c.get("status") == "True"
               for c in obj["status"].get("conditions", []))


def validate(node, job, pod, data):
    require(node["kind"] == "Node" and job["kind"] == "Job" and pod["kind"] == "Pod", "kinds")
    ns = node["status"]["nodeInfo"]
    require(node["metadata"]["name"] == NODE and condition(node, "Ready"), "node readiness")
    require(node["metadata"]["labels"][LABEL] == ns["operatingSystem"] == "windows", "node OS")
    require("windows server 2025" in ns["osImage"].lower() and ns["architecture"] == "amd64", "host")
    require(ns["containerRuntimeVersion"].startswith("containerd://"), "runtime")
    j, p = job["metadata"], pod["metadata"]
    require(j["name"] == JOB and j["namespace"] == p["namespace"] == NAMESPACE, "identity")
    require(j["uid"] and p["uid"] and p["uid"] != j["uid"], "uids")
    owner, = [o for o in p["ownerReferences"] if o.get("controller") is True]
    require(owner["kind"] == "Job" and owner["name"] == JOB and owner["uid"] == j["uid"], "owner")
    require(condition(job, "Complete") and not condition(job, "Failed"), "job completion")
    require(job["status"].get("succeeded") == 1 and not job["status"].get("failed"), "succeeded")
    require(job["spec"]["backoffLimit"] == 0 and job["spec"]["completions"] == 1, "job limits")
    require(pod["spec"]["nodeName"] == NODE and pod["status"]["phase"] == "Succeeded", "scheduling")
    for s in (job["spec"]["template"]["spec"], pod["spec"]):
        require(s["nodeSelector"][LABEL] == s["os"]["name"] == "windows", "selector")
        require(not s.get("hostNetwork") and not s.get("hostPID") and not s.get("hostIPC"), "host")
        require(s["automountServiceAccountToken"] is False and not s.get("volumes"), "mounts")
        require(not s.get("initContainers") and not s.get("ephemeralContainers"), "extra containers")
        c, = s["containers"]
        require(c["name"] == "add" and c["image"] == IMAGE and c["imagePullPolicy"] == "Never", "image")
        require(c["command"] == COMMAND and not c.get("args"), "command")
        w = s["securityContext"]["windowsOptions"]
        require(w.get("hostProcess") is False and w["runAsUserName"] == "ContainerUser", "identity settings")
        require(not c.get("securityContext", {}).get("windowsOptions") and not c.get("volumeMounts"), "override")
    status, = pod["status"]["containerStatuses"]
    require(status["name"] == "add" and status["restartCount"] == 0, "attempts")
    end = status["state"]["terminated"]
    cid = status["containerID"]
    require(re.fullmatch("containerd://[a-f0-9]{64}", cid) and cid == end["containerID"], "container")
    require(end["exitCode"] == 0 and end["reason"] == "Completed", "exit")
    require(IMAGE.split("@")[1] in status["imageID"], "runtime image")
    require(data in (b"5", b"5\n", b"5\r\n"), "expected decimal 5")
    return dict(node=NODE, os=ns["operatingSystem"], system=ns["osImage"], kernel=ns["kernelVersion"],
                kubelet=ns["kubeletVersion"], runtime=ns["containerRuntimeVersion"], image=IMAGE,
                imageID=status["imageID"], container=cid, namespace=NAMESPACE, job=j["uid"], pod=p["uid"],
                exitCode=end["exitCode"], user=w["runAsUserName"], stdout=data.decode("ascii"),
                sha256=hashlib.sha256(data).hexdigest())


def selftest():
    node = dict(kind="Node", metadata=dict(name=NODE, labels={LABEL:"windows"}),
                status=dict(conditions=[dict(type="Ready", status="True")], nodeInfo=dict(
                    operatingSystem="windows", osImage="Microsoft Windows Server 2025 Datacenter",
                    architecture="amd64", containerRuntimeVersion="containerd://example",
                    kubeletVersion="fixture", kernelVersion="fixture")))
    job = copy.deepcopy(spec())
    job["metadata"]["uid"] = "J"
    job["status"] = dict(succeeded=1, conditions=[dict(type="Complete", status="True")])
    cid = "containerd://" + "a"*64
    cs = dict(name="add", restartCount=0, imageID=IMAGE, containerID=cid,
              state=dict(terminated=dict(reason="Completed", exitCode=0, containerID=cid)))
    pod = dict(kind="Pod", metadata=dict(namespace=NAMESPACE, uid="P", ownerReferences=[
               dict(controller=True, uid="J", name=JOB, kind="Job")]),
               spec=copy.deepcopy(job["spec"]["template"]["spec"]),
               status=dict(phase="Succeeded", containerStatuses=[cs]))
    pod["spec"]["nodeName"] = NODE
    for raw in (b"5", b"5\n", b"5\r\n"):
        validate(node, job, pod, raw)
    bad = [(0,"status.nodeInfo.operatingSystem","linux"), (0,"metadata.labels", {LABEL:"linux"}),
           (0,"status.conditions.0.status","False"), (1,"metadata.uid","unrelated"),
           (1,"status.succeeded",0), (1,"status.failed",1), (2,"spec.nodeName","elsewhere"),
           (2,"spec.securityContext.windowsOptions.runAsUserName","ContainerAdministrator"),
           (2,"spec.securityContext.windowsOptions.hostProcess",True),
           (2,"spec.automountServiceAccountToken",True), (2,"spec.containers.0.image","wrong"),
           (2,"status.containerStatuses.0.imageID","wrong"), (2,"status.phase","Running"),
           (2,"status.containerStatuses.0.state.terminated.exitCode",1),
           (2,"status.containerStatuses.0.containerID","containerd://"+"b"*64),
           (2,"spec.containers.0.command",["cmd.exe"]), (3,"",b"6"), (3,"",b"05"), (3,"",b"5\n5")]
    for i, key, value in bad:
        args = copy.deepcopy([node, job, pod, b"5"])
        if key:
            obj = args[i]
            parts = key.split(".")
            for part in parts[:-1]:
                obj = obj[int(part)] if isinstance(obj, list) else obj[part]
            obj[parts[-1]] = value
        else:
            args[i] = value
        try:
            validate(*args)
        except ValueError:
            continue
        raise AssertionError(key)
    print("CONTRACT", json.dumps(dict(positive=3, rejected=len(bad), image=IMAGE)), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--test"]:
        selftest()
    elif sys.argv[1:] == ["--job"]:
        print(json.dumps(spec(), indent=2))
    elif len(sys.argv) == 5:
        inputs = [json.loads(Path(x).read_bytes()) for x in sys.argv[1:4]]
        print(json.dumps(validate(*inputs, Path(sys.argv[4]).read_bytes()), indent=2))
    else:
        sys.exit("Use --test, --job, or pass node.json job.json pod.json stdout.bin")
