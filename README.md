# Windows Job verifier

This small verifier checks whether one Kubernetes Job actually submitted a non-HostProcess Windows container to a Windows Server 2025 node and received an integer result from the same container. It cross-checks node readiness and OS, the Job UID, the Pod owner, execution identity, image digest, restart count, terminal state, container ID and bytes of the CRI log. It is a fixed arithmetic example, not a general cluster certifier.

## Offline use

Run `python -I -B check.py --test` for positive and negative fixtures. Use `python -I -B check.py --job` to print the input object. To check a recorded run, pass `node.json job.json pod.json stdout.bin` to the script in that order. Supply the original Kubernetes objects and the raw stdout returned by CRI for that exact container. The verifier expects its own sample schema. It accepts decimal 5 with an optional single line ending.

## Manual integration test

The integration script is exclusively for a clean, standard GitHub-hosted Windows Server 2025 runner. The public workflow has no write permissions, schedules, caches or uploaded artifacts. It starts a local K3s control plane in a fresh WSL2 instance. Its only worker runs on Windows with a separate containerd instance. This requires the existing HNS NAT network, HTTPS access to the upstream packages and image registries, and local Windows-to-WSL port forwarding. No firewall rules are edited. All binary downloads are checked against pinned upstream hashes before use. See [Kubernetes releases](https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.37.md), [K3s](https://github.com/k3s-io/k3s/releases), [containerd](https://github.com/containerd/containerd/releases), [WinCNI](https://github.com/microsoft/windows-container-networking/releases), and [CRI tools](https://github.com/kubernetes-sigs/cri-tools/releases).

The test creates its own short-lived node certificate inside the disposable guest. It does not use an external cluster or user session. A resource quota limits the test to one Pod. The container uses ContainerUser with no mounted API token, host process access, host volumes, or inbound service. The test image is Microsoft Windows Nano Server. The test is subject to the [Windows container licensing terms](https://learn.microsoft.com/en-us/virtualization/windowscontainers/images-eula). Only a completed workflow with both WINDOWS_JOB_RESULT and INTEGRATION verified is positive. A successful fixture test alone says nothing about a real deployment.
