"""Latency-based proximity analysis.

Measures per-device latency profiles from this PC (single vantage point) and
groups devices whose profiles look alike (similar RTT, jitter, and hop count),
which usually means they share a switch or access point.

Collection shells out to Windows `ping` like scanner.py; the analysis functions
are pure numpy so they can be unit-tested without any network access.
"""

import asyncio
import re
import statistics
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

PING_TIMEOUT_MS_DEFAULT = 500
CONCURRENCY_LIMIT_DEFAULT = 30

# Relative weights for the pairwise distance. Tuned so hop count dominates
# (different routers = truly far apart), then RTT shape, jitter, subnet.
W_RTT = 1.0
W_JITTER = 0.7
W_HOPS = 1.5
W_SUBNET = 0.8


# ----------------- COLLECTION -----------------


def infer_hops(ttl: Optional[int]) -> Optional[int]:
    """Estimates hop count from a reply TTL (Windows=128, Linux/IoT=64 base)."""
    if ttl is None:
        return None
    ttl = int(ttl)
    if ttl <= 0 or ttl > 255:
        return None
    base = 64 if ttl <= 64 else (128 if ttl <= 128 else 255)
    return max(base - ttl, 0)


def parse_ping_output(text: str) -> Optional[Dict[str, float]]:
    """
    Parses Windows ping output. Handles `time=2ms` and `time<1ms`.
    Returns None when the host did not reply.
    """
    times = [int(t) for t in re.findall(r"time[=<](\d+)ms", text, re.IGNORECASE)]
    if not times:
        return None
    ttl_matches = re.findall(r"TTL=(\d+)", text, re.IGNORECASE)
    jitter = (max(times) - min(times)) / 2 if len(times) > 1 else 0.0
    return {
        "rtt_median": float(statistics.median(times)),
        "rtt_min": float(min(times)),
        "rtt_max": float(max(times)),
        "jitter": float(jitter),
        "hops": infer_hops(int(ttl_matches[0]) if ttl_matches else None),
        "replies": len(times),
    }


async def _measure_host(ip: str, sem: asyncio.Semaphore, count: int, timeout_ms: int):
    async with sem:
        try:
            proc = await asyncio.create_subprocess_exec(
                "ping", "-n", str(count), "-w", str(timeout_ms), ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=(count * timeout_ms / 1000) + 5
                )
            except asyncio.TimeoutError:
                proc.kill()
                return ip, None
            text = stdout.decode("latin1", errors="ignore")
            return ip, parse_ping_output(text)
        except Exception:
            return ip, None


async def _run_sweep(ips: List[str], count: int, timeout_ms: int, concurrency: int):
    sem = asyncio.Semaphore(max(concurrency, 1))
    results = await asyncio.gather(*(_measure_host(ip, sem, count, timeout_ms) for ip in ips))
    return {ip: metrics for ip, metrics in results if metrics is not None}


def run_latency_sweep(
    ips: Sequence[str],
    count: int = 4,
    timeout_ms: int = PING_TIMEOUT_MS_DEFAULT,
    concurrency: int = CONCURRENCY_LIMIT_DEFAULT,
) -> Dict[str, Dict[str, float]]:
    """
    Measures latency profiles for the given IPs (blocking convenience wrapper).
    Hosts that do not answer are omitted from the result.
    """
    ips = [str(ip).strip() for ip in ips if str(ip).strip()]
    if not ips:
        return {}
    return asyncio.run(_run_sweep(ips, count, timeout_ms, concurrency))


# ----------------- ANALYSIS (pure) -----------------


def pairwise_distance_matrix(
    metrics: List[Dict[str, float]],
    subnets: Sequence[str],
) -> np.ndarray:
    """
    Builds a symmetric distance matrix from latency profiles.

    metrics[i] must contain rtt_median, jitter, hops. subnets[i] is the /24
    (or any group label) of device i; devices in different groups get a fixed
    penalty because latency alone cannot see across routers.
    """
    n = len(metrics)
    dist = np.zeros((n, n), dtype=float)
    if n < 2:
        return dist

    rtts = np.array([m.get("rtt_median") or 0.0 for m in metrics], dtype=float)
    jitters = np.array([m.get("jitter") or 0.0 for m in metrics], dtype=float)
    hops = np.array(
        [float(m["hops"]) if m.get("hops") is not None else np.nan for m in metrics],
        dtype=float,
    )

    # Log-scale latency so a 1ms vs 3ms difference matters, 80ms vs 82ms does not.
    log_rtt = np.log1p(rtts)
    log_jitter = np.log1p(jitters)
    rtt_scale = max(float(np.median(log_rtt[np.isfinite(log_rtt)])), 0.25)
    jitter_scale = max(float(np.median(log_jitter[np.isfinite(log_jitter)])), 0.25)
    hop_ref = max(float(np.nanmax(hops)) if np.isfinite(hops).any() else 0.0, 1.0)

    hops_filled = np.where(np.isfinite(hops), hops, np.nanmedian(hops))
    if not np.isfinite(hops_filled).all():
        hops_filled = np.zeros_like(hops)

    for i in range(n):
        for j in range(i + 1, n):
            d = (
                W_RTT * abs(log_rtt[i] - log_rtt[j]) / rtt_scale
                + W_JITTER * abs(log_jitter[i] - log_jitter[j]) / jitter_scale
                + W_HOPS * abs(hops_filled[i] - hops_filled[j]) / hop_ref
                + (0.0 if subnets[i] == subnets[j] else W_SUBNET)
            )
            dist[i, j] = dist[j, i] = float(d)
    return dist


def knn_order(dist_matrix: np.ndarray, k: int = 4) -> List[List[int]]:
    """For each device, indices of its k nearest neighbours (self excluded)."""
    n = dist_matrix.shape[0]
    k = max(0, min(int(k), n - 1))
    result = []
    for i in range(n):
        order = np.argsort(dist_matrix[i], kind="stable")
        result.append([int(j) for j in order if j != i][:k])
    return result


def cluster_devices(dist_matrix: np.ndarray, eps: float = 1.0, min_pts: int = 2) -> List[int]:
    """
    DBSCAN over a precomputed distance matrix. Returns a label per device:
    0, 1, 2... for clusters and -1 for outliers ("unlinked" devices).
    """
    n = dist_matrix.shape[0]
    labels = [-1] * n
    if n == 0:
        return labels

    neighborhoods = [
        set(int(j) for j in np.where(dist_matrix[i] <= eps)[0]) for i in range(n)
    ]
    cluster_id = 0
    for i in range(n):
        if labels[i] != -1 or len(neighborhoods[i]) < min_pts:
            continue
        # Grow the cluster through density-connected points.
        queue = [i]
        labels[i] = cluster_id
        while queue:
            current = queue.pop()
            for j in neighborhoods[current]:
                if labels[j] == -1:
                    labels[j] = cluster_id
                    if len(neighborhoods[j]) >= min_pts:
                        queue.append(j)
        cluster_id += 1
    # Points still labeled -1 are noise: they appear as "unlinked" in the UI.
    return labels


def mds_layout(dist_matrix: np.ndarray, dims: int = 2) -> np.ndarray:
    """
    Classical multidimensional scaling: 2D coordinates that best preserve the
    distance matrix. Deterministic and dependency-free (numpy eigendecomposition).
    """
    n = dist_matrix.shape[0]
    if n == 0:
        return np.zeros((0, dims))
    if n == 1:
        return np.zeros((1, dims))

    d2 = np.asarray(dist_matrix, dtype=float) ** 2
    j = np.eye(n) - np.ones((n, n)) / n
    b = -0.5 * j @ d2 @ j
    b = (b + b.T) / 2  # enforce symmetry against float drift

    eigvals, eigvecs = np.linalg.eigh(b)
    order = np.argsort(eigvals)[::-1][:dims]
    coords = eigvecs[:, order] * np.sqrt(np.clip(eigvals[order], 0.0, None))
    if coords.shape[1] < dims:
        coords = np.hstack([coords, np.zeros((n, dims - coords.shape[1]))])
    return coords


def build_proximity_report(
    metrics: List[Dict[str, float]],
    subnets: Sequence[str],
    k: int = 4,
    eps: float = 1.0,
    min_pts: int = 2,
) -> Dict[str, object]:
    """Runs the full analysis chain and returns coordinates/labels/neighbours."""
    dist = pairwise_distance_matrix(metrics, subnets)
    return {
        "distances": dist,
        "coords": mds_layout(dist),
        "labels": cluster_devices(dist, eps=eps, min_pts=min_pts),
        "neighbors": knn_order(dist, k=k),
    }


# ----------------- TOPOLOGY GRAPH (node-link view) -----------------

# Tags that turn a real device into the hub node for its group.
HUB_TAG_NAMES = {"ap", "access point", "router", "switch", "wifi", "wlan"}


def build_topology_graph(
    device_names: Sequence[str],
    subnets: Sequence[str],
    cluster_labels: Sequence[int],
    knn: Sequence[Sequence[int]],
    device_tags: Optional[Sequence[Optional[List[str]]]] = None,
    max_closest_per_device: int = 1,
) -> Dict[str, list]:
    """
    Builds a readable node-link model of the LAN:

      nodes: devices, one hub per cluster (a real device tagged ap/router/switch
             when present, else a virtual "Switch/AP" node), and one root per
             subnet acting as the router.
      edges: "member"    device -> its group hub (or the tagged AP device)
             "backbone"  hub -> subnet root
             "orphan"    unlinked device -> subnet root
             "closest"   dashed k-NN links between device pairs

    All node ids are strings; positions come from spring_layout().
    """
    n = len(device_names)
    nodes: List[Dict[str, object]] = []
    edges: List[Dict[str, str]] = []

    for i in range(n):
        nodes.append(
            {
                "id": f"dev{i}",
                "kind": "device",
                "label": str(device_names[i]),
                "subnet": str(subnets[i]),
                "group": int(cluster_labels[i]),
            }
        )

    cluster_members: Dict[int, List[int]] = defaultdict(list)
    for i, lbl in enumerate(cluster_labels):
        if lbl >= 0:
            cluster_members[int(lbl)].append(i)

    roots: Dict[str, str] = {}

    def _root_for(subnet: str) -> str:
        if subnet not in roots:
            root_id = f"root{len(roots)}"
            nodes.append(
                {
                    "id": root_id,
                    "kind": "root",
                    "label": f"🌐 {subnet}",
                    "subnet": subnet,
                    "group": -1,
                }
            )
            roots[subnet] = root_id
        return roots[subnet]

    for lbl in sorted(cluster_members):
        members = cluster_members[lbl]
        hub_device = None
        if device_tags:
            for m in members:
                tags = {str(t).strip().lower() for t in (device_tags[m] or [])}
                if tags & HUB_TAG_NAMES:
                    hub_device = m
                    break
        if hub_device is not None:
            # The tagged device *is* the AP/switch: connect members straight to it.
            nodes[hub_device]["kind"] = "ap"
            hub_id = f"dev{hub_device}"
            for m in members:
                if m != hub_device:
                    edges.append({"source": f"dev{m}", "target": hub_id, "kind": "member"})
        else:
            hub_id = f"hub{lbl}"
            nodes.append(
                {
                    "id": hub_id,
                    "kind": "hub",
                    "label": f"📡 Switch/AP (group {lbl + 1})",
                    "subnet": str(subnets[members[0]]),
                    "group": lbl,
                }
            )
            for m in members:
                edges.append({"source": f"dev{m}", "target": hub_id, "kind": "member"})
        edges.append({"source": hub_id, "target": _root_for(str(subnets[members[0]])), "kind": "backbone"})

    # Unlinked (noise) devices fall back to their subnet root.
    for i, lbl in enumerate(cluster_labels):
        if lbl < 0:
            edges.append({"source": f"dev{i}", "target": _root_for(str(subnets[i])), "kind": "orphan"})

    # Dashed "closest pair" links from the k-NN graph (deduped, capped per device).
    seen_pairs = {frozenset((e["source"], e["target"])) for e in edges}
    for i, neighbours in enumerate(knn):
        for j in list(neighbours)[: max(0, int(max_closest_per_device))]:
            if i == j:
                continue
            key = frozenset((f"dev{i}", f"dev{j}"))
            if key not in seen_pairs:
                seen_pairs.add(key)
                edges.append({"source": f"dev{i}", "target": f"dev{j}", "kind": "closest"})

    return {"nodes": nodes, "edges": edges}


def spring_layout(
    edge_pairs: np.ndarray,
    n_nodes: int,
    iterations: int = 300,
    seed: int = 0,
) -> np.ndarray:
    """
    Fruchterman–Reingold force-directed layout, pure numpy and deterministic
    (seeded). Returns (n_nodes, 2) coordinates roughly within [-1, 1].
    """
    n = int(n_nodes)
    if n == 0:
        return np.zeros((0, 2))
    rng = np.random.default_rng(seed)
    pos = rng.random((n, 2)) * 2 - 1

    pairs = np.asarray(edge_pairs, dtype=int).reshape(-1, 2)
    if pairs.size == 0:
        pos -= pos.mean(axis=0)
        return pos

    area = 4.0  # virtual canvas: coordinates span roughly [-1, 1]
    k = float(np.sqrt(area / n))
    temperature = 0.5
    cool = temperature / max(iterations, 1)

    for _ in range(iterations):
        diff = pos[:, None, :] - pos[None, :, :]          # (n, n, 2)
        dist = np.linalg.norm(diff, axis=-1) + 1e-9       # (n, n)
        repulsion = (diff / dist[..., None]) * (k * k / dist)[..., None]
        np.fill_diagonal(repulsion[:, :, 0], 0.0)
        np.fill_diagonal(repulsion[:, :, 1], 0.0)
        disp = repulsion.sum(axis=1)

        a, b = pairs[:, 0], pairs[:, 1]
        dvec = pos[b] - pos[a]
        dlen = np.linalg.norm(dvec, axis=-1) + 1e-9
        attraction = dvec * (dlen / k)[:, None]           # d^2/k along the edge
        np.add.at(disp, a, attraction)
        np.add.at(disp, b, -attraction)

        step = np.linalg.norm(disp, axis=-1) + 1e-9
        scale = np.minimum(1.0, temperature / step)
        pos = pos + disp * scale[:, None]
        temperature = max(temperature - cool, 0.01)

    pos -= pos.mean(axis=0)
    span = np.abs(pos).max()
    if span > 0:
        pos = pos / span
    return pos
