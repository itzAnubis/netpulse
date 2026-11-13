"""Unit tests for proximity.build_topology_graph and proximity.spring_layout."""

import numpy as np
import pytest

import proximity


# ----------------- topology graph -----------------


def _graph_inputs():
    names = [f"PC {i}" for i in range(6)]
    subnets = ["10.0.0.0/24"] * 3 + ["192.168.5.0/24"] * 3
    labels = [0, 0, 0, 1, 1, 1]
    knn = [[1], [0], [0], [4], [3], [4]]
    return names, subnets, labels, knn


def test_graph_creates_virtual_hubs_and_member_edges():
    names, subnets, labels, knn = _graph_inputs()
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert "hub0" in nodes and "hub1" in nodes
    assert nodes["hub0"]["kind"] == "hub"

    kinds = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("dev0", "hub0", "member") in kinds
    assert ("dev3", "hub1", "member") in kinds
    # Each hub hangs off its subnet router.
    assert ("hub0", "root0", "backbone") in kinds
    assert ("hub1", "root1", "backbone") in kinds


def test_graph_uses_device_tagged_as_ap_as_real_hub():
    names, subnets, labels, knn = _graph_inputs()
    tags = [[], ["ap"], [], [], [], []]  # PC 1 is the access point
    graph = proximity.build_topology_graph(names, subnets, labels, knn, device_tags=tags)
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["dev1"]["kind"] == "ap"
    assert "hub0" not in nodes  # no virtual hub needed for group 0

    kinds = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("dev0", "dev1", "member") in kinds
    assert ("dev2", "dev1", "member") in kinds
    # Group 1 still gets a virtual hub.
    assert "hub1" in nodes


def test_graph_unlinked_devices_fall_back_to_subnet_root():
    names = ["a", "b", "loner"]
    subnets = ["s1", "s1", "s2"]
    labels = [0, 0, -1]
    knn = [[1], [0], []]
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    node_kinds = {n["id"]: n["kind"] for n in graph["nodes"]}
    orphan_edges = [e for e in graph["edges"] if e["kind"] == "orphan"]
    assert [("dev2", "root1", "orphan")] == [
        (e["source"], e["target"], e["kind"]) for e in orphan_edges
    ]
    assert node_kinds["root1"] == "root"


def test_graph_closest_edges_are_deduped_and_capped():
    names, subnets, labels, knn = _graph_inputs()
    # Every device points at device 0: only one undirected closest edge may exist.
    knn = [[1], [0], [0], [0], [0], [0]]
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    closest = [e for e in graph["edges"] if e["kind"] == "closest"]
    pairs = [frozenset((e["source"], e["target"])) for e in closest]
    assert len(pairs) == len(set(pairs))
    # PC 0 connects only to its single nearest neighbour (dev1).
    assert frozenset(("dev0", "dev1")) in pairs
    assert all(len(p) == 2 and "hub" not in p and "root" not in p for p in pairs)


def test_graph_empty_and_single_device():
    graph = proximity.build_topology_graph(["solo"], ["s"], [-1], [[]])
    assert [n["kind"] for n in graph["nodes"]] == ["device", "root"]
    kinds = [e["kind"] for e in graph["edges"]]
    assert kinds == ["orphan"]
    assert proximity.build_topology_graph([], [], [], []) == {"nodes": [], "edges": []}


# ----------------- infrastructure detection -----------------


def test_is_infrastructure_detects_tags_vendors_hostnames():
    assert proximity.is_infrastructure(tags=["ap"])
    assert proximity.is_infrastructure(tags=["Switch"])
    assert proximity.is_infrastructure(vendor="Ubiquiti Networks")
    assert proximity.is_infrastructure(vendor="cisco systems, inc")
    assert proximity.is_infrastructure(hostname="unifi-ap-lobby")
    assert proximity.is_infrastructure(hostname="SW-CORE-1")
    # Ordinary clients are not infrastructure.
    assert not proximity.is_infrastructure(vendor="Dell Inc.", hostname="DESKTOP-ABC123")
    assert not proximity.is_infrastructure()
    assert not proximity.is_infrastructure(vendor="HP Inc.", tags=["office"])


def test_graph_makes_every_detected_ap_a_hub():
    names, subnets, labels, knn = _graph_inputs()
    vendors = ["Ubiquiti Networks", "Ubiquiti Networks", "Dell Inc.",
               "Dell Inc.", "Dell Inc.", "Dell Inc."]
    graph = proximity.build_topology_graph(
        names, subnets, labels, knn, device_vendors=vendors
    )
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["dev0"]["kind"] == "ap"
    assert nodes["dev1"]["kind"] == "ap"
    assert nodes["dev2"]["kind"] == "device"
    # Group 0 has real APs, so no virtual hub is created for it.
    assert "hub0" not in nodes
    # Each AP carries its own backbone.
    kinds = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("dev0", "root0", "backbone") in kinds
    assert ("dev1", "root0", "backbone") in kinds


def test_graph_attaches_members_to_nearest_ap():
    names = ["ap-left", "ap-right", "near-left", "near-right"]
    subnets = ["s"] * 4
    labels = [0, 0, 0, 0]
    knn = [[2], [3], [0], [1]]
    vendors = ["Ubiquiti Networks", "Ubiquiti Networks", "Dell Inc.", "Dell Inc."]
    distances = np.array(
        [
            [0.0, 5.0, 0.2, 4.0],
            [5.0, 0.0, 4.0, 0.3],
            [0.2, 4.0, 0.0, 3.0],
            [4.0, 0.3, 3.0, 0.0],
        ]
    )
    graph = proximity.build_topology_graph(
        names, subnets, labels, knn, device_vendors=vendors, distances=distances
    )
    member_edges = {
        (e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "member"
    }
    assert ("dev2", "dev0") in member_edges  # near-left -> ap-left
    assert ("dev3", "dev1") in member_edges  # near-right -> ap-right


def test_graph_unlinked_ap_gets_backbone_not_orphan():
    names = ["loner-ap", "loner-pc"]
    subnets = ["s", "s"]
    labels = [-1, -1]
    knn = [[], []]
    vendors = ["Ubiquiti Networks", "Dell Inc."]
    graph = proximity.build_topology_graph(names, subnets, labels, knn, device_vendors=vendors)
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["dev0"]["kind"] == "ap"
    kinds = [(e["source"], e["target"], e["kind"]) for e in graph["edges"]]
    assert ("dev0", "root0", "backbone") in kinds
    assert ("dev1", "root0", "orphan") in kinds
    # The AP must not also get an orphan edge (double line on the same path).
    assert ("dev0", "root0", "orphan") not in kinds


# ----------------- radial layout -----------------


def test_radial_layout_places_every_node():
    names, subnets, labels, knn = _graph_inputs()
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    pos = proximity.radial_layout(graph)
    assert set(pos) == {n["id"] for n in graph["nodes"]}
    assert all(len(p) == 2 for p in pos.values())
    assert all(np.isfinite(p).all() for p in pos.values())


def test_radial_layout_rings_hubs_inside_devices():
    names, subnets, labels, knn = _graph_inputs()
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    pos = proximity.radial_layout(graph)
    nodes = {n["id"]: n for n in graph["nodes"]}

    def _radius(node_id):
        return float(np.linalg.norm(pos[node_id]))

    root_radius = min(_radius(nid) for nid, n in nodes.items() if n["kind"] == "root")
    hub_radius = min(_radius(nid) for nid, n in nodes.items() if n["kind"] == "hub")
    device_radius = min(_radius(nid) for nid, n in nodes.items() if n["kind"] == "device")
    assert root_radius < hub_radius < device_radius


def test_radial_layout_devices_sit_near_their_hub():
    # Two APs, each with two devices: every device must sit angularly closer
    # to its own AP than to the other one.
    names = ["ap1", "ap2", "d1", "d2", "d3", "d4"]
    subnets = ["s"] * 6
    labels = [0, 0, 0, 0, 0, 0]
    knn = [[2], [4], [0], [0], [1], [1]]
    tags = [["ap"], ["ap"], [], [], [], []]
    distances = np.array(
        [
            [0.0, 5.0, 0.1, 0.2, 4.0, 4.1],
            [5.0, 0.0, 4.0, 4.1, 0.1, 0.2],
            [0.1, 4.0, 0.0, 0.1, 3.0, 3.1],
            [0.2, 4.1, 0.1, 0.0, 3.1, 3.0],
            [4.0, 0.1, 3.0, 3.1, 0.0, 0.1],
            [4.1, 0.2, 3.1, 3.0, 0.1, 0.0],
        ]
    )
    graph = proximity.build_topology_graph(
        names, subnets, labels, knn, device_tags=tags, distances=distances
    )
    pos = proximity.radial_layout(graph)

    def _angle(node_id):
        point = np.array(pos[node_id])
        return float(np.arctan2(point[1], point[0]))

    def _delta(a, b):
        return abs((a - b + np.pi) % (2 * np.pi) - np.pi)

    hub1, hub2 = _angle("dev0"), _angle("dev1")
    assert _delta(hub1, hub2) > 0.2  # the two APs are visually apart
    for device, own_hub, other_hub in (
        ("dev2", hub1, hub2),
        ("dev3", hub1, hub2),
        ("dev4", hub2, hub1),
        ("dev5", hub2, hub1),
    ):
        assert _delta(_angle(device), own_hub) < _delta(_angle(device), other_hub)
        # Devices sit on the outer ring, the AP on the inner one.
        assert np.linalg.norm(np.array(pos[device])) > np.linalg.norm(np.array(pos["dev0"]))


def test_radial_layout_spreads_single_hub_devices_around_it():
    names = ["ap", "d1", "d2", "d3"]
    subnets = ["s"] * 4
    labels = [0, 0, 0, 0]
    knn = [[1], [0], [0], [0]]
    tags = [["ap"], [], [], []]
    graph = proximity.build_topology_graph(names, subnets, labels, knn, device_tags=tags)
    pos = proximity.radial_layout(graph)
    points = np.array([pos[f"dev{i}"] for i in (1, 2, 3)])
    # Spread out, not stacked on one spot.
    for a, b in ((0, 1), (0, 2), (1, 2)):
        assert np.linalg.norm(points[a] - points[b]) > 0.01


def test_radial_layout_handles_empty_graph():
    assert proximity.radial_layout({"nodes": [], "edges": []}) == {}


def _edge_index(graph):
    ids = [n["id"] for n in graph["nodes"]]
    index = {node_id: i for i, node_id in enumerate(ids)}
    return np.array(
        [[index[e["source"]], index[e["target"]]] for e in graph["edges"]], dtype=int
    ), len(ids)


def test_spring_layout_is_finite_and_deterministic():
    names, subnets, labels, knn = _graph_inputs()
    graph = proximity.build_topology_graph(names, subnets, labels, knn)
    pairs, n = _edge_index(graph)
    pos1 = proximity.spring_layout(pairs, n, seed=3)
    pos2 = proximity.spring_layout(pairs, n, seed=3)
    assert pos1.shape == (n, 2)
    assert np.isfinite(pos1).all()
    assert np.allclose(pos1, pos2)  # same seed → same layout


def test_spring_layout_pulls_connected_nodes_together():
    # A triangle plus an isolated far node: connected nodes must end up closer
    # to each other than the isolated node is to any of them.
    pairs = np.array([[0, 1], [1, 2], [2, 0]])
    pos = proximity.spring_layout(pairs, n_nodes=4, iterations=400, seed=1)

    def d(i, j):
        return np.linalg.norm(pos[i] - pos[j])

    triangle = max(d(0, 1), d(1, 2), d(0, 2))
    outsider = min(d(3, 0), d(3, 1), d(3, 2))
    assert triangle < outsider


def test_spring_layout_handles_empty_edges_and_single_node():
    pos = proximity.spring_layout(np.array([], dtype=int).reshape(0, 2), 3, seed=0)
    assert pos.shape == (3, 2)
    assert np.isfinite(pos).all()
    assert proximity.spring_layout(np.array([[0, 0]]), 1, seed=0).shape == (1, 2)
