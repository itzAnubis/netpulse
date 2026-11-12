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


# ----------------- spring layout -----------------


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
