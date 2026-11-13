"""Unit tests for proximity.py — parsing, distance matrix, clustering, MDS.

No network or subprocess calls: the analysis functions take synthetic data.
"""

import numpy as np
import pytest

import proximity


PING_OUTPUT = (
    "Pinging 192.168.1.2 with 32 bytes of data:\r\n"
    "Reply from 192.168.1.2: bytes=32 time=2ms TTL=128\r\n"
    "Reply from 192.168.1.2: bytes=32 time<1ms TTL=128\r\n"
    "Reply from 192.168.1.2: bytes=32 time=3ms TTL=128\r\n"
)


# ----------------- parsing -----------------


def test_parse_ping_output_extracts_rtt_jitter_hops():
    metrics = proximity.parse_ping_output(PING_OUTPUT)
    assert metrics is not None
    assert metrics["rtt_median"] == 2.0
    assert metrics["rtt_min"] == 1.0  # time<1ms is parsed as 1
    assert metrics["rtt_max"] == 3.0
    assert metrics["jitter"] == 1.0
    assert metrics["hops"] == 0  # TTL=128 on a Windows host one hop away
    assert metrics["replies"] == 3


def test_parse_ping_output_no_reply_returns_none():
    assert proximity.parse_ping_output("Request timed out.") is None
    assert proximity.parse_ping_output("") is None


def test_infer_hops_from_ttl_bases():
    assert proximity.infer_hops(128) == 0
    assert proximity.infer_hops(126) == 2
    assert proximity.infer_hops(64) == 0
    assert proximity.infer_hops(61) == 3
    assert proximity.infer_hops(250) == 5  # base 255
    assert proximity.infer_hops(None) is None
    assert proximity.infer_hops(0) is None
    assert proximity.infer_hops(300) is None


# ----------------- distance matrix -----------------


def _metrics(rtt, jitter, hops):
    return {"rtt_median": rtt, "jitter": jitter, "hops": hops}


def test_distance_matrix_symmetric_zero_diagonal():
    metrics = [_metrics(1, 0, 1), _metrics(2, 0.5, 1), _metrics(30, 4, 3)]
    dist = proximity.pairwise_distance_matrix(metrics, ["s", "s", "s"])
    assert dist.shape == (3, 3)
    assert np.allclose(dist, dist.T)
    assert np.allclose(np.diag(dist), 0)


def test_distance_matrix_penalizes_different_subnets():
    metrics = [_metrics(1, 0, 1), _metrics(1, 0, 1)]
    same = proximity.pairwise_distance_matrix(metrics, ["10.0.0.0/24", "10.0.0.0/24"])
    cross = proximity.pairwise_distance_matrix(metrics, ["10.0.0.0/24", "10.0.1.0/24"])
    assert same[0, 1] < cross[0, 1]
    assert cross[0, 1] == pytest.approx(proximity.W_SUBNET)


# ----------------- clustering -----------------


def _two_group_metrics():
    # Group A: same switch (1ms, no jitter, 1 hop). Group B: behind a router.
    group_a = [_metrics(1, 0, 1), _metrics(2, 0, 1), _metrics(1, 0, 1)]
    group_b = [_metrics(30, 4, 3), _metrics(31, 5, 3), _metrics(30, 4, 3)]
    return group_a + group_b


def test_cluster_devices_separates_two_groups():
    metrics = _two_group_metrics()
    subnets = ["10.0.0.0/24"] * 3 + ["192.168.5.0/24"] * 3
    dist = proximity.pairwise_distance_matrix(metrics, subnets)
    labels = proximity.cluster_devices(dist, eps=1.0, min_pts=2)
    assert labels[0] == labels[1] == labels[2]
    assert labels[3] == labels[4] == labels[5]
    assert labels[0] != labels[3]


def test_cluster_devices_marks_loner_as_noise():
    metrics = [_metrics(1, 0, 1), _metrics(2, 0, 1), _metrics(90, 20, 8)]
    subnets = ["s", "s", "other"]
    dist = proximity.pairwise_distance_matrix(metrics, subnets)
    labels = proximity.cluster_devices(dist, eps=1.0, min_pts=2)
    assert labels[2] == -1
    assert labels[0] == labels[1] != -1


# ----------------- k-NN -----------------


def test_knn_order_nearest_first_and_excludes_self():
    metrics = [
        _metrics(1, 0, 1),
        _metrics(30, 4, 3),
        _metrics(31, 4, 3),
        _metrics(2, 0, 1),
    ]
    dist = proximity.pairwise_distance_matrix(metrics, ["s"] * 4)
    neighbors = proximity.knn_order(dist, k=2)
    assert len(neighbors) == 4
    assert all(i not in nb for i, nb in enumerate(neighbors))
    # Device 0's nearest is device 3 (same latency profile), then the group B pair.
    assert neighbors[0][0] == 3
    # Devices 1 and 2 are mutual nearest neighbours.
    assert neighbors[1][0] == 2
    assert neighbors[2][0] == 1


def test_knn_order_k_larger_than_n():
    dist = np.array([[0.0, 1.0], [1.0, 0.0]])
    neighbors = proximity.knn_order(dist, k=5)
    assert neighbors == [[1], [0]]


# ----------------- MDS -----------------


def test_mds_layout_preserves_line_distances():
    dist = np.array([[0.0, 1.0, 2.0], [1.0, 0.0, 1.0], [2.0, 1.0, 0.0]])
    coords = proximity.mds_layout(dist)
    assert coords.shape == (3, 2)
    assert np.isfinite(coords).all()
    reconstructed = np.linalg.norm(coords[:, None, :] - coords[None, :, :], axis=-1)
    assert np.allclose(reconstructed, dist, atol=1e-6)


def test_mds_layout_handles_edge_sizes():
    assert proximity.mds_layout(np.zeros((0, 0))).shape == (0, 2)
    assert proximity.mds_layout(np.array([[0.0]])).shape == (1, 2)


def test_mds_layout_symmetric_input_is_finite():
    rng = np.random.default_rng(42)
    points = rng.random((6, 3))
    dist = np.linalg.norm(points[:, None, :] - points[None, :, :], axis=-1)
    coords = proximity.mds_layout(dist)
    assert np.isfinite(coords).all()
    assert coords.shape == (6, 2)


# ----------------- full report -----------------


def test_build_proximity_report_combines_everything():
    metrics = _two_group_metrics()
    subnets = ["a"] * 3 + ["b"] * 3
    report = proximity.build_proximity_report(metrics, subnets, k=2)
    assert set(report) == {"distances", "coords", "labels", "neighbors"}
    assert report["coords"].shape == (6, 2)
    assert len(report["labels"]) == 6
    assert len(report["neighbors"]) == 6
    assert all(len(nb) == 2 for nb in report["neighbors"])


# ----------------- agglomerative clustering -----------------


def test_agglomerative_separates_two_clear_groups():
    dist = proximity.pairwise_distance_matrix(
        _two_group_metrics(), ["a"] * 3 + ["b"] * 3
    )
    labels = proximity.agglomerative_clusters(dist, n_clusters=2)
    assert labels[0] == labels[1] == labels[2]
    assert labels[3] == labels[4] == labels[5]
    assert labels[0] != labels[3]


def test_agglomerative_auto_detects_two_groups():
    dist = proximity.pairwise_distance_matrix(
        _two_group_metrics(), ["a"] * 3 + ["b"] * 3
    )
    labels = proximity.agglomerative_clusters(dist)
    assert len(set(labels)) == 2
    assert labels[0] == labels[1] == labels[2]
    assert labels[3] == labels[4] == labels[5]


def test_agglomerative_every_device_gets_a_group():
    dist = proximity.pairwise_distance_matrix(
        [_metrics(1, 0, 1), _metrics(2, 0, 1), _metrics(90, 20, 8)], ["s", "s", "o"]
    )
    labels = proximity.agglomerative_clusters(dist)
    assert all(label >= 0 for label in labels)  # no "noise" labels
    assert labels[0] == labels[1]


def test_agglomerative_uniform_data_stays_one_group():
    # Identical profiles: no meaningful jump, so auto keeps a single group.
    metrics = [_metrics(5, 0, 0)] * 5
    dist = proximity.pairwise_distance_matrix(metrics, ["s"] * 5)
    labels = proximity.agglomerative_clusters(dist)
    assert labels == [0] * 5


def test_agglomerative_forces_requested_count_and_clamps():
    dist = proximity.pairwise_distance_matrix(
        _two_group_metrics(), ["a"] * 3 + ["b"] * 3
    )
    assert len(set(proximity.agglomerative_clusters(dist, n_clusters=3))) == 3
    # More groups than devices is clamped to one device per group.
    labels = proximity.agglomerative_clusters(dist, n_clusters=99)
    assert len(set(labels)) == 6


def test_agglomerative_edge_sizes():
    assert proximity.agglomerative_clusters(np.zeros((0, 0))) == []
    assert proximity.agglomerative_clusters(np.zeros((1, 1))) == [0]
