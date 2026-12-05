"""Per-socket Network detail parsing and rates.

The overview card gets interface totals from psutil. The detail table needs
something psutil does not expose: the cumulative byte counters in tcp_info.
These tests pin the ss parser and the delta math without opening a socket.
"""
from types import SimpleNamespace

import psutil

import System


SS_SAMPLE = (
    '0 0 127.0.0.1:2000 127.0.0.1:58778 users:(("python3",pid=1224,fd=4))\n'
    '\t cubic rtt:0.1/0.1 bytes_sent:277299 bytes_acked:277300 '
    'bytes_received:7380 segs_out:900 segs_in:300\n'
    '0 0 [::1]:2000 [::1]:62000 users:(("python3",pid=7,fd=9))\n'
    '\t cubic bytes_received:10 bytes_sent:20\n'
)


def _addr(ip, port):
    return SimpleNamespace(ip=ip, port=port)


def test_parse_ss_established_reads_counters_and_owner():
    rows = System._parse_ss_established(SS_SAMPLE)
    assert rows == [
        {
            "local": "127.0.0.1:2000",
            "peer": "127.0.0.1:58778",
            "pid": 1224,
            "fd": 4,
            "sent": 277299,
            "recv": 7380,
        },
        {
            "local": "[::1]:2000",
            "peer": "[::1]:62000",
            "pid": 7,
            "fd": 9,
            "sent": 20,
            "recv": 10,
        },
    ]


def test_parse_ss_established_ignores_sockets_without_tcp_counters():
    text = (
        '0 0 127.0.0.1:2000 127.0.0.1:1 users:(("x",pid=2,fd=3))\n'
        '\t cubic rtt:1/1\n'
    )
    assert System._parse_ss_established(text) == []


def test_ipv6_endpoints_are_normalized_to_psutil_form():
    assert System._norm_endpoint("[::1]:2000") == "::1:2000"
    assert System._norm_endpoint("[::ffff:127.0.0.1]:22") == "::ffff:127.0.0.1:22"
    assert System._norm_endpoint("127.0.0.1:22") == "127.0.0.1:22"


def test_connection_rates_use_the_previous_counter_sample(monkeypatch):
    monkeypatch.setattr(System, "_conn_last", {
        "pid:4:127.0.0.1:2000->127.0.0.1:5000": {
            "t": 10.0,
            "recv": 1000,
            "sent": 2000,
        },
    })
    rows = [{
        "_rate_key": "pid:4:127.0.0.1:2000->127.0.0.1:5000",
        "bytes_in": 3000,
        "bytes_out": 6000,
    }]
    System._attach_conn_rates(rows, now=12.0)
    assert rows[0]["rate_in"] == 1000.0
    assert rows[0]["rate_out"] == 2000.0
    assert System._conn_last[rows[0]["_rate_key"]]["recv"] == 3000
    assert System._conn_last[rows[0]["_rate_key"]]["sent"] == 6000


def test_the_first_connection_sample_says_rates_are_not_ready(monkeypatch):
    monkeypatch.setattr(System, "_conn_last", {})
    rows = [{"_rate_key": "a", "bytes_in": 10, "bytes_out": 20}]
    System._attach_conn_rates(rows, now=10.0)
    assert rows[0]["rate_in"] is None
    assert rows[0]["rate_out"] is None


def test_two_viewers_inside_one_interval_share_the_same_rate(monkeypatch):
    monkeypatch.setattr(System, "_conn_last", {})
    first = [{"_rate_key": "a", "bytes_in": 1000, "bytes_out": 2000}]
    System._attach_conn_rates(first, now=10.0)
    assert first[0]["rate_in"] is None

    # A linked panel polling 0.4s later must not split the interval.
    second = [{"_rate_key": "a", "bytes_in": 1400, "bytes_out": 2400}]
    System._attach_conn_rates(second, now=10.4)
    assert second[0]["rate_in"] is None
    assert System._conn_last["a"]["t"] == 10.0
    assert System._conn_last["a"]["recv"] == 1000

    # The next eligible sample covers the full second.
    third = [{"_rate_key": "a", "bytes_in": 2000, "bytes_out": 4000}]
    System._attach_conn_rates(third, now=11.0)
    assert third[0]["rate_in"] == 1000.0
    assert third[0]["rate_out"] == 2000.0

    # The other viewer immediately gets the same cached number.
    fourth = [{"_rate_key": "a", "bytes_in": 2100, "bytes_out": 4100}]
    System._attach_conn_rates(fourth, now=11.2)
    assert fourth[0]["rate_in"] == 1000.0
    assert fourth[0]["rate_out"] == 2000.0


def test_a_long_gap_restarts_sampling_instead_of_averaging_stale_counters(monkeypatch):
    monkeypatch.setattr(System, "_conn_last", {
        "a": {"t": 10.0, "recv": 1000, "sent": 2000,
              "rate_in": 10.0, "rate_out": 20.0},
    })
    rows = [{"_rate_key": "a", "bytes_in": 9000, "bytes_out": 12000}]
    System._attach_conn_rates(rows, now=40.0)
    assert rows[0]["rate_in"] is None
    assert rows[0]["rate_out"] is None
    assert System._conn_last["a"]["t"] == 40.0
    assert System._conn_last["a"]["recv"] == 9000

    next_rows = [{"_rate_key": "a", "bytes_in": 10000, "bytes_out": 14000}]
    System._attach_conn_rates(next_rows, now=41.0)
    assert next_rows[0]["rate_in"] == 1000.0
    assert next_rows[0]["rate_out"] == 2000.0


def test_a_counter_reset_never_produces_a_negative_rate(monkeypatch):
    monkeypatch.setattr(System, "_conn_last", {
        "a": {"t": 10.0, "recv": 5000, "sent": 9000},
    })
    rows = [{"_rate_key": "a", "bytes_in": 100, "bytes_out": 200}]
    System._attach_conn_rates(rows, now=12.0)
    assert rows[0]["rate_in"] == 0.0
    assert rows[0]["rate_out"] == 0.0


def test_established_only_filters_sockets_and_attaches_ss_counters(monkeypatch):
    import socket

    connections = [
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_STREAM,
            laddr=_addr("127.0.0.1", 2000),
            raddr=_addr("127.0.0.1", 5000),
            status="ESTABLISHED",
        ),
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_STREAM,
            laddr=_addr("0.0.0.0", 22),
            raddr=(),
            status="LISTEN",
        ),
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_DGRAM,
            laddr=_addr("0.0.0.0", 68),
            raddr=(),
            status="NONE",
        ),
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_DGRAM,
            laddr=_addr("127.0.0.1", 5001),
            raddr=_addr("127.0.0.1", 5002),
            status="ESTABLISHED",
        ),
    ]
    monkeypatch.setattr(psutil, "net_connections", lambda kind: connections)
    monkeypatch.setattr(System, "_ss_established", lambda: ([{
        "local": "127.0.0.1:2000",
        "peer": "127.0.0.1:5000",
        "pid": None,
        "fd": None,
        "sent": 123,
        "recv": 456,
    }], ""))
    monkeypatch.setattr(System, "_conn_last", {})

    result = System.net_connections(established_only=True)
    assert result.get("rate_error") is None
    assert [c["status"] for c in result["connections"]] == ["ESTABLISHED"]
    row = result["connections"][0]
    assert row["bytes_in"] == 456
    assert row["bytes_out"] == 123
    assert row["rate_in"] is None
    assert row["rate_out"] is None
    assert "|127.0.0.1:2000|127.0.0.1:5000|" in row["key"]
    assert "_rate_key" not in row


def test_the_all_sockets_view_keeps_listeners_without_fake_rates(monkeypatch):
    import socket

    connections = [
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_STREAM,
            laddr=_addr("0.0.0.0", 22),
            raddr=(),
            status="LISTEN",
        ),
        SimpleNamespace(
            pid=None,
            fd=None,
            type=socket.SOCK_STREAM,
            laddr=_addr("127.0.0.1", 2000),
            raddr=_addr("127.0.0.1", 5000),
            status="ESTABLISHED",
        ),
    ]
    monkeypatch.setattr(psutil, "net_connections", lambda kind: connections)
    monkeypatch.setattr(System, "_ss_established", lambda: ([{
        "local": "127.0.0.1:2000",
        "peer": "127.0.0.1:5000",
        "pid": None,
        "fd": None,
        "sent": 1,
        "recv": 2,
    }], ""))
    monkeypatch.setattr(System, "_conn_last", {})

    result = System.net_connections(established_only=False)
    assert [c["status"] for c in result["connections"]] == ["LISTEN", "ESTABLISHED"]
    assert result["connections"][0]["bytes_in"] is None
    assert result["connections"][0]["rate_in"] is None
    assert result["connections"][1]["bytes_in"] == 2


def test_ss_failure_is_reported_without_breaking_the_socket_list(monkeypatch):
    import socket

    connections = [SimpleNamespace(
        pid=None,
        fd=None,
        type=socket.SOCK_STREAM,
        laddr=_addr("127.0.0.1", 2000),
        raddr=_addr("127.0.0.1", 5000),
        status="ESTABLISHED",
    )]
    monkeypatch.setattr(psutil, "net_connections", lambda kind: connections)
    monkeypatch.setattr(System, "_ss_established", lambda: ([], "Per-socket counters are unavailable: FileNotFoundError"))
    monkeypatch.setattr(System, "_conn_last", {})

    result = System.net_connections(established_only=True)
    assert len(result["connections"]) == 1
    assert result["rate_error"].startswith("Per-socket counters")
    assert result["connections"][0]["bytes_in"] is None


# ---------------------------------------------------------------------------
# tcp_info detail for the Tap panel and the extra row fields
# ---------------------------------------------------------------------------
SS_DETAIL_SAMPLE = (
    '0 0 127.0.0.1:2000 127.0.0.1:58778 users:(("python3",pid=1224,fd=4))\n'
    '\t cubic wscale:10,7 rto:212 rtt:1.5/0.25 ato:40 mss:1448 pmtu:1500 '
    'cwnd:10 bytes_sent:277299 bytes_retrans:120 bytes_acked:277300 '
    'bytes_received:7380 segs_out:900 segs_in:300 data_segs_out:800 '
    'data_segs_in:250 send 1055674bps lastsnd:120 lastrcv:130 lastack:110 '
    'delivery_rate 311496bps delivered:180 busy:8612ms retrans:2/7 '
    'minrtt:1.2 snd_wnd:129024 rcv_wnd:72704\n'
    '0 0 [::1]:2000 [::1]:62000 users:(("python3",pid=7,fd=9))\n'
    '\t cubic rtt:0.1/0.1 bytes_sent:20 bytes_received:10 cwnd:3 '
    'send 2.5Gbps\n'
)


def test_parse_ss_detail_reads_the_tcp_info_fields():
    detail = System._parse_ss_detail(SS_DETAIL_SAMPLE)
    entry = detail["by_fd"][(1224, 4)]
    assert entry["rtt_ms"] == 1.5
    assert entry["rtt_dev_ms"] == 0.25
    assert entry["min_rtt_ms"] == 1.2
    assert entry["rto_ms"] == 212.0
    assert entry["retrans"] == 2
    assert entry["retrans_total"] == 7
    assert entry["bytes_retrans"] == 120
    assert entry["bytes_acked"] == 277300
    assert entry["cwnd"] == 10
    assert entry["mss"] == 1448
    assert entry["pmtu"] == 1500
    assert entry["snd_wnd"] == 129024
    assert entry["rcv_wnd"] == 72704
    assert entry["segs_out"] == 900
    assert entry["segs_in"] == 300
    assert entry["data_segs_out"] == 800
    assert entry["data_segs_in"] == 250
    assert entry["delivery_bps"] == 311496.0
    assert entry["send_bps"] == 1055674.0
    assert entry["busy_ms"] == 8612
    assert entry["lastsnd_ms"] == 120
    assert entry["lastrcv_ms"] == 130
    assert entry["local"] == "127.0.0.1:2000"
    assert entry["peer"] == "127.0.0.1:58778"


def test_parse_ss_detail_is_matchable_by_endpoint_and_by_rate_unit():
    detail = System._parse_ss_detail(SS_DETAIL_SAMPLE)
    # The endpoint map is what lets a socket with no pid still get its detail.
    assert detail["by_ep"][("[::1]:2000", "[::1]:62000")]["cwnd"] == 3
    # ss prints a decimal rate with a unit, not a raw byte count.
    assert detail["by_ep"][("[::1]:2000", "[::1]:62000")]["send_bps"] == 2500000000.0


def test_parse_ss_detail_keeps_a_socket_split_over_two_info_lines():
    text = (
        '0 0 10.0.0.1:80 10.0.0.2:4000 users:(("nginx",pid=9,fd=9))\n'
        '\t cubic rtt:2.0/1.0 bytes_sent:10 bytes_received:20\n'
        '\t cwnd:7 snd_wnd:100 retrans:1/3\n'
    )
    detail = System._parse_ss_detail(text)
    assert len(detail["entries"]) == 1
    entry = detail["by_fd"][(9, 9)]
    assert entry["rtt_ms"] == 2.0
    assert entry["cwnd"] == 7
    assert entry["retrans"] == 1
    assert entry["retrans_total"] == 3


def test_parse_ss_detail_ignores_sockets_without_a_counter_line():
    text = (
        '0 0 127.0.0.1:2000 127.0.0.1:1 users:(("x",pid=2,fd=3))\n'
        '\t not at all a tcp_info line\n'
    )
    detail = System._parse_ss_detail(text)
    assert detail["entries"] == []
    assert detail["by_fd"] == {}


def test_ss_established_merges_detail_without_changing_the_counters(monkeypatch):
    class _Proc:
        returncode = 0
        stdout = SS_DETAIL_SAMPLE
        stderr = ""

    monkeypatch.setattr(System.subprocess, "run", lambda *a, **k: _Proc())
    rows, err = System._ss_established()
    assert err == ""
    assert rows[0]["sent"] == 277299
    assert rows[0]["recv"] == 7380
    assert rows[0]["cwnd"] == 10
    assert rows[0]["rtt_ms"] == 1.5
    # The counter parser itself must keep its exact, pinned output shape.
    assert System._parse_ss_established(SS_DETAIL_SAMPLE)[0] == {
        "local": "127.0.0.1:2000",
        "peer": "127.0.0.1:58778",
        "pid": 1224,
        "fd": 4,
        "sent": 277299,
        "recv": 7380,
    }


def _established_socket(pid=None, fd=None, laddr=("127.0.0.1", 2000),
                        raddr=("127.0.0.1", 5000), status="ESTABLISHED"):
    import socket
    return SimpleNamespace(
        pid=pid, fd=fd, type=socket.SOCK_STREAM,
        laddr=_addr(*laddr), raddr=_addr(*raddr), status=status)


def test_net_connections_carries_the_tcp_detail_into_the_row(monkeypatch):
    monkeypatch.setattr(psutil, "net_connections",
                        lambda kind: [_established_socket()])
    monkeypatch.setattr(System, "_ss_established", lambda: ([{
        "local": "127.0.0.1:2000",
        "peer": "127.0.0.1:5000",
        "pid": None,
        "fd": None,
        "sent": 123,
        "recv": 456,
        "rtt_ms": 1.5,
        "retrans": 2,
        "retrans_total": 7,
        "bytes_retrans": 120,
        "cwnd": 10,
        "snd_wnd": 65535,
        "rcv_wnd": 65536,
        "segs_out": 12,
        "segs_in": 9,
        "delivery_bps": 1000.0,
        "busy_ms": 5,
    }], ""))
    monkeypatch.setattr(System, "_conn_last", {})
    monkeypatch.setattr(System, "_conn_seen", {})

    row = System.net_connections(established_only=True)["connections"][0]
    assert row["bytes_out"] == 123
    assert row["bytes_in"] == 456
    assert row["rtt_ms"] == 1.5
    assert row["retrans"] == 2
    assert row["retrans_total"] == 7
    assert row["bytes_retrans"] == 120
    assert row["cwnd"] == 10
    assert row["snd_wnd"] == 65535
    assert row["rcv_wnd"] == 65536
    assert row["segs_out"] == 12
    assert row["segs_in"] == 9
    assert row["delivery_bps"] == 1000.0
    assert row["busy_ms"] == 5
    # Fields the kernel does not report stay None instead of a fake zero.
    assert row["ssthresh"] is None
    assert row["min_rtt_ms"] is None


def test_net_connections_reports_the_owner_and_the_first_sighting(monkeypatch):
    class _Proc:
        def __init__(self, pid):
            self.pid = pid

        def name(self):
            return "nginx"

        def username(self):
            return "www-data"

    monkeypatch.setattr(psutil, "Process", _Proc)
    monkeypatch.setattr(psutil, "net_connections",
                        lambda kind: [_established_socket(pid=4242, fd=7)])
    monkeypatch.setattr(System, "_ss_established", lambda: ([{
        "local": "127.0.0.1:2000",
        "peer": "127.0.0.1:5000",
        "pid": 4242,
        "fd": 7,
        "sent": 1,
        "recv": 2,
    }], ""))
    monkeypatch.setattr(System, "_conn_last", {})
    monkeypatch.setattr(System, "_conn_seen", {})

    row = System.net_connections(established_only=True)["connections"][0]
    assert row["process"] == "nginx"
    assert row["user"] == "www-data"
    assert isinstance(row["first_seen"], float)
    assert row["age_s"] == 0.0


def test_a_listener_has_a_first_sighting_but_no_tcp_detail(monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", lambda kind: [
        _established_socket(raddr=(None, None), status="LISTEN"),
    ])
    monkeypatch.setattr(System, "_ss_established", lambda: ([], ""))
    monkeypatch.setattr(System, "_conn_last", {})
    monkeypatch.setattr(System, "_conn_seen", {})

    row = System.net_connections(established_only=False)["connections"][0]
    assert row["status"] == "LISTEN"
    assert row["rtt_ms"] is None
    assert row["cwnd"] is None
    assert row["user"] == ""
    assert isinstance(row["first_seen"], float)


def test_first_seen_survives_a_poll_and_resets_after_the_ttl(monkeypatch):
    monkeypatch.setattr(System, "_conn_seen", {})
    first_rows = [{"key": "a"}]
    System._attach_conn_seen(first_rows, now=100.0)
    first = first_rows[0]["first_seen"]
    assert first_rows[0]["age_s"] == 0.0

    later_rows = [{"key": "a"}]
    System._attach_conn_seen(later_rows, now=130.0)
    assert later_rows[0]["first_seen"] == first
    assert later_rows[0]["age_s"] == 30.0

    # The hold is measured from the last sighting, not from the first one.
    reset_at = 130.0 + System.CONN_SEEN_TTL + 1
    stale_rows = [{"key": "a"}]
    System._attach_conn_seen(stale_rows, now=reset_at)
    assert stale_rows[0]["age_s"] == 0.0
    assert System._conn_seen["a"]["first"] == reset_at


def test_a_filtered_view_does_not_reset_the_first_sighting(monkeypatch):
    monkeypatch.setattr(System, "_conn_seen", {})
    System._attach_conn_seen([{"key": "listen"}], now=100.0)
    first = System._conn_seen["listen"]["first_wall"]

    # The established only view does not report the listener, but its entry is
    # kept, so the all sockets view still knows when it was first noticed.
    System._attach_conn_seen([{"key": "conn"}], now=110.0)
    System._attach_conn_seen([{"key": "listen"}, {"key": "conn"}], now=115.0)
    assert System._conn_seen["listen"]["first_wall"] == first

    rows = [{"key": "listen"}]
    System._attach_conn_seen(rows, now=115.0)
    assert rows[0]["age_s"] == 15.0
