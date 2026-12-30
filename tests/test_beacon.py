"""Beacon detection on the traffic shapes real implants produce."""

import random
import unittest

from netshark.model import PacketRef
from netshark.pipeline import load_rules, run_triage

CLIENT, SERVER = "10.0.0.5", "203.0.113.9"
SYN, SYN_ACK, ACK, DATA = 0x02, 0x12, 0x10, 0x18


def pkt(ts, outbound=True, sport=50000, dport=443, size=100, flags=DATA, client=CLIENT, server=SERVER, proto=6):
    src, dst = (client, sport), (server, dport)
    if not outbound:
        src, dst = dst, src
    return PacketRef(int(ts * 1_000_000), 0, 60 + size, 60 + size, "", src[0], dst[0], src[1], dst[1],
                     proto, tcp_flags=flags if proto == 6 else 0, payload_len=size)


def beacons(packets):
    ordered = sorted(packets, key=lambda p: p.ts_us)
    result = run_triage(ordered, rules=load_rules())
    return [a for a in result.alerts if a.rule_id == "RULE-C2-BEACON-01"]


def connection(ts, sport, rtt=0.05):
    """One short TLS-like connection: handshake, request in two parts, reply."""
    return [
        pkt(ts, sport=sport, size=0, flags=SYN),
        pkt(ts + rtt, False, sport, size=0, flags=SYN_ACK),
        pkt(ts + rtt + 0.001, sport=sport, size=0, flags=ACK),
        pkt(ts + rtt + 0.002, sport=sport, size=300),
        pkt(ts + 2 * rtt, False, sport, size=1200),
        pkt(ts + 2 * rtt + 0.01, sport=sport, size=150),
        pkt(ts + 3 * rtt, False, sport, size=400),
    ]


def noise(rnd, duration, count=60):
    """Unrelated connections from the same client to the same server."""
    return [p for i in range(count) for p in connection(rnd.uniform(0, duration), 51000 + i)]


class TestBeaconsAreFound(unittest.TestCase):
    def test_server_replies_on_the_same_connection(self):
        packets = [p for i in range(30) for p in (pkt(i * 60), pkt(i * 60 + 0.05, False))]
        found = beacons(packets)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].source_ip, found[0].target_ip, found[0].target_port), (CLIENT, SERVER, 443))

    def test_every_call_opens_a_new_connection(self):
        packets = [p for i in range(30) for p in connection(i * 60, 50000 + i)]
        found = beacons(packets)
        self.assertEqual(len(found), 1)
        proof = found[0].arithmetic_proof
        self.assertEqual(proof["sample_count_N"], 30)
        self.assertEqual(proof["connections"], 30)
        self.assertAlmostEqual(proof["mean_iat_sec"], 60, places=1)

    def test_ten_percent_jitter_with_new_connections(self):
        rnd = random.Random(1)
        packets = [p for i in range(40) for p in connection(i * 60 + rnd.uniform(-6, 6), 50000 + i)]
        self.assertEqual(len(beacons(packets)), 1)

    def test_server_is_down_and_never_answers(self):
        packets = [pkt(i * 60, sport=50000 + i, size=0, flags=SYN) for i in range(20)]
        self.assertEqual(len(beacons(packets)), 1)

    def test_other_traffic_to_the_same_server_does_not_hide_a_connection(self):
        rnd = random.Random(2)
        packets = [p for i in range(30) for p in (pkt(i * 60), pkt(i * 60 + 0.05, False))]
        self.assertEqual(len(beacons(packets + noise(rnd, 1800))), 1)

    def test_slow_replies_on_one_connection_beside_other_traffic(self):
        rnd = random.Random(4)
        packets = [p for i in range(30) for p in (pkt(i * 60), pkt(i * 60 + rnd.uniform(2, 40), False))]
        self.assertEqual(len(beacons(packets + noise(rnd, 1800))), 1)

    def test_slow_replies_with_new_connections(self):
        rnd = random.Random(5)
        packets = [p for i in range(30) for p in
                   (pkt(i * 60, sport=50000 + i), pkt(i * 60 + rnd.uniform(2, 40), False, 50000 + i))]
        self.assertEqual(len(beacons(packets)), 1)

    def test_short_beacon_is_caught_when_its_connection_closes(self):
        # 28 packets: the 16-packet check sees too few calls, the 32 one never runs.
        packets = [p for i in range(14) for p in (pkt(i * 60), pkt(i * 60 + 0.05, False))]
        self.assertEqual(len(beacons(packets + noise(random.Random(6), 840))), 1)

    def test_beacon_that_later_becomes_irregular(self):
        rnd = random.Random(7)
        packets = [pkt(i * 60) for i in range(40)]
        ts = 40 * 60
        for _ in range(80):
            ts += rnd.expovariate(1 / 60) + 1
            packets.append(pkt(ts))
        self.assertEqual(len(beacons(packets)), 1)

    def test_capture_starts_with_a_server_packet(self):
        packets = [pkt(0, False)] + [p for i in range(1, 30) for p in (pkt(i * 60), pkt(i * 60 + 0.05, False))]
        found = beacons(packets)
        self.assertEqual([a.source_ip for a in found], [CLIENT])


class TestNormalTrafficIsNotFlagged(unittest.TestCase):
    def test_human_like_timing_over_new_connections(self):
        rnd, ts, packets = random.Random(3), 0.0, []
        for i in range(60):
            ts += rnd.expovariate(1 / 60)
            packets += connection(ts, 50000 + i)
        self.assertEqual(beacons(packets), [])

    def test_tcp_keepalives(self):
        for size in (0, 1):  # both forms exist: empty, and one byte of old data
            packets = [p for i in range(30) for p in
                       (pkt(i * 45, size=size, flags=ACK), pkt(i * 45 + 0.05, False, size=0, flags=ACK))]
            self.assertEqual(beacons(packets), [], f"{size}-byte keepalive")

    def test_clock_synchronisation(self):
        packets = [p for i in range(30) for p in
                   (pkt(i * 64, sport=40000 + i, dport=123, size=48, proto=17),
                    pkt(i * 64 + 0.02, False, 40000 + i, 123, 48, proto=17))]
        self.assertEqual(beacons(packets), [])

    def test_multicast_announcements(self):
        packets = [pkt(i * 30, sport=1900, dport=1900, size=200, server="239.255.255.250", proto=17) for i in range(30)]
        self.assertEqual(beacons(packets), [])

    def test_continuous_stream(self):
        packets = [pkt(i * 0.02, sport=40000, dport=5004, size=160, proto=17) for i in range(2000)]
        self.assertEqual(beacons(packets), [])

    def test_two_clients_are_not_added_together(self):
        packets = [pkt(i * 60 + n * 30, sport=50000 + i, client=f"10.0.0.{5 + n}") for i in range(8) for n in range(2)]
        self.assertEqual(beacons(packets), [])


class TestBeaconMemory(unittest.TestCase):
    def test_state_is_bounded(self):
        from netshark.flows import FlowTable
        from netshark.modules.beacon import C2BeaconModule
        mod, table = C2BeaconModule(), FlowTable()
        mod.configure({"beacon": {"max_destinations": 50, "max_calls": 20}})
        for i in range(400):
            p = pkt(i, sport=50000 + i, server=f"198.51.100.{i % 200}")
            mod.on_packet(p, table.touch_or_create(p))
        for i in range(400, 500):
            p = pkt(i, sport=50000 + i)
            mod.on_packet(p, table.touch_or_create(p))
        self.assertLessEqual(len(mod.destinations), 50)
        self.assertLessEqual(max(len(d.calls) for d in mod.destinations.values()), 20)


if __name__ == "__main__":
    unittest.main()
