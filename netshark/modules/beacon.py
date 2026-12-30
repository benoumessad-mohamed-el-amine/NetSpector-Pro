"""Module 1: C2 beaconing, found by how regular the calls from a client to a server are.

A beacon is a client that calls the same server on a timer. Two things follow:

* Only the client's packets are timed. Replies arrive milliseconds after each
  call, so timing both directions together hides the rhythm.
* Calls are timed per connection AND per destination. Many implants open a new
  connection for each call, so no single connection holds enough of them. The
  per-connection view stays because other traffic to a shared server can drown
  a beacon that keeps one connection open.
"""

import ipaddress
import math
from collections import OrderedDict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from netshark.model import Alert, Flow, KillChainStage, PacketRef, Severity, stable_id
from netshark.modules import BaseModule

TCP, UDP = 6, 17
SYN, ACK = 0x02, 0x10

Endpoint = Tuple[str, int]
DestinationKey = Tuple[str, str, int, int]  # client IP, server IP, server port, protocol


def is_syn(pkt: PacketRef) -> bool:
    return pkt.protocol == TCP and bool(pkt.tcp_flags & SYN) and not pkt.tcp_flags & ACK


def client_and_server(flow: Flow) -> Tuple[Endpoint, Endpoint]:
    """Works out who opened a connection from the first packet captured."""
    first = flow.packet_refs[0]
    sender, receiver = (first.src_ip, first.src_port), (first.dst_ip, first.dst_port)
    if first.protocol == TCP and first.tcp_flags & SYN:
        return (receiver, sender) if first.tcp_flags & ACK else (sender, receiver)
    # The capture started mid-connection: a well-known port is the server side.
    if sender[1] < 1024 <= receiver[1]:
        return receiver, sender
    return sender, receiver


def carries_a_call(pkt: PacketRef) -> bool:
    """True for data and connection attempts, false for bare ACKs and keepalives."""
    if pkt.protocol == TCP:
        # A TCP keepalive is empty or repeats one byte of old data.
        return (pkt.payload_len or 0) > 1 or is_syn(pkt)
    return (pkt.payload_len or 0) > 0


class Destination:
    """Calls from one client to one server port, across all its connections."""

    __slots__ = ("calls", "last_ts_us")

    def __init__(self, max_calls: int):
        # Only the packet that opens each call is kept, so memory follows the
        # number of calls and not the size of the capture.
        self.calls: Deque[PacketRef] = deque(maxlen=max_calls)
        self.last_ts_us: Optional[int] = None


class C2BeaconModule(BaseModule):
    """Detects periodic command-and-control beaconing from call timing."""

    def __init__(self):
        super().__init__("c2_beacon")
        self.configure({})
        self.destinations: "OrderedDict[DestinationKey, Destination]" = OrderedDict()
        self.alerted: set[DestinationKey] = set()

    def configure(self, rules: Dict[str, Any]):
        cfg = rules.get("beacon", {})
        self.min_samples: int = cfg.get("min_samples", 12)
        self.max_cov: float = cfg.get("max_cov", 0.20)
        self.max_mad_ratio: float = cfg.get("max_mad_ratio", 0.25)
        self.min_duration_sec: float = cfg.get("min_duration_sec", 10.0)
        self.call_gap_sec: float = cfg.get("call_gap_sec", 0.5)
        self.ignored_ports: set[int] = set(cfg.get("ignored_ports", [123]))
        self.max_destinations: int = cfg.get("max_destinations", 50_000)
        self.max_calls: int = cfg.get("max_calls", 4096)

    def on_packet(self, pkt: PacketRef, flow: Flow) -> List[Alert]:
        key = self._destination_key(flow)
        if key is None or key in self.alerted:
            return []

        alerts: List[Alert] = []
        # _analyze_flow is O(n) in the flow's packet count. Running it on every
        # packet made long non-beaconing flows O(n^2). Re-checking only when the
        # count hits a power of two keeps total work O(n) while still alerting
        # mid-capture; anything missed between checkpoints is caught on close.
        n = flow.packet_count
        if n >= self.min_samples and (n & (n - 1)) == 0 and flow.duration_sec >= self.min_duration_sec:
            alerts = self._analyze_flow(flow)
        if not alerts and pkt.src_ip == key[0] and pkt.dst_port == key[2] and carries_a_call(pkt):
            alerts = self._add_to_destination(key, pkt)
        return alerts

    def on_flow_close(self, flow: Flow) -> List[Alert]:
        key = self._destination_key(flow)
        if key is None or key in self.alerted:
            return []
        return self._analyze_flow(flow)

    def finalize(self) -> List[Alert]:
        alerts: List[Alert] = []
        while self.destinations:
            key, destination = self.destinations.popitem(last=False)
            alerts.extend(self._analyze_destination(key, destination))
        return alerts

    def _destination_key(self, flow: Flow) -> Optional[DestinationKey]:
        if flow.protocol not in (TCP, UDP) or not flow.packet_refs:
            return None
        client, server = client_and_server(flow)
        if server[1] in self.ignored_ports:
            return None
        return client[0], server[0], server[1], flow.protocol

    def _add_to_destination(self, key: DestinationKey, pkt: PacketRef) -> List[Alert]:
        destination = self.destinations.get(key)
        evicted: List[Alert] = []
        if destination is None:
            if len(self.destinations) >= self.max_destinations:
                evicted = self._analyze_destination(*self.destinations.popitem(last=False))
            destination = self.destinations[key] = Destination(self.max_calls)
        else:
            self.destinations.move_to_end(key)

        last = destination.last_ts_us
        if last is None or pkt.ts_us - last >= self.call_gap_sec * 1_000_000:
            destination.calls.append(pkt)
        destination.last_ts_us = pkt.ts_us if last is None else max(last, pkt.ts_us)
        return evicted

    def _analyze_flow(self, flow: Flow) -> List[Alert]:
        """Checks the calls made inside one connection."""
        client, _ = client_and_server(flow)
        sent = [p for p in flow.packet_refs if (p.src_ip, p.src_port) == client and carries_a_call(p)]
        sent.sort(key=lambda p: p.ts_us)
        calls: List[PacketRef] = []
        last: Optional[int] = None
        for p in sent:
            if last is None or p.ts_us - last >= self.call_gap_sec * 1_000_000:
                calls.append(p)
            last = p.ts_us
        key = self._destination_key(flow)
        return self._evaluate(key, calls, list(flow.packet_refs), flow.flow_id) if key else []

    def _analyze_destination(self, key: DestinationKey, destination: Destination) -> List[Alert]:
        """Checks the calls made to one server across every connection."""
        if key in self.alerted:
            return []
        calls = list(destination.calls)
        return self._evaluate(key, calls, calls, None)

    def _evaluate(
        self, key: DestinationKey, calls: List[PacketRef], evidence: List[PacketRef], flow_id: Optional[str]
    ) -> List[Alert]:
        if len(calls) < self.min_samples:
            return []
        if (calls[-1].ts_us - calls[0].ts_us) / 1_000_000.0 < self.min_duration_sec:
            return []
        client_ip, server_ip, server_port, protocol = key
        if ipaddress.ip_address(server_ip).is_multicast or server_ip == "255.255.255.255":
            return []  # service announcements are periodic by design

        # Inter-arrival times between calls, in seconds
        iats = [(b.ts_us - a.ts_us) / 1_000_000.0 for a, b in zip(calls, calls[1:])]
        n = len(iats)
        median_iat = _median(iats)
        if median_iat <= 0:
            return []  # only possible with call_gap_sec set to 0
        mean_iat = sum(iats) / n
        stddev = math.sqrt(sum((x - mean_iat) ** 2 for x in iats) / n)
        cov = stddev / mean_iat  # Coefficient of Variation
        mad = _median([abs(x - median_iat) for x in iats])  # Median Absolute Deviation
        mad_ratio = mad / median_iat

        if cov > self.max_cov or mad_ratio > self.max_mad_ratio:
            return []

        self.alerted.add(key)
        self.destinations.pop(key, None)
        connections = len({p.src_port for p in calls})
        name = f"{client_ip} -> {server_ip}:{server_port}"
        return [Alert(
            alert_id=f"ALT-BEACON-{stable_id(f'{protocol}:{name}'):06d}",
            rule_id="RULE-C2-BEACON-01",
            title="Command & Control (C2) Beaconing Pattern Detected",
            description=(
                f"{name} was called {len(calls)} times over {connections} connection(s), about every "
                f"{mean_iat:.1f} s. Timing this regular is characteristic of automated C2 beaconing."
            ),
            severity=Severity.HIGH,
            stage=KillChainStage.COMMAND_AND_CONTROL,
            source_ip=client_ip,
            target_ip=server_ip,
            source_port=calls[0].src_port,
            target_port=server_port,
            protocol=str(protocol),
            timestamp_us=calls[-1].ts_us,
            flow_id=flow_id,
            packet_refs=evidence,
            arithmetic_proof={
                "metric": "Inter-Arrival Time (IAT) Statistical Regularity",
                "grouped_by": "connection" if flow_id else "destination",
                "connections": connections,
                "sample_count_N": len(calls),
                "sample_gate_min_N": self.min_samples,
                "mean_iat_sec": round(mean_iat, 4),
                "stddev_iat_sec": round(stddev, 4),
                "cov_calculated": round(cov, 4),
                "cov_threshold": self.max_cov,
                "median_iat_sec": round(median_iat, 4),
                "mad_sec": round(mad, 4),
                "mad_ratio_calculated": round(mad_ratio, 4),
                "mad_ratio_threshold": self.max_mad_ratio,
                "formula_cov": "CoV = stddev / mean",
                "formula_mad": "MAD = median(|IAT_i - median(IAT)|)",
                "passed_gate": True,
            },
        )]


def _median(values: List[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0
