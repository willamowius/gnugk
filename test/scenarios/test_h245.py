"""Separate H.245 channels: who may connect to the per-call H.245 listener."""

import socket
import threading

import pytest

from harness import netns, topology
from harness.calls import run_call
from harness.endpoint import Endpoint

LOW, HIGH = 20000, 20100
PORT_RANGE = {"RoutedMode": {"H245PortRange": "%d-%d" % (LOW, HIGH)}}
# TPKT with an OpenLogicalChannelAck for channel 101 (H323Plus' first one), media to pub3 (10.99.0.13:7000 / 7001)
OLC_ACK = bytes.fromhex("0300001e" "22c000640280135c00000a63000d1b58000a63000d1b59010100")


class H245Sweeper:
    """pub3 connects to every port of H245PortRange in a loop, keeps the connections it gets, sends an OLCAck with its
    own media address on them and counts the RTP it receives; runs in a thread until stop()"""

    def __init__(self):
        self.connections = 0
        self.rtp = 0
        self._stop = threading.Event()
        with netns.entered("pub3"):
            self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.bind((topology.HOST_IPS["pub3"], 7000))
        self._udp.setblocking(False)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def _run(self):
        held = []
        with netns.entered("pub3"):
            while not self._stop.is_set():
                for port in range(LOW, HIGH + 1):
                    sock = socket.socket()
                    sock.settimeout(0.5)
                    try:
                        sock.connect((topology.GK_IP, port))
                        self.connections += 1
                        held.append(sock)
                        sock.sendall(OLC_ACK)
                    except OSError:
                        pass	# port closed or connection dropped by GnuGk
                try:
                    while True:
                        self._udp.recvfrom(2048)
                        self.rtp += 1
                except OSError:
                    pass
        for sock in held:
            sock.close()

    def stop(self):
        self._stop.set()
        self._thread.join(10)
        self._udp.close()


def check_call(caller, callee):
    assert caller["connected"] and callee["connected"], caller["endReason"]
    for side, other in ((caller, callee), (callee, caller)):
        assert side["rtpReceived"] >= 0.8 * other["rtpSent"] > 0, (side, other)


@pytest.mark.parametrize("faststart", [True, False], ids=["faststart", "h245"])
def test_h245_from_third_host(start_gk, workdir, faststart):
    """RestrictH245Sources=IP: pub3 sweeps H245PortRange while pub1 calls pub2 without H.245 tunneling and gets to the
    H.245 listener first: GnuGk rejects it and waits for the endpoint, the call works and pub3 gets none of its media
    (without the switch pub3 takes over the H.245 channel)"""
    gk = start_gk(PORT_RANGE, {"RoutedMode": {"RestrictH245Sources": "IP"}})
    sweeper = H245Sweeper().start()
    try:
        caller, callee = run_call(gk, Endpoint(workdir, "pub1", "caller", tunneling=False, faststart=faststart), "callee",
                                  callee=Endpoint(workdir, "pub2", "callee", tunneling=False, faststart=faststart))
    finally:
        sweeper.stop()
    assert gk.trace_count("H245\tRejecting connection from " + topology.HOST_IPS["pub3"]) >= 1, \
        "pub3 never got to the listener, the test didn't test anything"
    assert not gk.trace_count("H245\tConnected from " + topology.HOST_IPS["pub3"]), "pub3 took over the H.245 channel"
    assert sweeper.rtp == 0, "pub3 got %d RTP packets of the call" % sweeper.rtp
    check_call(caller, callee)


@pytest.mark.parametrize("faststart", [True, False], ids=["faststart", "h245"])
@pytest.mark.parametrize("direction", ["gk1-to-gk2", "gk2-to-gk1"])
@pytest.mark.parametrize("restrict", [None, "Net"], ids=["default", "Net"])
def test_h245_from_other_ip(start_gk, workdir, restrict, direction, faststart):
    """GK1 routes only the signaling, GK2 also H.245 and media: GK2 gets the signaling of alice's leg from GK1, but her
    H.245 connection directly from her IP: that is valid and works by default, and with RestrictH245Sources=Net because
    GK1 and alice are in the same /24 network"""
    def neighbor(name, ip):
        return {"RasSrv::Neighbors": {name: "GnuGk"},
                "Neighbor::" + name: {"GatekeeperIdentifier": name, "Host": ip, "SendPrefixes": "*", "AcceptPrefixes": "*"}}
    gk1 = start_gk({"Gatekeeper::Main": {"Name": "GK1"}, "RoutedMode": {"H245Routed": "0"}, "Proxy": {"Enable": "0"}},
                   neighbor("GK2", topology.HOST_IPS["gk2"]))
    gk2 = start_gk({"Gatekeeper::Main": {"Name": "GK2"}, "RoutedMode": {"RestrictH245Sources": restrict}},
                   neighbor("GK1", topology.GK_IP), host="gk2", name="gk2")
    alice = Endpoint(workdir, "pub1", "alice", gk="gk", tunneling=False, faststart=faststart)
    bob = Endpoint(workdir, "pub2", "bob", gk="gk2", tunneling=False, faststart=faststart)
    if direction == "gk1-to-gk2":
        caller, callee = run_call(gk2, alice, "bob", callee=bob)
    else:
        caller, callee = run_call(gk1, bob, "alice", callee=alice)
    check_call(caller, callee)
    assert not gk2.trace_count("H245\tRejecting connection")
