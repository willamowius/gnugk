"""A multi-homed gatekeeper (an outside and an inside interface, several Home IPs): the source IP of the RAS
messages it starts itself (RRQs to a parent, LRQs to a neighbor) must be the IP of the interface the OS routes
them through, not whatever the gatekeeper's hostname resolves to.

The gatekeeper gets its own small network next to the main topology:

    mhgk eth0 10.98.1.2 (outside) --- 10.98.1.1 o0 -+
              10.98.4.2 (2nd IP)      10.98.4.1     |
                                                    mhrtr --- f0 10.98.3.1 --- 10.98.3.10 mhfar (parent / neighbor GK)
    mhgk eth1 10.98.2.2 (inside)  --+-- 10.98.2.1 br1 -+
    mhin eth0 10.98.2.10 (inside) --+                |
                                                     |
    mhgk eth2 10.98.5.2 (net b)   --+-- 10.98.5.1 br2 -+--- d0 10.98.6.1 --- 10.98.6.10 mhd (net d)
    mhb  eth0 10.98.5.10 (net b)  --+

mhfar is only reachable through the router, so the gatekeeper's default route decides which interface its
messages to mhfar leave on. Net d is also only reachable through the router; one test gives the gatekeeper an
OS route to it over net b. The router drops packets that arrive with a source address that doesn't belong to
the network they came from (like an ISP does), so a message with the wrong source IP never arrives.
"""

import socket
import time

import pytest

from harness import pcap, topology
from harness.calls import run_call
from harness.endpoint import Endpoint

from scenarios.test_multi_gk import check_call, neighbor

OUTSIDE_IP, INSIDE_IP, SECOND_IP = "10.98.1.2", "10.98.2.2", "10.98.4.2"
OUTSIDE_GW, INSIDE_GW, SECOND_GW = "10.98.1.1", "10.98.2.1", "10.98.4.1"
FAR_IP, INSIDE_EP_IP = "10.98.3.10", "10.98.2.10"
NET_B_IP, NET_B_GW, NET_B_EP_IP = "10.98.5.2", "10.98.5.1", "10.98.5.10"
NET_D, NET_D_EP_IP = "10.98.6.0/24", "10.98.6.10"
GK_IPS = (OUTSIDE_IP, INSIDE_IP, SECOND_IP, NET_B_IP)
HOME = "%s,%s,127.0.0.1" % (OUTSIDE_IP, INSIDE_IP)	# like in the bug report
HOME_SECOND_IP = "%s,%s,%s,127.0.0.1" % (OUTSIDE_IP, SECOND_IP, INSIDE_IP)

# host -> its address (the GnuGk class reaches the status port on it)
HOSTS = {"mhgk": OUTSIDE_IP, "mhrtr": OUTSIDE_GW, "mhfar": FAR_IP, "mhin": INSIDE_EP_IP, "mhb": NET_B_EP_IP,
         "mhd": NET_D_EP_IP}
# gatekeeper addresses for endpoints, no namespaces
GK_ADDRESSES = {"mhgk-in": INSIDE_IP, "mhgk-b": NET_B_IP}


def veth(host_a, name_a, host_b, name_b):
    topology.ip("-n", topology.ns(host_a), "link", "add", name_a, "type", "veth",
                "peer", "name", name_b, "netns", topology.ns(host_b))


def addr(host, dev, cidr):
    topology.in_ns(host, "ip", "addr", "add", cidr, "dev", dev)
    topology.in_ns(host, "ip", "link", "set", dev, "up")


@pytest.fixture(scope="module")
def multihomed_net(network):
    for host, host_ip in HOSTS.items():
        topology.add_host(host, host_ip)
    for host, host_ip in GK_ADDRESSES.items():
        topology.add_host(host, host_ip, namespace=False)
    # outside link and far network: point to point to the router
    veth("mhgk", "eth0", "mhrtr", "o0")
    veth("mhfar", "eth0", "mhrtr", "f0")
    # inside network: a bridge in the router namespace
    topology.in_ns("mhrtr", "ip", "link", "add", "br1", "type", "bridge")
    veth("mhgk", "eth1", "mhrtr", "p-gk")
    veth("mhin", "eth0", "mhrtr", "p-in")
    for port in ("p-gk", "p-in"):
        topology.in_ns("mhrtr", "ip", "link", "set", port, "master", "br1", "up")
    # net b: another bridge, and net d behind the router
    topology.in_ns("mhrtr", "ip", "link", "add", "br2", "type", "bridge")
    veth("mhgk", "eth2", "mhrtr", "p-gkb")
    veth("mhb", "eth0", "mhrtr", "p-b")
    for port in ("p-gkb", "p-b"):
        topology.in_ns("mhrtr", "ip", "link", "set", port, "master", "br2", "up")
    veth("mhd", "eth0", "mhrtr", "d0")
    addr("mhgk", "eth0", OUTSIDE_IP + "/24")
    addr("mhgk", "eth0", SECOND_IP + "/24")	# a 2nd outside IP, only a Home IP in one test
    addr("mhgk", "eth1", INSIDE_IP + "/24")
    addr("mhgk", "eth2", NET_B_IP + "/24")
    addr("mhrtr", "o0", OUTSIDE_GW + "/24")
    addr("mhrtr", "o0", SECOND_GW + "/24")
    addr("mhrtr", "br1", INSIDE_GW + "/24")
    addr("mhrtr", "f0", "10.98.3.1/24")
    addr("mhrtr", "br2", NET_B_GW + "/24")
    addr("mhrtr", "d0", "10.98.6.1/24")
    addr("mhb", "eth0", NET_B_EP_IP + "/24")
    addr("mhd", "eth0", NET_D_EP_IP + "/24")
    topology.in_ns("mhb", "ip", "route", "add", "default", "via", NET_B_GW)
    topology.in_ns("mhd", "ip", "route", "add", "default", "via", "10.98.6.1")
    addr("mhfar", "eth0", FAR_IP + "/24")
    addr("mhin", "eth0", INSIDE_EP_IP + "/24")
    topology.in_ns("mhfar", "ip", "route", "add", "default", "via", "10.98.3.1")
    topology.in_ns("mhin", "ip", "route", "add", "default", "via", INSIDE_GW)
    topology.in_ns("mhrtr", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    # anti-spoofing: only forward packets whose source belongs to the network they arrived from
    for dev, nets in (("o0", ("10.98.1.0/24", "10.98.4.0/24")), ("br1", ("10.98.2.0/24",)),
                      ("br2", ("10.98.5.0/24",)), ("d0", ("10.98.6.0/24",))):
        for net in nets:
            topology.in_ns("mhrtr", "iptables", "-A", "FORWARD", "-i", dev, "-s", net, "-j", "ACCEPT")
        topology.in_ns("mhrtr", "iptables", "-A", "FORWARD", "-i", dev, "-j", "DROP")
    yield
    for host in list(HOSTS) + list(GK_ADDRESSES):
        topology.remove_host(host)


def set_default_routes(*routes):
    """routes: (gateway, device, metric), replacing the gatekeeper's default routes"""
    topology.in_ns("mhgk", "ip", "route", "flush", "exact", "0.0.0.0/0", check=False)
    for gateway, device, metric in routes:
        topology.in_ns("mhgk", "ip", "route", "add", "default", "via", gateway, "dev", device, "metric", str(metric))


def set_hostname_ip(ip):
    """what the gatekeeper's hostname resolves to (the hosts file 'ip netns exec' mounts), None: not at all
    (unless nsswitch.conf has myhostname, then it resolves to the host's own IPs)"""
    name = socket.gethostname()
    topology.write_name_resolution("mhgk", ["%s\t%s %s" % (ip, name, name.split(".")[0])] if ip else None)


def ras_sources(capture_file, dst):
    """source IPs of the RAS (UDP port 1719) packets sent to dst"""
    return {src for src, _, d, dport, kind in pcap.packets(capture_file) if kind == "UDP" and d == dst and dport == 1719}


CHILD_CONFIG = {
    "Gatekeeper::Main": {"Name": "ChildGK", "Home": HOME},
    "Endpoint": {"Gatekeeper": FAR_IP, "Type": "Gateway", "H323ID": "mhchild", "Prefix": "2", "Discovery": "0"},
}

# name -> (Home, default routes, what the hostname resolves to, the IP the gatekeeper must use towards mhfar)
CHILD_CASES = {
    # the bug report: default route on the outside, the hostname resolves to the inside IP
    "default-outside-hostname-inside": (HOME, [(OUTSIDE_GW, "eth0", 0)], INSIDE_IP, OUTSIDE_IP),
    "default-inside-hostname-outside": (HOME, [(INSIDE_GW, "eth1", 0)], OUTSIDE_IP, INSIDE_IP),
    "default-inside-hostname-unresolvable": (HOME, [(INSIDE_GW, "eth1", 0)], None, INSIDE_IP),
    # two default routes, the one with the lower metric is used
    "two-defaults-outside-preferred": (HOME, [(INSIDE_GW, "eth1", 200), (OUTSIDE_GW, "eth0", 100)], INSIDE_IP,
                                       OUTSIDE_IP),
    # two Home IPs on the default route's interface: the one in the gateway's network
    "two-ips-on-default-interface": (HOME_SECOND_IP, [(SECOND_GW, "eth0", 0)], INSIDE_IP, SECOND_IP),
}


@pytest.mark.parametrize("case", list(CHILD_CASES))
def test_multihomed_child_registers_with_parent(multihomed_net, start_gk, workdir, case):
    """The multi-homed gatekeeper registers as a child with a parent on a network behind its default route: its
    RRQs carry the IP of the interface the default route uses (with two default routes: the one with the lower
    metric, with two IPs on the interface: the one in the gateway's network), whatever its hostname resolves to,
    so the router passes them and the child gets registered"""
    home, routes, hostname_ip, expected = CHILD_CASES[case]
    set_default_routes(*routes)
    set_hostname_ip(hostname_ip)
    parent = start_gk({"Gatekeeper::Main": {"Name": "ParentGK"}}, host="mhfar", name="parent")
    with pcap.capture_on(workdir, "mhgk", "any") as capture_file:
        start_gk(CHILD_CONFIG, {"Gatekeeper::Main": {"Home": home}}, host="mhgk", name="child")
        registered = parent.wait_registered("mhchild")
        time.sleep(1)	# let tcpdump write the last packets
    sources = ras_sources(capture_file, FAR_IP)
    wrong = sources - {expected}
    assert not wrong, "RAS to the parent sent from %s, expected %s" % (", ".join(sorted(wrong)), expected)
    assert expected in sources, "no RAS to the parent from %s: %s" % (expected, sources)
    assert registered, "the child didn't register with the parent"


def test_multihomed_neighbor_call(multihomed_net, start_gk, workdir):
    """alice on the inside network is registered with the multi-homed gatekeeper (on its inside IP) and calls bob,
    who is registered with a neighbor behind the default route (the bug report's setup, the hostname resolves to
    the inside IP): the LRQ to the neighbor comes from the outside IP, the call connects, and towards alice the
    gatekeeper only uses its inside IP"""
    set_default_routes((OUTSIDE_GW, "eth0", 0))
    set_hostname_ip(INSIDE_IP)
    far = start_gk({"Gatekeeper::Main": {"Name": "FarGK"}}, neighbor("MHGK", OUTSIDE_IP), host="mhfar", name="far")
    with pcap.capture_on(workdir, "mhgk", "any") as capture_file:
        mhgk = start_gk({"Gatekeeper::Main": {"Name": "MHGK", "Home": HOME}}, neighbor("FarGK", FAR_IP),
                        host="mhgk", name="mhgk")
        caller, callee = run_call(far, Endpoint(workdir, "mhin", "alice", gk="mhgk-in"), "bob",
                                  callee=Endpoint(workdir, "mhfar", "bob", gk="mhfar"))
    sources = ras_sources(capture_file, FAR_IP)
    assert INSIDE_IP not in sources, "RAS to the neighbor sent from the inside IP"
    assert far.trace_count("LRQ Received from " + OUTSIDE_IP) >= 1, "no LRQ from the outside IP reached the neighbor"
    check_call(caller, callee)
    # only the gatekeeper's own IPs (pcap.packets() misreads ICMP lines, they have no ports)
    to_alice = {src for src, _, dst, _, _ in pcap.packets(capture_file)
                if dst == INSIDE_EP_IP and src in GK_IPS}
    assert to_alice == {INSIDE_IP}, "the gatekeeper talked to alice from %s" % to_alice
    assert mhgk.number_of_calls() == 0


def test_multihomed_bind_overrides_default_route(multihomed_net, start_gk, workdir):
    """Bind= still decides the default IP, also when it isn't the IP on the default route's interface: the RRQs to
    the parent carry the Bind= IP (here the inside IP, so they leave on the outside interface and the router drops
    them; the admin asked for it)"""
    set_default_routes((OUTSIDE_GW, "eth0", 0))
    set_hostname_ip(OUTSIDE_IP)
    start_gk({"Gatekeeper::Main": {"Name": "ParentGK"}}, host="mhfar", name="parent")
    with pcap.capture_on(workdir, "mhgk", "any") as capture_file:
        start_gk(CHILD_CONFIG, {"Gatekeeper::Main": {"Bind": INSIDE_IP}}, host="mhgk", name="child")
        deadline = time.time() + 10
        while time.time() < deadline and not ras_sources(capture_file, FAR_IP):
            time.sleep(0.5)
        time.sleep(1)
    sources = ras_sources(capture_file, FAR_IP)
    assert sources == {INSIDE_IP}, "RAS to the parent sent from %s, expected only the Bind= IP" % sources


def test_multihomed_call_routes_without_config(multihomed_net, start_gk, workdir):
    """The gatekeeper has the IPs a (inside), b and c (outside), the default route goes over a gateway in net c and
    the OS has a route to net d over a gateway in net b; GnuGk has no Home=, Bind= or ExplicitRoutes= (and its
    hostname resolves to a). alice in net a calls endpoints in net a, net b, net d and on an unknown network:
    GnuGk talks to each callee (signaling and proxied media) only from the IP of the interface the OS routes to it,
    a, b, b (the route to net d) and c (the default route), and all calls connect"""
    set_default_routes((OUTSIDE_GW, "eth0", 0))
    topology.in_ns("mhgk", "ip", "route", "add", NET_D, "via", NET_B_GW, "dev", "eth2")
    set_hostname_ip(INSIDE_IP)
    # callee host -> (gatekeeper address it registers with, the IP GnuGk must use towards it)
    callees = {
        "mhin": ("mhgk-in", INSIDE_IP),
        "mhb": ("mhgk-b", NET_B_IP),
        "mhd": ("mhgk-b", NET_B_IP),	# over the route to net d
        "mhfar": ("mhgk", OUTSIDE_IP),	# over the default route
    }
    results = {}
    try:
        with pcap.capture_on(workdir, "mhgk", "any") as capture_file:
            gk = start_gk({"Gatekeeper::Main": {"Name": "MHGK", "Home": ""}}, host="mhgk", name="mhgk")	# empty: all IPs
            for host, (gk_address, _) in callees.items():
                callee = Endpoint(workdir, host, "bob-" + host, gk=gk_address)
                caller = Endpoint(workdir, "mhin", "alice", name="alice-to-" + host, gk="mhgk-in")
                results[host] = run_call(gk, caller, "bob-" + host, callee=callee, duration=2)
            time.sleep(1)	# let tcpdump write the last packets
    finally:
        topology.in_ns("mhgk", "ip", "route", "del", NET_D, check=False)
    packets = pcap.packets(capture_file)
    for host, (_, expected) in callees.items():
        callee_ip = topology.HOST_IPS[host]
        # only the gatekeeper's own IPs (pcap.packets() misreads ICMP lines, they have no ports)
        sources = {src for src, _, dst, _, _ in packets if dst == callee_ip and src in GK_IPS}
        assert sources == {expected}, "GnuGk talked to %s (%s) from %s, expected %s" % (host, callee_ip, sources, expected)
    for host, (caller, callee) in results.items():
        check_call(caller, callee)
    assert gk.number_of_calls() == 0
