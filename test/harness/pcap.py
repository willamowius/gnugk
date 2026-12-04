"""Read the gatekeeper host's pcap (see the capture fixture) with tcpdump."""

import contextlib
import os
import re
import subprocess
import time

from . import topology

LINE = re.compile(r"IP6? (\S+)\.(\d+) > (\S+)\.(\d+): (\S+)")


def packets(pcap):
    """[(src ip, src port, dst ip, dst port, 'UDP' or 'TCP'), ...]"""
    out = subprocess.run(["tcpdump", "-nn", "-r", pcap], capture_output=True, text=True).stdout
    result = []
    for line in out.splitlines():
        match = LINE.search(line)
        if match:
            src, sport, dst, dport, kind = match.groups()
            result.append((src, int(sport), dst, int(dport.rstrip(":")), "UDP" if kind.startswith("UDP") else "TCP"))
    return result


def ports_used(pcap, host_ip, proto, low, high):
    """ports in [low, high] on host_ip that saw traffic of protocol proto"""
    used = set()
    for src, sport, dst, dport, kind in packets(pcap):
        if kind != proto:
            continue
        if src == host_ip and low <= sport <= high:
            used.add(sport)
        if dst == host_ip and low <= dport <= high:
            used.add(dport)
    return used


def count(pcap, proto="UDP", src=None, dst=None, sport=None, dport=None):
    """number of packets of protocol proto, src/dst: ip or None for any, sport/dport: a function
    port -> bool or None for any"""
    n = 0
    for s_ip, s_port, d_ip, d_port, kind in packets(pcap):
        if kind == proto and src in (None, s_ip) and dst in (None, d_ip) \
                and (sport is None or sport(s_port)) and (dport is None or dport(d_port)):
            n += 1
    return n


def payload_bytes(pcap, proto="TCP", src=None, dst=None, sport=None, dport=None):
    """sum of the payload lengths of the packets count() would count"""
    n = 0
    out = subprocess.run(["tcpdump", "-nn", "-r", pcap], capture_output=True, text=True).stdout
    for line in out.splitlines():
        match = LINE.search(line)
        length = re.search(r"length (\d+)$", line)
        if not match or not length:
            continue
        s_ip, s_port, d_ip, d_port, kind = match.groups()
        s_port, d_port = int(s_port), int(d_port.rstrip(":"))
        kind = "UDP" if kind.startswith("UDP") else "TCP"
        if kind == proto and src in (None, s_ip) and dst in (None, d_ip) \
                and (sport is None or sport(s_port)) and (dport is None or dport(d_port)):
            n += int(length.group(1))
    return n


@contextlib.contextmanager
def capture_on(workdir, host, interface="eth0"):
    """pcap of what another host sees (the capture fixture only covers the gatekeeper host), written to
    <workdir>/<host>.pcap; yields its path"""
    path = os.path.join(workdir, "%s.pcap" % host)
    with open(os.path.join(workdir, "tcpdump-%s.log" % host), "w") as log:
        proc = subprocess.Popen(["ip", "netns", "exec", topology.ns(host),
                                 "tcpdump", "-Z", "root", "-i", interface, "-U", "-w", path],
                                stdout=subprocess.DEVNULL, stderr=log)
    time.sleep(0.5)	# let tcpdump open the interface
    if proc.poll() is not None or not os.path.exists(path):
        proc.kill()
        proc.wait()
        raise RuntimeError("tcpdump didn't start on %s, see tcpdump-%s.log" % (host, host))
    try:
        yield path
    finally:
        proc.terminate()
        proc.wait()
