"""Run gktestep (test/endpoint) inside a host namespace."""

import itertools
import json
import os
import signal
import subprocess

from . import topology
from .paths import ENDPOINT

# every endpoint gets its own signaling port (RAS: the next one) and RTP range, away from 1718-1721 and the
# ports GnuGk uses (Q.931 30000-30999, H.245 31000-31999, RTP 40000-42999, status 7000, H.460.19 mux 3000-3001)
_endpoint_numbers = itertools.count()
SIGNAL_PORT_BASE, SIGNAL_PORT_SLOTS = 10000, 2000	# 10000-13999
RTP_PORT_BASE, RTP_PORT_SLOTS, RTP_PORTS = 14000, 150, 100	# 14000-28999


class Endpoint:
    def __init__(self, workdir, host, alias, password=None, h46018=False, faststart=True, h2351=False, full_q931=False,
                 md5_unsigned=None, reject=None, hangup_after=None, tunneling=True, name=None, no_gk=False,
                 answer_delay=None, listen_port=None, bandwidth=None, brq=None, add_aliases=None,
                 gateway=False, ipv6=False, gk="gk", h46019m=False, t120=False, h245_address=None,
                 t120_address=None, t120_ack=False, t120_connect=False, t120_encrypted=False, h46017=False, h46026=False, h235_media=False, user_input=None, user_input_mode=None, pause_after=None,
                 q931_unsigned=None, q931_wrong_hash=None, call_id=None, nat_instruct=None,
                 answer_own_call=None, answer_2nd_connection=False, tls=None):
        """password: register with MD5 tokens, or H.235.1 tokens with h2351 (also in the call Setup,
        or in all Q.931 messages with full_q931). md5_unsigned: RAS messages to send without MD5 token,
        eg. ["URQ", "DRQ"]. reject: refuse incoming calls, "busy" or "denied".
        hangup_after: callee hangs up an answered call after this many seconds.
        tunneling: False to use a separate H.245 channel.
        name: for the result files (default: the first alias), when several endpoints use the same alias.
        no_gk: don't register, call the address given as call target directly.
        answer_delay: callee rings this many seconds before answering.
        listen_port: signaling port (the RAS port is the next one), default: one of its own; 1720 for an
        endpoint that is called by IP (H323Plus sends "ip:port" as an H.323-ID, so callers can't name a port).
        bandwidth: to ask for in ARQs, brq: caller sends a BRQ for this bandwidth (units of 100 bit/s).
        add_aliases: aliases to add with an additive registration (in the next keep-alive RRQ).
        gateway: register as gateway (prefixes come from the GnuGk config, eg. [RasSrv::GWPrefixes]).
        ipv6: use the host's and the gatekeeper's IPv6 addresses.
        gk: the host of the gatekeeper to register with
        h46019m: with h46018, use H.460.19 RTP multiplexing
        t120: offer T.120 in the capability set and open a T.120 channel once the call is up
        h245_address: callee: announce this H.245 address ("ip:port") in the CallProceeding
        t120_ack: accept a T.120 channel we receive with our own OLCAck (instead of rejecting it)
        t120_encrypted: open our T.120 channel as encrypted channel (dataType h235Media)
        t120_address: the separate stack address ("ip:port") in our T.120 OLC or OLCAck
        t120_connect: connect to the separate stack address in a T.120 OLC we receive or in the OLCAck for our
        T.120 channel, send "version", report t120Connected and the answer as t120Reply
        h46017: register and signal over one TCP connection to the gatekeeper (H.460.17)
        h46026: with h46017, send the media over that TCP connection too (H.460.26)
        h235_media: offer H.235.6 media encryption
        user_input: send this text as user input 1 second into the call, user_input_mode: "string" (H.245
        alphanumeric, default), "tone" (H.245 signal) or "q931" (keypad IE)
        pause_after: send an empty capability set this many seconds into the call, the full one 2 seconds later
        q931_unsigned, q931_wrong_hash: with h2351, Q.931 messages (["Setup", "Connect"]) to send without token or
        signed with a wrong password
        call_id: caller: use this call identifier (32 hex digits) in the Setup
        nat_instruct: caller: put a H.460.24 descriptor with this NATInstruct into the Setup (7: Annex A)
        answer_own_call: hostile caller: send this message ("CallProceeding", "Alerting" or "Connect") for our own
        call when the callee rings, answer_2nd_connection: first pick up our own call with a H.460.18 Facility on a
        2nd connection and send the message there
        tls: (version, certificates) to accept calls over TLS on port 1300 and to offer TLS to the gatekeeper
        (H.460.22), with h46017 to connect to the gatekeeper's TLS port; version: "1.1", "1.2" or "1.3" (only that
        one is offered and accepted), certificates from harness.tls.make_certificates()
        """
        self.workdir = workdir
        self.host = host
        self.alias = alias
        self.password = password
        self.h46018 = h46018
        self.faststart = faststart
        self.h2351 = h2351
        self.full_q931 = full_q931
        self.md5_unsigned = md5_unsigned or []
        self.reject = reject
        self.hangup_after = hangup_after
        self.tunneling = tunneling
        self.answer_delay = answer_delay
        self.bandwidth = bandwidth
        self.brq = brq
        self.add_aliases = add_aliases
        self.gateway = gateway
        self.ipv6 = ipv6
        self.gk = gk
        self.h46019m = h46019m
        self.t120 = t120
        self.h245_address = h245_address
        self.t120_address = t120_address
        self.t120_ack = t120_ack
        self.t120_connect = t120_connect
        self.t120_encrypted = t120_encrypted
        self.h46017 = h46017
        self.h46026 = h46026
        self.h235_media = h235_media
        self.user_input = user_input
        self.user_input_mode = user_input_mode
        self.pause_after = pause_after
        self.q931_unsigned = q931_unsigned
        self.q931_wrong_hash = q931_wrong_hash
        self.call_id = call_id
        self.nat_instruct = nat_instruct
        self.answer_own_call = answer_own_call
        self.answer_2nd_connection = answer_2nd_connection
        self.tls = tls
        number = next(_endpoint_numbers)
        self.listen_port = listen_port or SIGNAL_PORT_BASE + 2 * (number % SIGNAL_PORT_SLOTS)
        self.ras_port = 1719 if listen_port == 1720 else self.listen_port + 1
        self.rtp_ports = RTP_PORT_BASE + RTP_PORTS * (number % RTP_PORT_SLOTS)
        name = name or alias.split(",")[0]
        self.result_file = os.path.join(workdir, "ep-%s.json" % name)
        self.trace_file = os.path.join(workdir, "ep-%s.trace" % name)
        self.stdout_file = os.path.join(workdir, "ep-%s.stdout" % name)
        self.proc = None
        self.no_gk = no_gk

    def start(self, call=None, duration=5, timeout=10, calls=1):
        """Register and either call the given alias or wait duration seconds for a call."""
        if os.path.exists(self.result_file):
            os.remove(self.result_file)
        if self.ipv6:
            addr, gk_addr = "[%s]" % topology.HOST_IPS6[self.host], "[%s]" % topology.GK_IP6
        else:
            addr, gk_addr = topology.HOST_IPS[self.host], topology.HOST_IPS[self.gk]
        args = ["ip", "netns", "exec", topology.ns(self.host), ENDPOINT,
                "--alias", self.alias,
                "--listen", "%s:%d" % (addr, self.listen_port), "--result", self.result_file,
                "--duration", str(duration), "--timeout", str(timeout),
                "--trace", os.environ.get("GKTEST_EP_TRACE", "5"), "--log", self.trace_file]
        args += ["--no-gk"] if self.no_gk else ["--gk", gk_addr]
        args += ["--ras-port", str(self.ras_port),
                 "--rtp-ports", "%d-%d" % (self.rtp_ports, self.rtp_ports + RTP_PORTS - 1)]
        if self.password is not None:
            args += ["--password", self.password]
        if self.h46018:
            args.append("--h46018")
        if self.h46019m:
            args.append("--h46019m")
        if self.t120:
            args.append("--t120")
        if self.h245_address:
            args += ["--h245-address", self.h245_address]
        if self.t120_address:
            args += ["--t120-address", self.t120_address]
        if self.t120_ack:
            args.append("--t120-ack")
        if self.t120_connect:
            args.append("--t120-connect")
        if self.t120_encrypted:
            args.append("--t120-encrypted")
        if self.h46017:
            args.append("--h46017")
        if self.h46026:
            args.append("--h46026")
        if self.h235_media:
            args.append("--h235-media")
        if self.user_input is not None:
            args += ["--user-input", self.user_input]
        if self.user_input_mode:
            args += ["--user-input-mode", self.user_input_mode]
        if self.pause_after is not None:
            args += ["--pause-after", str(self.pause_after)]
        if not self.faststart:
            args.append("--no-faststart")
        if self.h2351:
            args.append("--h2351")
        if self.full_q931:
            args.append("--full-q931")
        if self.gateway:
            args.append("--gateway")
        if self.add_aliases:
            args += ["--add-alias", ",".join(self.add_aliases)]
        if self.bandwidth is not None:
            args += ["--bandwidth", str(self.bandwidth)]
        if self.brq is not None:
            args += ["--brq", str(self.brq)]
        if self.answer_delay is not None:
            args += ["--answer-delay", str(self.answer_delay)]
        if not self.tunneling:
            args.append("--no-tunneling")
        if self.hangup_after is not None:
            args += ["--hangup-after", str(self.hangup_after)]
        if self.reject:
            args += ["--reject", self.reject]
        if self.md5_unsigned:
            args += ["--md5-unsigned", ",".join(self.md5_unsigned)]
        if self.q931_unsigned:
            args += ["--q931-unsigned", ",".join(self.q931_unsigned)]
        if self.q931_wrong_hash:
            args += ["--q931-wrong-hash", ",".join(self.q931_wrong_hash)]
        if self.call_id:
            args += ["--call-id", self.call_id]
        if self.nat_instruct is not None:
            args += ["--nat-instruct", str(self.nat_instruct)]
        if self.answer_own_call:
            args += ["--answer-own-call", self.answer_own_call]
        if self.answer_2nd_connection:
            args.append("--answer-2nd-connection")
        if self.tls:
            version, certs = self.tls
            args += ["--tls-version", version, "--tls-ca", certs.ca, "--tls-cert", certs.cert, "--tls-key", certs.key]
        if call:
            args += ["--call", call]
        if calls != 1:
            args += ["--calls", str(calls)]
        if os.environ.get("GKTEST_GDB") and self.alias.startswith(os.environ["GKTEST_GDB"]):
            args = args[:4] + ["gdb", "-batch", "-ex", "run", "-ex", "bt", "-ex", "info threads", "--args"] + args[4:]
        self._stdout = open(self.stdout_file, "w")
        self.proc = subprocess.Popen(args, stdout=self._stdout, stderr=subprocess.STDOUT)
        return self

    def wait(self, timeout=60):
        """Wait for the endpoint to finish and return its JSON result."""
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        finally:
            self._stdout.close()
        if not os.path.exists(self.result_file):
            raise RuntimeError("%s wrote no result (exit code %d), see %s"
                               % (self.alias, self.proc.returncode, self.stdout_file))
        with open(self.result_file) as f:
            return json.load(f)

    def pause(self):
        """freeze the endpoint (SIGSTOP), it stops sending anything"""
        self.proc.send_signal(signal.SIGSTOP)

    def resume(self):
        self.proc.send_signal(signal.SIGCONT)

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


def spoof_ras(workdir, host, kind, epid="", callid=None, confid=None, alias=None, name=None, gk="gk", count=None,
              dump=None, seq=None, nonstd=None, target=None, sigaddr=None, rasaddr=None, assignedgk=None):
    """send one RAS message (kind: URQ, DRQ, BRQ, ARQ, GRQ, RRQ or IRR) with the endpoint identifier epid from host to the
    gatekeeper and return gktestep's result: {"sent": kind, "reply": the reply's name or "none", "rejectReason": ...,
    "assignedGK": ..., "alternateGKs": [...]}, the last two from a GCF or RCF ("ip$<ip>:<port>").
    callid, confid: 32 hex digits naming a call (DRQ, BRQ). alias: the alias to unregister (URQ), to call (ARQ) or to
    register (RRQ, with count aliases). dump: a file to also write the encoded message to.
    kind LCF: answer LRQs the gatekeeper sent to a neighbor, one LCF for alias per sequence number in seq ("n-m",
    default "1-200"), pointing the call to target ("ip:port"), with nonstd: "neighbor:<id>" (GnuGk's neighbor ID),
    "cisco" (Cisco's H.221 code) or "none".
    sigaddr: list of "ip:port" to send as callSignalAddress of an RRQ, rasaddr: "ip:port" to send as its rasAddress
    (default: the address it is sent from). An RRQ with epid is a lightweight RRQ that adds alias to that endpoint.
    assignedgk: "ip:port" to send as assignedGatekeeper of an RRQ."""
    result_file = os.path.join(workdir, "spoof-%s.json" % (name or kind.lower()))
    port = SIGNAL_PORT_BASE + 2 * (next(_endpoint_numbers) % SIGNAL_PORT_SLOTS)
    args = ["ip", "netns", "exec", topology.ns(host), ENDPOINT, "--spoof", kind, "--spoof-epid", epid,
            "--gk", topology.HOST_IPS[gk], "--listen", "%s:%d" % (topology.HOST_IPS[host], port),
            "--ras-port", str(port + 1), "--result", result_file,
            "--trace", "4", "--log", result_file.replace(".json", ".trace")]
    if callid:
        args += ["--spoof-callid", callid]
    if confid:
        args += ["--spoof-confid", confid]
    if alias:
        args += ["--alias", alias]
    if count:
        args += ["--spoof-count", str(count)]
    if dump:
        args += ["--spoof-dump", dump]
    if seq:
        args += ["--spoof-seq", seq]
    if nonstd:
        args += ["--spoof-nonstd", nonstd]
    if target:
        args += ["--spoof-target", target]
    if sigaddr:
        args += ["--spoof-sigaddr", ",".join(sigaddr)]
    if rasaddr:
        args += ["--spoof-rasaddr", rasaddr]
    if assignedgk:
        args += ["--spoof-assignedgk", assignedgk]
    done = subprocess.run(args, capture_output=True, text=True, timeout=20)
    if not os.path.exists(result_file):
        raise RuntimeError("gktestep --spoof wrote no result: %s%s" % (done.stdout, done.stderr))
    with open(result_file) as f:
        return json.load(f)
