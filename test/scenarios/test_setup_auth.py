"""SimplePasswordAuth on the Q.931 Setup: with [H235] FullQ931Checking=1 the Q.931 messages listed in the rule must
carry a valid H.235.1 token, with the default FullQ931Checking=0 GnuGk doesn't check tokens in Q.931 messages."""

import time

import pytest

from harness import topology
from harness.calls import run_call
from harness.endpoint import Endpoint

USERS = {"caller": "secretA", "callee": "secretB"}
ATTACKER = "pub3"
RAS = "required;RRQ,URQ,ARQ,BRQ,DRQ,"


def config(messages, full_checking="1"):
    """H.235.1 required in the RAS messages and the given Q.931 messages (H323Plus endpoints don't put a token into
    the CallProceeding, so a bare "required" would drop all calls)"""
    return {"Gatekeeper::Auth": {"SimplePasswordAuth": RAS + messages}, "H235": {"FullQ931Checking": full_checking}}


def signed(workdir, host, alias, **kwargs):
    """an endpoint that signs all RAS and Q.931 messages (except those in kwargs)"""
    return Endpoint(workdir, host, alias, password=USERS[alias], h2351=True, full_q931=True, **kwargs)


def test_all_signed(start_gk, workdir):
    """control: all messages have a valid token, the call connects"""
    gk = start_gk(config("Setup,Connect"), users=USERS)
    caller, callee = run_call(gk, signed(workdir, "pub1", "caller"), "callee", callee=signed(workdir, "pub2", "callee"))
    assert caller["connected"] and callee["connected"], caller["endReason"]


@pytest.mark.parametrize("fault", ["q931_unsigned", "q931_wrong_hash"])
def test_bad_connect(start_gk, workdir, fault):
    """control: the callee's Connect has no token or a wrong hash, GnuGk drops the call"""
    gk = start_gk(config("Setup,Connect"), users=USERS)
    caller, _ = run_call(gk, signed(workdir, "pub1", "caller"), "callee", callee_duration=12,
                         callee=signed(workdir, "pub2", "callee", **{fault: ["Connect"]}))
    assert caller["registered"] and not caller["connected"], caller


@pytest.mark.parametrize("fault", ["q931_unsigned", "q931_wrong_hash"])
def test_bad_setup(start_gk, workdir, fault):
    """the caller's Setup has no token or a wrong hash (everything else is signed): GnuGk must refuse the call"""
    gk = start_gk(config("Setup,Connect"), users=USERS)
    caller, callee = run_call(gk, signed(workdir, "pub1", "caller", **{fault: ["Setup"]}), "callee",
                              callee=signed(workdir, "pub2", "callee"), callee_duration=12)
    assert caller["registered"] and callee["registered"]
    assert not callee["callAttempted"], "the call with the bad Setup reached the callee, connected: %s" % caller["connected"]


@pytest.mark.parametrize("message", ["Setup", "SetupUnreg"])
def test_unregistered_setup_without_token(start_gk, workdir, message):
    """AcceptUnregisteredCalls=1, but SimplePasswordAuth is required for Setup / SetupUnreg: a host without
    registration and password must not get a call through"""
    gk = start_gk(config(message), {"RoutedMode": {"AcceptUnregisteredCalls": "1"}}, users=USERS)
    attacker, callee = run_call(gk, Endpoint(workdir, ATTACKER, "attacker", no_gk=True), "callee@" + topology.GK_IP,
                         callee=signed(workdir, "pub2", "callee"), callee_duration=12)
    assert callee["registered"]
    assert not callee["callAttempted"], "the unauthenticated call reached the callee, connected: %s" % attacker["connected"]


def test_stolen_admission(start_gk, workdir):
    """default AcceptUnregisteredCalls=0: the caller's (signed) ARQ was confirmed, a third host without registration
    and password that knows the call identifier sends the Setup first: GnuGk must not take it for the caller's"""
    gk = start_gk(config("Setup,Connect"), users=USERS)
    callee = signed(workdir, "pub2", "callee").start(duration=15)
    victim = signed(workdir, "pub1", "caller")
    # the attacker wins the race: the victim's own Setup doesn't get to the gatekeeper
    rule = ["OUTPUT", "-p", "tcp", "--dport", "1720", "-j", "DROP"]
    topology.in_ns("pub1", "iptables", "-A", *rule)
    try:
        assert gk.wait_registered("callee")
        victim.start(call="callee", duration=2)
        deadline = time.time() + 5
        while not gk.call_ids() and time.time() < deadline:
            time.sleep(0.1)
        (call_id,) = gk.call_ids()
        attacker = Endpoint(workdir, ATTACKER, "attacker", no_gk=True, call_id=call_id).start(
            call="callee@" + topology.GK_IP, duration=2)
        attacker.wait()
        callee_result = callee.wait()
    finally:
        topology.in_ns("pub1", "iptables", "-D", *rule)
        victim.kill()
        callee.kill()
    time.sleep(0.5)
    assert not callee_result["callAttempted"], "the attacker's call reached the callee, CDR: %s" % gk.cdrs()


@pytest.mark.parametrize("fault", ["q931_unsigned", "q931_wrong_hash"])
def test_not_checked_by_default(start_gk, workdir, fault):
    """FullQ931Checking=0: a Setup without token or with a wrong hash is accepted, also with Setup in the rule"""
    gk = start_gk(config("Setup,Connect", full_checking="0"), users=USERS)
    caller, callee = run_call(gk, signed(workdir, "pub1", "caller", **{fault: ["Setup"]}), "callee",
                              callee=signed(workdir, "pub2", "callee"))
    assert caller["connected"] and callee["connected"], caller["endReason"]


@pytest.mark.parametrize("message", ["Setup", "SetupUnreg"])
def test_unregistered_not_checked_by_default(start_gk, workdir, message):
    """FullQ931Checking=0 and AcceptUnregisteredCalls=1: a host without registration and password can call"""
    gk = start_gk(config(message, full_checking="0"), {"RoutedMode": {"AcceptUnregisteredCalls": "1"}}, users=USERS)
    caller, callee = run_call(gk, Endpoint(workdir, "pub1", "caller", no_gk=True), "callee@" + topology.GK_IP,
                              callee=signed(workdir, "pub2", "callee"), callee_duration=12)
    assert caller["connected"] and callee["connected"], caller["endReason"]


@pytest.mark.parametrize("fault", [None, "q931_unsigned", "q931_wrong_hash"])
def test_pregranted(start_gk, workdir, fault):
    """PregrantARQ=1: the Setup comes without ARQ, its token is checked with the password of the endpoint that is
    named in it"""
    gk = start_gk(config("Setup"), {"RoutedMode": {"PregrantARQ": "1"}}, users=USERS)
    bad = {fault: ["Setup"]} if fault else {}
    caller, callee = run_call(gk, signed(workdir, "pub1", "caller", **bad), "callee",
                              callee=signed(workdir, "pub2", "callee"), callee_duration=12)
    assert caller["registered"]
    with open(gk.trace_file, errors="replace") as f:
        assert "admissionRequest" not in f.read(), "not a pre-granted call"
    assert caller["connected"] == (fault is None), caller["endReason"]
    assert callee["callAttempted"] == (fault is None)


def test_failover_signed(start_gk, workdir):
    """ActivateFailover: the signed Setup is checked once, not again when the call goes to the next gateway"""
    users = {"caller": "secretA", "gw0": "secretB", "gw1": "secretC"}
    gk = start_gk(config("Setup"), {"RasSrv::GWPrefixes": {"gw0": "9:=1", "gw1": "9:=2"},
                                    "RoutedMode": {"ActivateFailover": "1"}}, users=users)
    gateways = [Endpoint(workdir, "pub2", name, password=users[name], h2351=True, full_q931=True, gateway=True,
                         reject=reject).start(duration=12) for name, reject in (("gw0", "denied"), ("gw1", None))]
    try:
        assert gk.wait_registered("gw0") and gk.wait_registered("gw1")
        caller, _ = run_call(gk, signed(workdir, "pub1", "caller"), "9123", duration=2)
        first, second = [gw.wait() for gw in gateways]
    finally:
        for gw in gateways:
            gw.kill()
    assert first["callAttempted"] and not first["connected"], first
    assert caller["connected"] and second["connected"], caller["endReason"]


def test_sufficient_rule_first(start_gk, workdir):
    """a sufficient FileIPAuth rule before SimplePasswordAuth accepts the unregistered caller by its IP, no token needed"""
    ip = topology.HOST_IPS["pub1"]
    gk = start_gk({"Gatekeeper::Auth": {"FileIPAuth": "sufficient;Setup", "SimplePasswordAuth": RAS + "Setup"},
                   "FileIPAuth": {ip: "allow", "any": "reject"}, "H235": {"FullQ931Checking": "1"},
                   "RoutedMode": {"AcceptUnregisteredCalls": "1"}}, users=USERS)
    caller, callee = run_call(gk, Endpoint(workdir, "pub1", "caller", no_gk=True), "callee@" + topology.GK_IP,
                              callee=signed(workdir, "pub2", "callee"), callee_duration=12)
    assert caller["connected"] and callee["connected"], caller["endReason"]
