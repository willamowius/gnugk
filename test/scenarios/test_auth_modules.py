"""Authentication / authorization modules without passwords: FileIPAuth, AliasAuth, PrefixAuth."""

import pytest

from harness import topology
from harness.calls import run_call
from harness.endpoint import Endpoint, spoof_ras

PUB1 = topology.HOST_IPS["pub1"]
PUB2 = topology.HOST_IPS["pub2"]


def call_result(gk, workdir, caller_host, caller_alias, callee_host, callee_alias, dialed):
    caller, callee = run_call(gk, Endpoint(workdir, caller_host, caller_alias), dialed,
                              callee=Endpoint(workdir, callee_host, callee_alias), callee_duration=12)
    return caller, callee


def test_file_ip_auth(start_gk, workdir):
    """FileIPAuth: registration by IP, and the prefixes an IP may call"""
    # the network entry lets the callee (PUB2) register
    gk = start_gk({
        "Gatekeeper::Auth": {"FileIPAuth": "required;RRQ,ARQ"},
        "FileIPAuth": {PUB1: "allow;20", "10.99.0.0/28": "allow", "any": "reject"},
    })
    # allowed prefix
    caller, callee = call_result(gk, workdir, "pub1", "caller", "pub2", "callee,2002", "2002")
    assert caller["registered"] and caller["connected"], caller
    # prefix not in the caller's list
    caller, _ = call_result(gk, workdir, "pub1", "caller", "pub2", "callee,2002", "callee")
    assert caller["registered"] and not caller["connected"], caller
    assert [e for e in gk.ras_events("ARJ") if e[5] == "securityDenial"], gk.ras_events("ARJ")
    # rejected IP (priv1 is hidden behind its NAT router 10.99.0.21, outside 10.99.0.0/28, so 'any' applies)
    result = Endpoint(workdir, "priv1", "mallory").start(duration=1, timeout=5).wait()
    assert not result["registered"] and result["registrationRejected"]


def test_file_ip_auth_prefix_entry_allows_rrq(start_gk, workdir):
    """manual example #1: IP=allow;prefixes with any=reject still lets that IP register and unregister,
    the prefixes are only checked on ARQ and Setup"""
    gk = start_gk({
        "Gatekeeper::Auth": {"FileIPAuth": "required;GRQ,RRQ,URQ,ARQ"},
        "FileIPAuth": {PUB1: "allow;20", "any": "reject"},
    })
    result = Endpoint(workdir, "pub1", "caller").start(duration=1, timeout=5).wait()
    assert result["registered"], "the endpoint can't register"
    assert result["unregistered"], "the endpoint can't unregister"


def test_file_ip_auth_prefix_entry_call_by_ip(start_gk, workdir):
    """an endpoint limited to some prefixes can't get around them by calling an IP (ARQ without number)"""
    gk = start_gk({
        "Gatekeeper::Auth": {"FileIPAuth": "required;RRQ,ARQ"},
        "FileIPAuth": {PUB1: "allow;20", "any": "reject"},
        "RoutingPolicy": {"default": "explicit,internal"},
    })
    caller, _ = run_call(gk, Endpoint(workdir, "pub1", "caller"), PUB2,
                         callee=Endpoint(workdir, "pub2", "callee", no_gk=True), callee_duration=12)
    assert caller["registered"] and not caller["connected"], caller
    assert [e for e in gk.ras_events("ARJ") if e[5] == "securityDenial"], gk.ras_events("ARJ")


def test_alias_auth(start_gk, workdir):
    """AliasAuth: an alias may only register from its configured signaling address"""
    alice = Endpoint(workdir, "pub1", "alice")
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"alice": "sigip:%s:%d" % (PUB1, alice.listen_port)},
    })
    assert alice.start(duration=1).wait()["registered"]
    wrong_ip = Endpoint(workdir, "pub2", "alice", name="alice-pub2").start(duration=1, timeout=5).wait()
    assert not wrong_ip["registered"] and wrong_ip["registrationRejected"]
    unlisted = Endpoint(workdir, "pub1", "bob").start(duration=1, timeout=5).wait()
    assert not unlisted["registered"], "alias without rule registered"


# pub1 and pub2 as they appear in the printed signal address the sigaddr regex is matched against
PUB1_HEX, PUB2_HEX = "0a 63 00 0b", "0a 63 00 0c"
# in the rules {port} is the endpoint's signaling port, {other} another one
RRQ_AUTH_RULES = [
    # (id, rule for alice, host, endpoint listens on 1720 (else on its own port), registers)
    ("sigip-port", "sigip:%s:{port}" % PUB1, "pub1", False, True),
    ("sigip-wrong-port", "sigip:%s:{other}" % PUB1, "pub1", False, False),
    ("sigip-default-port", "sigip:%s" % PUB1, "pub1", True, True),	# no port in the rule means 1720
    ("sigip-not-default-port", "sigip:%s" % PUB1, "pub1", False, False),
    ("sigip-wrong-ip", "sigip:%s:{port}" % PUB1, "pub2", False, False),
    ("sigaddr", "sigaddr:.*ip = .* %s .*port = {port}.*" % PUB1_HEX, "pub1", False, True),
    ("sigaddr-wrong-ip", "sigaddr:.*ip = .* %s .*port = {port}.*" % PUB1_HEX, "pub2", False, False),
    ("sigaddr-network", "sigaddr:.*ip = .* 0a 63 00 .*port = {port}.*", "pub2", False, True),
    ("sigaddr-wrong-port", "sigaddr:.*ip = .* %s .*port = {other}.*" % PUB1_HEX, "pub1", False, False),
    ("allow", "allow", "pub2", False, True),
    ("deny", "deny", "pub1", False, False),
]


def rrq_rule(rule, endpoint):
    return rule.format(port=endpoint.listen_port, other=endpoint.listen_port + 100)


@pytest.mark.parametrize("rule,host,on_1720,registers", [
    pytest.param(*r[1:5], id=r[0]) for r in RRQ_AUTH_RULES])
def test_rrq_auth_rules(start_gk, workdir, rule, host, on_1720, registers):
    """[RasSrv::RRQAuth] rule types: sigip with and without port, sigaddr regular expressions, allow, deny"""
    alice = Endpoint(workdir, host, "alice", listen_port=1720 if on_1720 else None)
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"alice": rrq_rule(rule, alice)},
    })
    result = alice.start(duration=1, timeout=5).wait()
    assert result["registered"] == registers, result
    if not registers:
        assert gk.rejected_registration("alice") == "securityDenial", gk.ras_events("RRJ")


@pytest.mark.parametrize("aliases,host,registers", [
    ("6019901", "pub1", True),
    ("6019901", "pub2", False),
    ("gw1,6019901", "pub1", True),	# gw1 has no rule, the number's rule applies
    ("gw1,6019901", "pub2", False),
], ids=["number-ok", "number-wrong-ip", "name-and-number-ok", "name-and-number-wrong-ip"])
def test_rrq_auth_e164_sigip(start_gk, workdir, aliases, host, registers):
    """the most common setup: E.164 numbers with sigip rules, eg. 6019901=sigip:<ip>:1720"""
    endpoint = Endpoint(workdir, host, aliases)
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"6019901": "sigip:%s:%d" % (PUB1, endpoint.listen_port),
                            "6019902": "sigip:%s:%d" % (PUB2, endpoint.listen_port)},
    })
    result = endpoint.start(duration=1, timeout=5).wait()
    assert result["registered"] == registers, result
    if not registers:
        assert gk.rejected_registration(aliases.split(",")[0]) == "securityDenial", gk.ras_events("RRJ")


@pytest.mark.parametrize("rule,registers", [
    ("sigip:%s:{port}&sigaddr:.*port = {other}.*" % PUB1, False),	# the IP matches, the port doesn't
    ("sigip:%s:{port}&sigaddr:.*port = {port}.*" % PUB1, True),
    ("sigip:%s:{port}&deny" % PUB1, False),
    ("sigip:%s:{port}|sigip:%s:{port}" % (PUB2, PUB1), True),	# '|' separates alternatives
    ("sigip:%s:{port}|sigip:%s:{port}&sigaddr:.*port = {other}.*" % (PUB2, PUB1), False),
], ids=["and-one-fails", "and-all-apply", "and-deny", "or", "or-and-fails"])
def test_rrq_auth_conditions(start_gk, workdir, rule, registers):
    """conditions separated by '&' must all apply (manual), '|' separates alternatives"""
    alice = Endpoint(workdir, "pub1", "alice")
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"alice": rrq_rule(rule, alice)},
    })
    result = alice.start(duration=1, timeout=5).wait()
    assert result["registered"] == registers, result


@pytest.mark.parametrize("sigaddr,nat,registers", [
    ([PUB2], 0, False),
    ([PUB2, PUB1], 0, False),
    ([PUB1, PUB2], 0, False),
    ([PUB2, PUB1], 1, False),
], ids=["own", "own-first", "own-last", "own-first-nat"])
@pytest.mark.parametrize("rule", ["sigip:%s:1720" % PUB1, "sigaddr:.*ip = .* %s .*" % PUB1_HEX], ids=["sigip", "sigaddr"])
def test_rrq_auth_address_list(start_gk, workdir, rule, sigaddr, nat, registers):
    """a host can't use another host's alias by adding that host's address to its callSignalAddress list"""
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RoutedMode": {"SupportNATedEndpoints": str(nat)},
        "RasSrv::RRQAuth": {"alice": rule},
    })
    result = spoof_ras(workdir, "pub2", "RRQ", alias="alice", sigaddr=[ip + ":1720" for ip in sigaddr])
    assert (result["reply"] == "registrationConfirm") == registers, result
    assert ("alice" in gk.registrations()) == registers


def test_rrq_auth_multihomed(start_gk, workdir):
    """an endpoint with several signaling addresses registers, the rule has to name the one it sends the RRQ from"""
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RoutedMode": {"SupportNATedEndpoints": "0"},
        "RasSrv::RRQAuth": {"alice": "sigip:%s:1720" % PUB2},
    })
    result = spoof_ras(workdir, "pub2", "RRQ", alias="alice", sigaddr=["192.0.2.7:1720", PUB2 + ":1720"])
    assert result["reply"] == "registrationConfirm", result
    assert "alice" in gk.registrations()


def test_rrq_auth_additive_address_list(start_gk, workdir):
    """the same for aliases added with a lightweight RRQ"""
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RoutedMode": {"SupportNATedEndpoints": "0"},
        "RasSrv::RRQAuth": {"alice": "sigip:%s:1720" % PUB1, "bob": "allow", "bob2": "sigip:%s:1720" % PUB2},
    })
    assert spoof_ras(workdir, "pub2", "RRQ", alias="bob")["reply"] == "registrationConfirm"
    epid = gk.ras_events("RCF")[-1][4]
    both = [PUB2 + ":1720", PUB1 + ":1720"]
    result = spoof_ras(workdir, "pub2", "RRQ", epid=epid, alias="alice", sigaddr=both, name="add-alice")
    assert result["reply"] == "registrationReject" and result["rejectReason"] == "securityDenial", result
    result = spoof_ras(workdir, "pub2", "RRQ", epid=epid, alias="bob2", sigaddr=both, name="add-bob2")
    assert result["reply"] == "registrationConfirm", result
    assert "alice" not in gk.registrations() and "bob2" in gk.registrations()


def test_rrq_auth_alias_order_and_default(start_gk, workdir):
    """the first alias that has a rule decides, aliases without a rule use the 'default' rule"""
    # IP only rules (sigaddr without port), the endpoints all have their own ports
    gk = start_gk({
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"alice": "sigaddr:.*ip = .* %s .*" % PUB1_HEX, "default": "sigaddr:.*ip = .* %s .*" % PUB2_HEX},
    })
    # bob has no rule, alice's rule applies
    assert Endpoint(workdir, "pub1", "bob,alice").start(duration=1, timeout=5).wait()["registered"]
    assert not Endpoint(workdir, "pub2", "bob,alice", name="bob-alice-pub2").start(duration=1, timeout=5).wait()["registered"]
    # no alias has a rule: the default rule
    assert Endpoint(workdir, "pub2", "carol").start(duration=1, timeout=5).wait()["registered"]
    assert not Endpoint(workdir, "pub1", "dave").start(duration=1, timeout=5).wait()["registered"]


def test_prefix_auth(start_gk, workdir):
    """PrefixAuth: who may call which prefix, by IP"""
    gk = start_gk({
        "Gatekeeper::Auth": {"PrefixAuth": "required;ARQ"},
        "PrefixAuth": {"20": "allow ipv4:%s/32|deny ipv4:0/0" % PUB1, "ALL": "deny ipv4:0/0"},
    })
    caller, callee = call_result(gk, workdir, "pub1", "caller,1001", "pub2", "callee,2002", "2002")
    assert caller["connected"] and callee["connected"], caller
    caller, _ = call_result(gk, workdir, "pub2", "callee,2002", "pub1", "caller,1001", "1001")
    assert caller["registered"] and not caller["connected"], caller
    assert [e for e in gk.ras_events("ARJ") if e[5] == "securityDenial"], gk.ras_events("ARJ")


CASE_PARAMS = [("1", False), ("0", True)]
CASE_IDS = ["case-sensitive", "case-insensitive"]
CONFIG_KEY_CASE = ("the rule is looked up as a config key and PTLib's config keys ignore case (PXConfigValue is a "
                   "PCaselessString), so the rule for 'alice' also applies to 'Alice' with CompareAliasCase=1")


def case_params(sensitive_bug=None, insensitive_bug=None):
    """CASE_PARAMS, with strict xfails for the known bugs"""
    return [pytest.param("1", False, id="case-sensitive",
                         marks=[pytest.mark.xfail(strict=True, reason=sensitive_bug)] if sensitive_bug else []),
            pytest.param("0", True, id="case-insensitive",
                         marks=[pytest.mark.xfail(strict=True, reason=insensitive_bug)] if insensitive_bug else [])]


@pytest.mark.parametrize("compare_case,matches", case_params(sensitive_bug=CONFIG_KEY_CASE))
def test_rrq_auth_alias_case(start_gk, workdir, compare_case, matches):
    """[RasSrv::RRQAuth] alice=...: the rule only applies to an endpoint 'Alice' with CompareAliasCase=0 (without a
    rule the required AliasAuth rejects it)"""
    endpoint = Endpoint(workdir, "pub1", "Alice")
    gk = start_gk({
        "Gatekeeper::Main": {"CompareAliasCase": compare_case},
        "Gatekeeper::Auth": {"AliasAuth": "required;RRQ"},
        "RasSrv::RRQAuth": {"alice": "sigip:%s:%d" % (PUB1, endpoint.listen_port)},
    })
    assert endpoint.start(duration=1, timeout=5).wait()["registered"] == matches


@pytest.mark.parametrize("aliases,registers", [
    ("alice,SecretA", True),
    ("alice,wrong", False),
    ("alice", False),
    ("bob,SecretA", False),
], ids=["right-secret", "wrong-secret", "no-secret", "no-rule"])
def test_two_alias_auth(start_gk, workdir, aliases, registers):
    """TwoAliasAuth: an endpoint registers only with the 'secret' second alias configured for its alias"""
    gk = start_gk({
        "Gatekeeper::Auth": {"TwoAliasAuth": "required;RRQ"},
        "TwoAliasAuth": {"alice": "SecretA"},
    })
    result = Endpoint(workdir, "pub1", aliases).start(duration=1, timeout=5).wait()
    assert result["registered"] == registers, result


@pytest.mark.parametrize("compare_case,aliases,registers", [
    pytest.param("1", "Alice,SecretA", False, id="case-sensitive-alias-case",
                 marks=pytest.mark.xfail(strict=True, reason=CONFIG_KEY_CASE)),
    pytest.param("0", "Alice,SecretA", True, id="case-insensitive-alias-case"),
    pytest.param("1", "alice,secreta", False, id="case-sensitive-secret-case"),
    pytest.param("0", "alice,secreta", True, id="case-insensitive-secret-case",
                 marks=pytest.mark.xfail(strict=True, reason="TwoAliasAuth::doCheck() compares the secret alias with "
                                                             "== (case-sensitive), also with CompareAliasCase=0")),
])
def test_two_alias_auth_case(start_gk, workdir, aliases, compare_case, registers):
    """TwoAliasAuth alice=SecretA: the alias and the secret alias only match in another case with CompareAliasCase=0"""
    gk = start_gk({
        "Gatekeeper::Main": {"CompareAliasCase": compare_case},
        "Gatekeeper::Auth": {"TwoAliasAuth": "required;RRQ"},
        "TwoAliasAuth": {"alice": "SecretA"},
    })
    result = Endpoint(workdir, "pub1", aliases).start(duration=1, timeout=5).wait()
    assert result["registered"] == registers, result


def prefix_auth_call(start_gk, workdir, caller_alias, compare_case="1"):
    gk = start_gk({
        "Gatekeeper::Main": {"CompareAliasCase": compare_case},
        "Gatekeeper::Auth": {"PrefixAuth": "required;ARQ"},
        "PrefixAuth": {"20": "deny alias:^caller:|allow ipv4:0/0", "ALL": "allow ipv4:0/0"},
    })
    caller, _ = run_call(gk, Endpoint(workdir, "pub1", caller_alias), "2002",
                         callee=Endpoint(workdir, "pub2", "callee,2002"), callee_duration=12)
    return gk, caller


def test_prefix_auth_alias_rule(start_gk, workdir):
    """PrefixAuth 20=deny alias:^caller: (aliases are matched as "alias:type"): 'caller' may not call 2002"""
    gk, caller = prefix_auth_call(start_gk, workdir, "caller")
    assert caller["registered"] and not caller["connected"], caller
    assert [e for e in gk.ras_events("ARJ") if e[5] == "securityDenial"], gk.ras_events("ARJ")


@pytest.mark.parametrize("compare_case,denied", case_params(
    sensitive_bug="AliasAuthRule::Match() uses FindRegEx() with PTLib's default PRegularExpression::IgnoreCase, "
                  "so alias rules ignore case also with CompareAliasCase=1"))
def test_prefix_auth_alias_case(start_gk, workdir, compare_case, denied):
    """PrefixAuth 20=deny alias:^caller: (aliases are matched as "alias:type"): the rule only applies to 'Caller' with CompareAliasCase=0"""
    gk, caller = prefix_auth_call(start_gk, workdir, "Caller", compare_case)
    assert caller["connected"] != denied, caller
