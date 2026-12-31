"""Call signaling over TLS: TLS 1.2 and 1.3 with the default config, TLS 1.1 only with a relaxed CipherList.

The caller opens a TLS connection to GnuGk (H.460.17), GnuGk opens one to the callee ([EP::callee] UseTLS=1), so GnuGk
is the TLS server on one leg and the TLS client on the other."""

import re

import pytest

from harness import tls, topology
from harness.calls import run_call
from harness.endpoint import Endpoint
from harness.pcap import payload_bytes

# GnuGk's default without !SHA1 (all TLS 1.1 ciphers use SHA1), and the OpenSSL security level that still allows TLS 1.1
TLS11_CIPHER_LIST = "ALL:!ADH:!LOW:!EXP:!MD5:!RC4:@STRENGTH:@SECLEVEL=0"


def tls_connections(gk):
    """the TLS handshakes GnuGk completed: [("Accepted" or "Connected", peer ip, TLS version), ...]"""
    with open(gk.trace_file, errors="replace") as f:
        return re.findall(r"TLS\t(Accepted|Connected) \D*([\d.]+):\d+ using (\S+) /", f.read())


def make_tls_call(start_gk, workdir, caller_version, callee_version, cipher_list=None):
    certs = tls.make_certificates(workdir)
    gk = start_gk(tls.config(certs, cipher_list), {"RoutedMode": {"EnableH46017": "1", "EnableH46018": "1"},
                                                  "EP::callee": {"UseTLS": "1"}})
    caller, callee = run_call(gk, Endpoint(workdir, "pub1", "caller", h46017=True, faststart=False, tls=(caller_version, certs)),
                              "callee", callee=Endpoint(workdir, "pub2", "callee", faststart=False,
                                                        tls=(callee_version, certs)), callee_duration=12)
    return gk, caller, callee


def check_tls_call(gk, capture, caller, callee, version):
    """the call worked, both legs used this TLS version and there was no unencrypted signaling"""
    assert caller["registered"] and callee["registered"]
    assert caller["connected"] and callee["connected"], caller["endReason"]
    assert caller["endReason"] == "EndedByLocalUser" and callee["endReason"] == "EndedByRemoteUser", (caller, callee)
    for side, other in ((caller, callee), (callee, caller)):
        assert side["rtpReceived"] >= 0.8 * other["rtpSent"] > 0, (side, other)
    assert tls_connections(gk) == [("Accepted", topology.HOST_IPS["pub1"], version),
                                   ("Connected", topology.HOST_IPS["pub2"], version)]
    if capture:
        def plain(port):
            return port == 1720 or 10000 <= port < 14000	# GnuGk's and the endpoints' signaling ports without TLS
        assert payload_bytes(capture, dport=lambda port: port == 1300) > 0
        assert payload_bytes(capture, dport=plain) == 0, "unencrypted signaling"
    assert len(gk.cdrs()) == 1
    assert gk.number_of_calls() == 0


@pytest.mark.parametrize("version", ["1.2", "1.3"])
def test_tls_call(start_gk, workdir, capture, version):
    """a call between two endpoints that only do this TLS version, with GnuGk's default CipherList: both legs use it"""
    gk, caller, callee = make_tls_call(start_gk, workdir, version, version)
    check_tls_call(gk, capture, caller, callee, "TLSv" + version)


def test_tls11_caller_rejected(start_gk, workdir):
    """GnuGk as TLS server: with the default CipherList an endpoint that only does TLS 1.1 can't connect"""
    gk, caller, callee = make_tls_call(start_gk, workdir, "1.1", "1.2")
    assert callee["registered"] and not callee["connected"]
    assert not caller["registered"] and not caller["connected"]
    assert gk.trace_count("TLS\tTLS protocol error") >= 1, "no failed TLS handshake"
    assert tls_connections(gk) == []


def test_tls11_callee_rejected(start_gk, workdir):
    """GnuGk as TLS client: with the default CipherList a TLS 1.2 caller can't reach a callee that only does TLS 1.1"""
    gk, caller, callee = make_tls_call(start_gk, workdir, "1.2", "1.1")
    assert caller["registered"] and callee["registered"]
    assert not caller["connected"] and not callee["connected"]
    assert gk.trace_count("TLS\tTLS protocol error") >= 1, "no failed TLS handshake"
    assert tls_connections(gk) == [("Accepted", topology.HOST_IPS["pub1"], "TLSv1.2")]
    assert gk.number_of_calls() == 0


def test_tls11_relaxed_cipher_list(start_gk, workdir, capture):
    """TLS 1.1 for old endpoints: works on both legs with a CipherList that allows SHA1 and OpenSSL security level 0"""
    gk, caller, callee = make_tls_call(start_gk, workdir, "1.1", "1.1", TLS11_CIPHER_LIST)
    check_tls_call(gk, capture, caller, callee, "TLSv1.1")
