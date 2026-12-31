"""Certificates for the TLS tests, made with the openssl command."""

import collections
import os
import subprocess

# file names: the CA certificate, the certificate signed by it and its private key
Certificates = collections.namedtuple("Certificates", "ca cert key")


def make_certificates(workdir):
    """a CA and one RSA certificate signed by it, used by GnuGk and the endpoints: each side checks the other's
    certificate against the CA"""
    def path(name):
        return os.path.join(workdir, name)

    def openssl(*args):
        done = subprocess.run(["openssl"] + list(args), capture_output=True, text=True)
        assert done.returncode == 0, "openssl %s failed: %s" % (" ".join(args), done.stderr)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-subj", "/CN=GnuGk test CA",
            "-keyout", path("tls-ca-key.pem"), "-out", path("tls-ca.pem"))
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=gnugk-test",
            "-keyout", path("tls-key.pem"), "-out", path("tls-req.pem"))
    openssl("x509", "-req", "-in", path("tls-req.pem"), "-CA", path("tls-ca.pem"), "-CAkey", path("tls-ca-key.pem"),
            "-set_serial", "1", "-sha256", "-days", "2", "-out", path("tls-cert.pem"))
    return Certificates(path("tls-ca.pem"), path("tls-cert.pem"), path("tls-key.pem"))


def config(certs, cipher_list=None):
    """GnuGk config to use TLS with these certificates, cipher_list: None for GnuGk's default"""
    return {"TLS": {"EnableTLS": "1", "CAFile": certs.ca, "Certificates": certs.cert, "PrivateKey": certs.key,
                    "CipherList": cipher_list}}
