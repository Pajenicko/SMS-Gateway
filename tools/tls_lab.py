#!/usr/bin/env python3
"""
HTTPS test servers for the webhook's TLS client (TLS evaluation, bench).

    tools/tls_lab.py gen DIR            test CAs and server certificates into DIR
    tools/tls_lab.py serve DIR --host IP [--secret S]

`gen` makes throwaway keys and certificates (never commit them; DIR should
be a scratch directory): an RSA 2048 CA and an ECDSA P-256 CA, and server
certificates for --host (an IPv4 address: IP SAN; also a DNS SAN
"tlslab.test"):

    rsa.pem / rsa.key            RSA 2048 leaf, signed by ca-rsa
    ec.pem / ec.key              ECDSA P-256 leaf, signed by ca-ec
    wronghost.pem / .key         RSA leaf for "other.example" only
    expired.pem / .key           RSA leaf, valid 2024-01-01 .. 2024-06-30
    future.pem / .key            RSA leaf, valid from 2030
    otherca.pem / .key           RSA leaf signed by ca-other (not given to the gateway)
    selfsigned.pem / .key        a self-signed RSA leaf (for the fingerprint pin)
    ca-rsa.pem, ca-ec.pem        the CAs to configure on the gateway (PEM)
    ca-big.pem                   ca-rsa + an RSA 4096 root (two certificates, ~3 kB)
    bigchain.pem / .key          the oversized chain (see 8452), ca-chain-root.pem its root

`serve` runs the webhook receiver (tools/webhook_receiver.py: signature
check, counters at GET /_stats) behind TLS on one port per certificate,
plus the failure servers:

    8580 plain HTTP          8443 rsa        8444 ec          8445 wronghost
    8446 expired             8447 otherca    8448 selfsigned  8449 future
    8450 closes the connection after the ClientHello (mid-handshake)
    8451 accepts and never answers (handshake timeout)
    8452 bigchain: a leaf with 202 names + 3 RSA 4096 intermediates (a ~15 kB
         Certificate message; the root is ca-chain-root.pem, the leaf
         bigchain-leaf.pem for the fingerprint)
    8454 smallchain: ~45 small ECDSA certificates in a ~15 kB Certificate
         message (the leaf smallchain-leaf.pem for the fingerprint)
    (any other port, e.g. 8453: nothing listens - connection refused)

Python 3.8+ with the `cryptography` package.
"""

import argparse
import datetime
import ipaddress
import os
import socket
import ssl
import sys
import threading
import time
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import webhook_receiver as W  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

UTC = datetime.timezone.utc


def key_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def key_ec():
    return ec.generate_private_key(ec.SECP256R1())


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject_key, subject_cn, issuer_key, issuer_cn, sans=None, ca=False, start=None, end=None):
    now = datetime.datetime.now(UTC)
    b = (x509.CertificateBuilder()
         .subject_name(name(subject_cn))
         .issuer_name(name(issuer_cn))
         .public_key(subject_key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(start or now - datetime.timedelta(days=1))
         .not_valid_after(end or now + datetime.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                          content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False,
                                          encipher_only=False, decipher_only=False), critical=True)
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def write(d, base, crt, key=None):
    with open(os.path.join(d, base + ".pem"), "wb") as f:
        f.write(crt.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        with open(os.path.join(d, base + ".key"), "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        os.chmod(os.path.join(d, base + ".key"), 0o600)


def cmd_gen(a):
    os.makedirs(a.dir, exist_ok=True)
    host = ipaddress.ip_address(a.host)
    sans = [x509.IPAddress(host), x509.DNSName("tlslab.test")]
    cas = {}
    for n, k in (("ca-rsa", key_rsa()), ("ca-ec", key_ec()), ("ca-other", key_rsa())):
        c = cert(k, "TLS lab " + n, k, "TLS lab " + n, ca=True)
        write(a.dir, n, c)
        cas[n] = (k, "TLS lab " + n)
    leaves = [
        ("rsa", key_rsa(), "ca-rsa", sans, None, None),
        ("ec", key_ec(), "ca-ec", sans, None, None),
        ("wronghost", key_rsa(), "ca-rsa", [x509.DNSName("other.example")], None, None),
        ("expired", key_rsa(), "ca-rsa", sans, datetime.datetime(2024, 1, 1, tzinfo=UTC),
         datetime.datetime(2024, 6, 30, tzinfo=UTC)),
        ("future", key_rsa(), "ca-rsa", sans, datetime.datetime(2030, 1, 1, tzinfo=UTC),
         datetime.datetime(2031, 1, 1, tzinfo=UTC)),
        ("otherca", key_rsa(), "ca-other", sans, None, None),
    ]
    for base, k, ca, s, start, end in leaves:
        ik, icn = cas[ca]
        write(a.dir, base, cert(k, "tlslab " + base, ik, icn, sans=s, start=start, end=end), k)
    k = key_rsa()
    write(a.dir, "selfsigned", cert(k, "tlslab selfsigned", k, "tlslab selfsigned", sans=sans), k)
    # An oversized chain: a ~14-16 kB Certificate message - a
    # leaf with many names and three RSA 4096 intermediates under an RSA 4096
    # root (ca-chain-root.pem); served on 8452 with the intermediates
    rk = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    root = cert(rk, "TLS lab chain root", rk, "TLS lab chain root", ca=True)
    write(a.dir, "ca-chain-root", root)
    ik, icn, chain = rk, "TLS lab chain root", []
    for i in range(3):
        k = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        c = cert(k, "TLS lab chain intermediate %d" % (i + 1), ik, icn, ca=True)
        chain.insert(0, c)
        ik, icn = k, "TLS lab chain intermediate %d" % (i + 1)
    lk = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    many = sans + [x509.DNSName("host-%03d.a-rather-long-subdomain-name.tlslab.test" % n) for n in range(200)]
    leaf = cert(lk, "tlslab bigchain", ik, icn, sans=many)
    with open(os.path.join(a.dir, "bigchain.pem"), "wb") as f:
        for c in [leaf] + chain:
            f.write(c.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(a.dir, "bigchain-leaf.pem"), "wb") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(a.dir, "bigchain.key"), "wb") as f:
        f.write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()))
    os.chmod(os.path.join(a.dir, "bigchain.key"), 0o600)
    der = sum(len(c.public_bytes(serialization.Encoding.DER)) for c in [leaf] + chain)
    print("bigchain: %d certificates, %d bytes of DER (the Certificate message ~%d B)" % (1 + len(chain), der,
                                                                                         der + 3 * 4 + 7))
    # The other shape: a ~16 kB Certificate message of many small
    # certificates (ECDSA P-256, short names: ~45 intermediates) - the most
    # parsed-certificate structures per byte; served on 8454 (insecure / pin:
    # mbedTLS parses the whole chain before anything is verified)
    ek = key_ec()
    eroot = cert(ek, "r", ek, "r", ca=True)
    ik, icn, small = ek, "r", []
    total = 0
    while True:
        k = key_ec()
        c = cert(k, "i%d" % len(small), ik, icn, ca=True)
        n = len(c.public_bytes(serialization.Encoding.DER)) + 3
        if total + n > 15000:
            break
        small.insert(0, c)
        total += n
        ik, icn = k, "i%d" % (len(small) - 1)
    lk = key_ec()
    sleaf = cert(lk, "tlslab smallchain", ik, icn, sans=sans)
    with open(os.path.join(a.dir, "smallchain.pem"), "wb") as f:
        for c in [sleaf] + small:
            f.write(c.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(a.dir, "smallchain-leaf.pem"), "wb") as f:
        f.write(sleaf.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(a.dir, "smallchain.key"), "wb") as f:
        f.write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()))
    os.chmod(os.path.join(a.dir, "smallchain.key"), 0o600)
    write(a.dir, "ca-smallchain-root", eroot)
    sder = sum(len(c.public_bytes(serialization.Encoding.DER)) + 3 for c in [sleaf] + small)
    print("smallchain: %d certificates, the Certificate message ~%d B" % (1 + len(small), sder + 7))
    # A two-certificate CA file near the 4 kB limit: ca-rsa and an extra RSA 4096 root
    big = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    extra = cert(big, "TLS lab extra root 4096", big, "TLS lab extra root 4096", ca=True)
    with open(os.path.join(a.dir, "ca-big.pem"), "wb") as f:
        f.write(open(os.path.join(a.dir, "ca-rsa.pem"), "rb").read() + extra.public_bytes(serialization.Encoding.PEM))
    print("certificates in %s" % a.dir)


def tls_server(port, d, base, secret, bind):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(os.path.join(d, base + ".pem"), os.path.join(d, base + ".key"))
    srv = ThreadingHTTPServer((bind, port), W.Handler, bind_and_activate=True)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=True)
    srv.daemon_threads = True
    srv.secret = secret
    srv.log = ""
    srv.verbose = False
    return srv


def close_after_hello(port, bind):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(5)
            c.recv(4096)  # the ClientHello
        except OSError:
            pass
        c.close()


def stall(port, bind):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(8)
    held = []
    while True:
        c, _ = s.accept()
        held.append((time.time(), c))
        held = [(t, x) for t, x in held if time.time() - t < 120 or x.close()]


def cmd_serve(a):
    secret = a.secret.encode()
    servers = []
    plain = ThreadingHTTPServer((a.bind, 8580), W.Handler)
    plain.daemon_threads = True
    plain.secret, plain.log, plain.verbose = secret, "", False
    servers.append(plain)
    for port, base in ((8443, "rsa"), (8444, "ec"), (8445, "wronghost"), (8446, "expired"), (8447, "otherca"),
                       (8448, "selfsigned"), (8449, "future"), (8452, "bigchain"), (8454, "smallchain")):
        servers.append(tls_server(port, a.dir, base, secret, a.bind))
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=close_after_hello, args=(8450, a.bind), daemon=True).start()
    threading.Thread(target=stall, args=(8451, a.bind), daemon=True).start()
    print("tls lab serving on %s (8580, 8443-8452, 8454)" % a.bind, flush=True)
    while True:
        time.sleep(3600)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("dir")
    g.add_argument("--host", required=True, help="the IPv4 address the gateway connects to")
    s = sub.add_parser("serve")
    s.add_argument("dir")
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--secret", default=os.environ.get("SMSGW_WEBHOOK_SECRET", "bench-secret-not-configured"))
    a = ap.parse_args()
    {"gen": cmd_gen, "serve": cmd_serve}[a.cmd](a)


if __name__ == "__main__":
    main()
