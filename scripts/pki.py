"""Local development CA, server certificate and CRL. No external CA calls."""
import argparse
import ipaddress
import os
import socket
import ssl
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
PKI = ROOT / 'pki'
DAYS = 90
LIVE_PORTS = (8080, 3000, 15601)


def now():
    return datetime.now(timezone.utc)


def atomic_write(path, data, mode=0o600):
    # The parent directory stays private; HAProxy only mounts serving/.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '-')
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def pem(value):
    return value.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def key_usage(ca):
    return x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                         key_encipherment=not ca, data_encipherment=False, key_agreement=False,
                         key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False)


def reject_link(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0):
        raise ValueError('PKI paths must not be symbolic links or reparse points')


class LocalPKI:
    def __init__(self, path):
        self.path = path
        self.ca_key = path / 'authority' / 'ca.key'
        self.ca_cert = path / 'public' / 'ca.pem'
        self.trust = path / 'public' / 'trust.pem'
        self.server = path / 'serving' / 'server.pem'
        self.issued = path / 'issued'

    def initialize(self):
        directories = (self.ca_key.parent, self.ca_cert.parent, self.server.parent, self.issued)
        for path in (self.path, *directories, self.ca_key, self.ca_cert, self.trust, self.server):
            reject_link(path)
        # Compose may create an empty serving bind directory before initialization.
        # Only an absent or entirely empty known layout can be initialized.
        empty_layout = not self.path.exists()
        if self.path.exists():
            if not self.path.is_dir():
                raise ValueError('PKI root must be a directory')
            empty_layout = all(entry in directories and entry.is_dir() and not any(entry.iterdir())
                               for entry in self.path.iterdir())
        if not empty_layout:
            # Never silently replace a different or incomplete local CA.
            self.load()
            cert = self.current()
            if not cert.not_valid_before_utc <= now() < cert.not_valid_after_utc:
                raise ValueError('Server certificate has expired or is not yet valid; rotate it')
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(self.server))
            self.refresh_crl()
            return
        self.path.mkdir(mode=0o700, exist_ok=True)
        self.path.chmod(0o700)
        for directory in directories:
            mode = 0o700 if directory == self.ca_key.parent else 0o755
            directory.mkdir(mode=mode, exist_ok=True)
            directory.chmod(mode)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Service Desk local CA')])
        self.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now() - timedelta(minutes=5)).not_valid_after(now() + timedelta(days=3650))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(key_usage(True), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                   .sign(self.key, hashes.SHA256()))
        # Claim the fresh layout exclusively. A concurrent initializer must
        # never replace a CA key that another process has already created.
        fd = os.open(self.ca_key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(key_pem(self.key))
        atomic_write(self.ca_cert, pem(self.ca), 0o644)
        self.publish_crl([])
        self.rotate()

    def load(self):
        for path in (self.path, self.ca_key.parent, self.ca_cert.parent, self.server.parent, self.issued,
                     self.ca_key, self.ca_cert, self.trust, self.server):
            reject_link(path)
        self.key = serialization.load_pem_private_key(self.ca_key.read_bytes(), password=None)
        self.ca = x509.load_pem_x509_certificate(self.ca_cert.read_bytes())
        self.ca.verify_directly_issued_by(self.ca)
        if self.key.public_key().public_numbers() != self.ca.public_key().public_numbers():
            raise ValueError('CA key does not match the CA certificate')
        if not self.ca.not_valid_before_utc <= now() < self.ca.not_valid_after_utc:
            raise ValueError('CA is outside its validity period')
        self.crl()

    def crl(self):
        bundle = self.trust.read_bytes()
        marker = b'-----BEGIN X509 CRL-----'
        if not bundle.startswith(pem(self.ca)) or marker not in bundle:
            raise ValueError('Invalid trust bundle')
        crl = x509.load_pem_x509_crl(bundle[bundle.index(marker):])
        if crl.issuer != self.ca.subject or not crl.is_signature_valid(self.ca.public_key()):
            raise ValueError('Invalid CRL signature')
        return crl

    def publish_crl(self, entries):
        builder = (x509.CertificateRevocationListBuilder().issuer_name(self.ca.subject)
                   .last_update(now() - timedelta(minutes=1)).next_update(now() + timedelta(days=DAYS))
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))
        for entry in entries:
            builder = builder.add_revoked_certificate(entry)
        crl = builder.sign(self.key, hashes.SHA256())
        atomic_write(self.trust, pem(self.ca) + pem(crl), 0o644)

    def refresh_crl(self):
        self.publish_crl(list(self.crl()))

    def current(self):
        cert = x509.load_pem_x509_certificate(self.server.read_bytes())
        cert.verify_directly_issued_by(self.ca)
        if self.crl().get_revoked_certificate_by_serial_number(cert.serial_number):
            raise ValueError('Active certificate is revoked; rotate it')
        return cert

    def rotate(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        expires = min(now() + timedelta(days=DAYS), self.ca.not_valid_after_utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(self.ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now() - timedelta(minutes=5)).not_valid_after(expires)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(key_usage(False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                    x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                .sign(self.key, hashes.SHA256()))
        # Archive public certificates only. The serving mount contains just the active keypair.
        atomic_write(self.issued / f'{cert.serial_number:x}.pem', pem(cert), 0o644)
        atomic_write(self.server, pem(cert) + key_pem(key), 0o644)
        self.refresh_crl()
        return cert

    def revoke(self, serial):
        if serial == self.current().serial_number:
            raise ValueError('Rotate and deploy the replacement before revoking the active certificate')
        cert = x509.load_pem_x509_certificate((self.issued / f'{serial:x}.pem').read_bytes())
        cert.verify_directly_issued_by(self.ca)
        if cert.serial_number != serial:
            raise ValueError('Certificate serial mismatch')
        entries = list(self.crl())
        if not self.crl().get_revoked_certificate_by_serial_number(serial):
            entries.append(x509.RevokedCertificateBuilder().serial_number(serial)
                           .revocation_date(now()).build())
        self.publish_crl(entries)


def tls_context(trust):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(trust))
    context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return context


def handshake(server_file, trust, hostname='localhost'):
    # Real TLS handshake over memory BIOs, without listening sockets or Docker.
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(str(server_file))
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    client = tls_context(trust).wrap_bio(ci, co, server_hostname=hostname)
    server = server_context.wrap_bio(si, so, server_side=True)
    completed = set()
    for _ in range(20):
        for side, incoming, outgoing in ((client, co, si), (server, so, ci)):
            if side not in completed:
                try:
                    side.do_handshake()
                    completed.add(side)
                except ssl.SSLWantReadError:
                    pass
            outgoing.write(incoming.read())
        if len(completed) == 2:
            return client.version()
    raise RuntimeError('TLS handshake did not finish')


def self_test():
    # Isolated temporary CA; no production/demo keys are used or changed.
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.pki-test-') as directory:
        path = Path(directory)
        pki = LocalPKI(path / 'pki')
        pki.path.mkdir()
        pki.initialize()
        initial_ca = pki.ca_key.read_bytes()
        initial_server = pki.server.read_bytes()
        pki.initialize()
        assert pki.ca_key.read_bytes() == initial_ca and pki.server.read_bytes() == initial_server
        print('Empty PKI root initialized; repeated init preserved CA and server keys')

        mounted = LocalPKI(path / 'mount-layout')
        mounted.server.parent.mkdir(parents=True)
        mounted.initialize()
        assert handshake(mounted.server, mounted.trust)
        print('Empty Compose serving directory initialized')

        partial = LocalPKI(path / 'partial')
        partial.ca_key.parent.mkdir(parents=True)
        partial.ca_key.write_bytes(b'isolated incomplete CA fixture')
        try:
            partial.initialize()
        except (ValueError, OSError):
            assert partial.ca_key.read_bytes() == b'isolated incomplete CA fixture'
            assert not partial.ca_cert.exists() and not partial.server.exists()
        else:
            raise AssertionError('Incomplete nonempty PKI was overwritten')
        print('Incomplete nonempty PKI refused without replacing its files')
        old = pki.current().serial_number
        old_file = path / 'previous.pem'
        atomic_write(old_file, pki.server.read_bytes())
        print('Initial TLS:', handshake(pki.server, pki.trust))
        try:
            handshake(pki.server, pki.trust, 'wrong.local')
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code != 62:
                raise
            print('Wrong hostname rejected')
        else:
            raise AssertionError('Incorrect hostname accepted')
        new = pki.rotate().serial_number
        assert old != new
        print('Replacement TLS:', handshake(pki.server, pki.trust))
        pki.revoke(old)
        try:
            handshake(old_file, pki.trust)
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code != 23:
                raise
            print('Retired certificate rejected by CRL (verification code 23)')
        else:
            raise AssertionError('Revoked certificate accepted')
        pki.initialize()
        assert pki.crl().get_revoked_certificate_by_serial_number(old) is not None
        print('Replacement still valid after revocation:', handshake(pki.server, pki.trust))


def verify_live(pki):
    expected = pki.current().serial_number
    for port in LIVE_PORTS:
        with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
            with tls_context(pki.trust).wrap_socket(raw, server_hostname='localhost') as tls:
                actual = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True)).serial_number
                if actual != expected:
                    raise ValueError(f'HAProxy port {port} is still serving a different certificate')
                print(f'Live certificate verified on port {port}: {actual:x}, TLS {tls.version()}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['init', 'rotate', 'revoke', 'status', 'verify-live', 'self-test'])
    parser.add_argument('serial', nargs='?', help='Retired certificate serial (hex), for revoke')
    args = parser.parse_args()
    if args.action == 'self-test':
        self_test()
        return
    pki = LocalPKI(PKI)
    if args.action == 'init':
        pki.initialize()
    else:
        pki.load()
        if args.action == 'rotate':
            pki.rotate()
        elif args.action == 'verify-live':
            verify_live(pki)
        elif args.action == 'revoke':
            if not args.serial:
                parser.error('revoke requires the retired serial')
            pki.revoke(int(args.serial, 16))
    cert = pki.current()
    print(f'Server serial: {cert.serial_number:x}; expires: {cert.not_valid_after_utc.isoformat()}')
    print('Revoked serials:', ', '.join(f'{entry.serial_number:x}' for entry in pki.crl()) or '(none)')


if __name__ == '__main__':
    main()
