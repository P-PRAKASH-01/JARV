"""Local Root CA and LAN TLS certificate provisioning for J.A.R.V.I.S."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Set

DEFAULT_TLS_DIR = Path.home() / ".jarvis" / "tls"


@dataclass(frozen=True)
class TlsMaterial:
    """Paths and fingerprint for the generated local CA and LAN leaf certificate."""

    ca_cert_path: Path
    cert_path: Path
    key_path: Path
    sha256_fingerprint: str
    lan_ip: str


def detect_lan_ip() -> str:
    """Best-effort detection of the primary private LAN IPv4 address (no packets sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip and not hostname_ip.startswith("127."):
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


def cert_sha256_fingerprint(cert_pem_bytes: bytes) -> str:
    """Return lowercase colon-free SHA-256 hex fingerprint of a DER-encoded X.509 cert."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(cert_pem_bytes)
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def ensure_local_tls_material(
    tls_dir: Optional[Path] = None,
    lan_ip: Optional[str] = None,
    force_regenerate_leaf: bool = False,
) -> TlsMaterial:
    """Create (or reuse) a local Root CA and a LAN leaf certificate with SANs."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    base_dir = (tls_dir or DEFAULT_TLS_DIR).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    ca_cert_path = base_dir / "jarvis_ca.crt"
    ca_key_path = base_dir / "jarvis_ca.key"
    cert_path = base_dir / "jarvis_lan.crt"
    key_path = base_dir / "jarvis_lan.key"

    resolved_ip = lan_ip or detect_lan_ip()
    now = datetime.now(timezone.utc)

    if ca_cert_path.exists() and ca_key_path.exists():
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    else:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "J.A.R.V.I.S. Local Root CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "J.A.R.V.I.S. Local"),
            ]
        )
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        ca_key_path.write_bytes(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    leaf_needs_build = force_regenerate_leaf or not (cert_path.exists() and key_path.exists())
    if not leaf_needs_build:
        try:
            existing_leaf = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if existing_leaf.not_valid_after_utc <= now + timedelta(days=7):
                leaf_needs_build = True
            else:
                san_ext = existing_leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                ips = {str(ip) for ip in san_ext.value.get_values_for_type(x509.IPAddress)}
                if resolved_ip not in ips:
                    leaf_needs_build = True
        except Exception:
            leaf_needs_build = True

    if leaf_needs_build:
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        hostname = socket.gethostname()
        san_entries: List[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.DNSName(hostname),
        ]
        seen_ips: Set[str] = set()
        for candidate in ("127.0.0.1", resolved_ip):
            if candidate in seen_ips:
                continue
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(candidate)))
                seen_ips.add(candidate)
            except ValueError:
                continue

        leaf_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, f"J.A.R.V.I.S. LAN ({resolved_ip})"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "J.A.R.V.I.S. Local"),
            ]
        )
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_subject)
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        key_path.write_bytes(
            leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))

    fp = cert_sha256_fingerprint(cert_path.read_bytes())
    return TlsMaterial(
        ca_cert_path=ca_cert_path,
        cert_path=cert_path,
        key_path=key_path,
        sha256_fingerprint=fp,
        lan_ip=resolved_ip,
    )


def build_server_ssl_context(material: TlsMaterial) -> ssl.SSLContext:
    """Create a TLS 1.2+ server SSLContext from provisioned material."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(material.cert_path), keyfile=str(material.key_path))
    return ctx
