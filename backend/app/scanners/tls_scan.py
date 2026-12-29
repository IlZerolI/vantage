"""TLS certificate and protocol audit."""

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from .utils import sleep


def _get_cert(domain: str, port: int = 443):
    last_err = None
    for verify in (True, False):
        try:
            if verify:
                try:
                    import certifi
                    ctx = ssl.create_default_context(cafile=certifi.where())
                except Exception:
                    ctx = ssl.create_default_context()
            else:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((domain, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain if verify else None) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    proto = ssock.version()
                    cipher = ssock.cipher()
            cert = x509.load_der_x509_certificate(der, default_backend())
            return cert, proto, verify, cipher
        except Exception as e:
            last_err = e
            continue
    raise last_err


def _supports_protocol(domain: str, port: int, version) -> tuple:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((domain, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as s:
                return True, s.cipher()
    except Exception:
        return False, None


def _supports_weak_ciphers(domain: str, port: int) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("aNULL:eNULL:EXPORT:RC4:DES:3DES:MD5:NULL")
        except Exception:
            return False
        with socket.create_connection((domain, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as s:
                return True
    except Exception:
        return False


WEAK_CIPHER_NAMES = ("rc4", "3des", "des", "null", "export", "anon", "md5", "cbc")


def run_tls_scan(domain: str, port: int = 443) -> dict:
    result = {"valid": False, "issuer": None, "subject": None, "expires": None,
              "days_left": None, "sans": [], "protocol": None, "cipher": None,
              "key_size": None, "protocols": {}, "error": None}
    findings = []
    try:
        cert, proto, verified, cipher = _get_cert(domain, port)
        result["valid"] = bool(verified)
        if not verified:
            findings.append({
                "id": "tls-unverified",
                "title": "TLS certificate could not be verified",
                "severity": "medium",
                "category": "TLS",
                "detail": "The certificate chain could not be verified against known certificate authorities.",
                "fix": "Check that your server sends the full certificate chain.",
                "phase": "TLS audit",
                "owasp": "A02:2021 Cryptographic Failures",
            })
        result["issuer"] = cert.issuer.rfc4514_string()
        result["subject"] = cert.subject.rfc4514_string()
        if hasattr(cert, "not_valid_after_utc"):
            result["expires"] = cert.not_valid_after_utc.isoformat()
            expiry = cert.not_valid_after_utc
        else:
            result["expires"] = cert.not_valid_after.isoformat()
            expiry = cert.not_valid_after.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        delta = expiry - now
        result["days_left"] = delta.days
        try:
            result["sans"] = [str(s.value) for s in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
        except Exception:
            result["sans"] = []
        result["protocol"] = proto
        result["cipher"] = cipher[0] if cipher else None
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa, ec
            pk = cert.public_key()
            key_size = pk.key_size
            result["key_size"] = key_size
            weak = False
            if isinstance(pk, rsa.RSAPublicKey) and key_size < 2048:
                weak = True
            if isinstance(pk, ec.EllipticCurvePublicKey) and key_size < 256:
                weak = True
            if weak:
                findings.append({
                    "id": "tls-weak-key",
                    "title": "Weak TLS key size",
                    "severity": "high",
                    "category": "TLS",
                    "detail": f"Certificate key size is {key_size} bits.",
                    "fix": "Reissue the certificate with a 2048-bit or larger RSA key, or use ECDSA.",
                    "phase": "TLS audit",
                    "owasp": "A02:2021 Cryptographic Failures",
                })
        except Exception:
            pass

        if delta.days < 30:
            findings.append({
                "id": "tls-expiry-soon",
                "title": "TLS certificate expires soon",
                "severity": "high" if delta.days < 7 else "medium" if delta.days < 14 else "low",
                "category": "TLS",
                "detail": f"Certificate expires in {delta.days} days.",
                "fix": "Renew the certificate now. Use Let's Encrypt with auto-renewal.",
                "phase": "TLS audit",
                "owasp": "A02:2021 Cryptographic Failures",
            })

        # Certificate details summary.
        findings.append({
            "id": "tls-cert-details",
            "title": "TLS certificate details",
            "severity": "info",
            "category": "TLS",
            "detail": f"Issuer: {result['issuer']}; key size: {result['key_size']} bits; expires in {result['days_left']} days.",
            "fix": "No action needed unless details look wrong.",
            "phase": "TLS audit",
            "owasp": "A02:2021 Cryptographic Failures",
        })

        # Protocol versions.
        proto_map = {
            "TLSv1": ssl.TLSVersion.TLSv1,
            "TLSv1.1": ssl.TLSVersion.TLSv1_1,
            "TLSv1.2": ssl.TLSVersion.TLSv1_2,
            "TLSv1.3": ssl.TLSVersion.TLSv1_3,
        }
        for name, ver in proto_map.items():
            ok, c = _supports_protocol(domain, port, ver)
            result["protocols"][name] = bool(ok)
            if ok and name in ("TLSv1", "TLSv1.1"):
                findings.append({
                    "id": f"tls-old-protocol-{name}",
                    "title": f"Old TLS version supported: {name}",
                    "severity": "high",
                    "category": "TLS",
                    "detail": f"Server accepted a {name} handshake.",
                    "fix": "Disable TLS 1.0 and 1.1. Enable TLS 1.2 and 1.3 only.",
                    "phase": "TLS audit",
                    "owasp": "A02:2021 Cryptographic Failures",
                })

        # Weak cipher check.
        if _supports_weak_ciphers(domain, port):
            findings.append({
                "id": "tls-weak-cipher",
                "title": "Server accepts weak ciphers",
                "severity": "high",
                "category": "TLS",
                "detail": "A handshake succeeded using a weak cipher suite (RC4, 3DES, EXPORT, NULL or anon).",
                "fix": "Configure the server to allow only strong cipher suites (ECDHE with AES-GCM).",
                "phase": "TLS audit",
                "owasp": "A02:2021 Cryptographic Failures",
            })
        # Negotiated cipher weakness.
        if result["cipher"]:
            cl = result["cipher"].lower()
            if any(w in cl for w in WEAK_CIPHER_NAMES):
                findings.append({
                    "id": "tls-negotiated-weak",
                    "title": "Negotiated cipher is weak",
                    "severity": "medium",
                    "category": "TLS",
                    "detail": f"Negotiated cipher: {result['cipher']}",
                    "fix": "Disable weak ciphers in server TLS configuration.",
                    "phase": "TLS audit",
                    "owasp": "A02:2021 Cryptographic Failures",
                })
    except Exception as e:
        result["error"] = str(e)
        findings.append({
            "id": "tls-unreachable",
            "title": "Could not read TLS certificate",
            "severity": "medium",
            "category": "TLS",
            "detail": str(e),
            "fix": "Make sure port 443 is open and serves a valid certificate.",
            "phase": "TLS audit",
                "owasp": "A02:2021 Cryptographic Failures",
            })
    # Self-signed detection.
    try:
        if result.get("issuer") and result.get("subject") and result["issuer"] == result["subject"]:
            findings.append({
                "id": "tls-self-signed",
                "title": "TLS certificate appears self-signed",
                "severity": "medium",
                "category": "TLS",
                "detail": f"Issuer equals subject: {result['issuer']}.",
                "fix": "Use a certificate from a trusted CA.",
                "phase": "TLS audit",
                "owasp": "A02:2021 Cryptographic Failures",
            })
    except Exception:
        pass

    result["findings"] = findings
    return result
