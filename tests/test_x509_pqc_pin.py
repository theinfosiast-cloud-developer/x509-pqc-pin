"""Unit tests for x509_pqc_pin."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import x509_pqc_pin as xpp  # noqa: E402


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _encode_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        v = arc
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            out.append(chunks[i] | (0x80 if i > 0 else 0))
    return _tlv(0x06, bytes(out))


def _build_synthetic_slh_dsa_der(
    not_before: bytes = b"261201000000Z", not_after: bytes = b"270110000000Z"
) -> bytes:
    """Build a minimal valid DER X.509 v3 leaf cert with NIST FIPS 205 SLH-DSA-SHA2-128s OID."""
    slh_oid = _encode_oid("2.16.840.1.101.3.4.3.20")
    alg_id = _tlv(0x30, slh_oid)
    version = _tlv(0xA0, _tlv(0x02, b"\x02"))  # v3
    serial = _tlv(0x02, b"\x01\x23\x45")
    cn_oid = _encode_oid("2.5.4.3")
    issuer = _tlv(0x30, _tlv(0x31, _tlv(0x30, cn_oid + _tlv(0x0C, b"SLH-DSA Test CA"))))
    subject = _tlv(0x30, _tlv(0x31, _tlv(0x30, cn_oid + _tlv(0x0C, b"slh.example.net"))))
    validity = _tlv(
        0x30,
        _tlv(0x17, not_before) + _tlv(0x17, not_after),
    )
    spki = _tlv(0x30, alg_id + _tlv(0x03, b"\x00" + bytes(range(32))))
    san_ext = _tlv(
        0x30,
        _encode_oid("2.5.29.17") + _tlv(0x04, _tlv(0x30, _tlv(0x82, b"slh.example.net"))),
    )
    exts = _tlv(0xA3, _tlv(0x30, san_ext))
    tbs = _tlv(0x30, version + serial + alg_id + issuer + validity + subject + spki + exts)
    sig = _tlv(0x03, b"\x00" + b"\xAB" * 32)
    return _tlv(0x30, tbs + alg_id + sig)


class TestX509PqcPin(unittest.TestCase):
    def test_ecdsa_47d_and_openssl_spki_pin_parity(self) -> None:
        now = datetime(2026, 12, 3, tzinfo=timezone.utc)
        bundle, trees = xpp.inspect_certificates(xpp.SAMPLES["ecdsa_47d"], now_utc=now)
        self.assertEqual(bundle["count"], 1)
        cert = bundle["certificates"][0]
        self.assertEqual(cert["version"], 3)
        self.assertEqual(cert["lifetime_days"], 47)
        self.assertEqual(cert["cab_status"], "COMPLIANT_47D")
        self.assertFalse(cert["is_pqc"])
        self.assertIn("DNS:app.example.com", cert["extensions"]["sans"])
        self.assertIn("DNS:api.example.com", cert["extensions"]["sans"])
        self.assertIn("IP:192.0.2.10", cert["extensions"]["sans"])
        self.assertIn("serverAuth", cert["extensions"]["ekus"])

        # Cross-verify SPKI pin directly from the exact ASN.1 SubjectPublicKeyInfo TLV bytes
        # (identical to: openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64).
        tbs = trees[0].children[0]
        spki_raw = tbs.children[6].raw
        expected_b64 = base64.b64encode(hashlib.sha256(spki_raw).digest()).decode("ascii")
        self.assertEqual(cert["spki_pin"], f'pin-sha256="{expected_b64}"')
        self.assertEqual(cert["curl_pinnedpubkey"], f"sha256//{expected_b64}")

        # Verify cert SHA-256 fingerprint matches raw DER bytes directly.
        der_bytes = xpp.extract_der_blocks(xpp.SAMPLES["ecdsa_47d"])[0]
        expected_fp = ":".join(f"{b:02X}" for b in hashlib.sha256(der_bytes).digest())
        self.assertEqual(cert["sha256"], expected_fp)

    def test_chain_2cert_validation(self) -> None:
        bundle, _ = xpp.inspect_certificates(xpp.SAMPLES["chain_2cert"])
        self.assertEqual(bundle["count"], 2)
        self.assertEqual(bundle["chain_checks"][0]["severity"], "PASS")
        self.assertIn("VALID", bundle["chain_checks"][0]["message"])
        self.assertTrue(bundle["certificates"][1]["extensions"]["is_ca"])
        self.assertEqual(bundle["certificates"][1]["cab_status"], "CA_CERT")

    def test_legacy_rsa_sha1_and_sc081_thresholds(self) -> None:
        # Built-in rsa_legacy spans 2026-01-01 -> 2027-02-03 (398d) with SHA-1 RSA signature.
        bundle, _ = xpp.inspect_certificates(xpp.SAMPLES["rsa_legacy"])
        cert = bundle["certificates"][0]
        self.assertEqual(cert["lifetime_days"], 398)
        self.assertEqual(cert["cab_status"], "EXCEEDS_2026_200D_LIMIT")
        self.assertEqual(cert["rsa_bits"], 2048)
        criticals = [f["message"] for f in cert["findings"] if f["severity"] == "CRITICAL"]
        self.assertTrue(any("sha1WithRSAEncryption" in m for m in criticals))

        # Verify all CA/B Forum SC-081 threshold buckets (420d, 150d, 90d, 40d).
        b_420, _ = xpp.inspect_certificates(
            _build_synthetic_slh_dsa_der(b"260101000000Z", b"270225000000Z")
        )
        self.assertEqual(b_420["certificates"][0]["cab_status"], "EXCEEDS_398D_LEGACY_LIMIT")
        b_150, _ = xpp.inspect_certificates(
            _build_synthetic_slh_dsa_der(b"260101000000Z", b"260531000000Z")
        )
        self.assertEqual(b_150["certificates"][0]["cab_status"], "EXCEEDS_2027_100D_LIMIT")
        b_90, _ = xpp.inspect_certificates(
            _build_synthetic_slh_dsa_der(b"260101000000Z", b"260401000000Z")
        )
        self.assertEqual(b_90["certificates"][0]["cab_status"], "EXCEEDS_2029_47D_TARGET")

    def test_nist_fips_204_mldsa65_detection(self) -> None:
        bundle, trees = xpp.inspect_certificates(xpp.SAMPLES["pqc_mldsa65"])
        cert = bundle["certificates"][0]
        self.assertTrue(cert["is_pqc"])
        self.assertEqual(cert["pqc_label"], "ML-DSA-65 (FIPS 204)")
        self.assertEqual(cert["sig_alg_oid"], "2.16.840.1.101.3.4.3.18")
        self.assertEqual(cert["cab_status"], "COMPLIANT_47D")
        self.assertIn("URI:spiffe://example.net/workload/tls-gateway", cert["extensions"]["sans"])
        tree_text = xpp.format_asn1_tree(trees[0])
        self.assertIn("2.16.840.1.101.3.4.3.18", tree_text)

    def test_nist_fips_205_slh_dsa_binary_der_input(self) -> None:
        slh_der = _build_synthetic_slh_dsa_der()
        bundle, _ = xpp.inspect_certificates(slh_der)
        cert = bundle["certificates"][0]
        self.assertTrue(cert["is_pqc"])
        self.assertEqual(cert["pqc_label"], "SLH-DSA-SHA2-128s (FIPS 205)")
        self.assertEqual(cert["lifetime_days"], 40)
        self.assertEqual(cert["cab_status"], "COMPLIANT_47D")
        self.assertIn("DNS:slh.example.net", cert["extensions"]["sans"])

    def test_cli_modes_and_binary_der_file(self) -> None:
        script = str(ROOT / "x509_pqc_pin.py")
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as tmpdir:
            der_path = Path(tmpdir) / "slh.der"
            der_path.write_bytes(_build_synthetic_slh_dsa_der())

            proc_pin = subprocess.run(
                [sys.executable, script, "--file", str(der_path), "--pin-only"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(proc_pin.stdout.strip().startswith('pin-sha256="'))

            proc_json = subprocess.run(
                [sys.executable, script, "--sample", "chain_2cert", "--json", "--now", "2026-12-03"],
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(proc_json.stdout)
            self.assertEqual(parsed["count"], 2)

            proc_csv = subprocess.run(
                [sys.executable, script, "--sample", "pqc_mldsa65", "--csv"],
                capture_output=True,
                text=True,
                check=True,
            )
            rows = list(csv.reader(io.StringIO(proc_csv.stdout)))
            self.assertEqual(rows[0][0], "cert_index")
            self.assertEqual(rows[1][9], "ML-DSA-65 (FIPS 204)")


if __name__ == "__main__":
    unittest.main()
