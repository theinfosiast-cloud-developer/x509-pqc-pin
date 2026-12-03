#!/usr/bin/env python3
"""Offline X.509 PEM/DER ASN.1 parser, OpenSSL-matching SPKI pin-sha256 generator,
CA/B Forum SC-081 lifetime auditor, and NIST FIPS 204/205 PQC OID detector.

Zero external dependencies (Python 3.9+ standard library only).
Companion open-source CLI to the browser-local inspector at:
https://theinfosiast.com/x509-pem-certificate-inspector/

License: Apache-2.0
Author: Kshitij Gupta (https://theinfosiast.com/about-us/)
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

__version__ = "1.0.0"

OIDS: Dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA (rsaEncryption)",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption (INSECURE)",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption (DEPRECATED)",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.2.1": "EC Public Key (id-ecPublicKey)",
    "1.2.840.10045.3.1.7": "NIST P-256 (prime256v1)",
    "1.3.132.0.34": "NIST P-384 (secp384r1)",
    "1.3.132.0.35": "NIST P-521 (secp521r1)",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    # NIST FIPS 204 (ML-DSA)
    "2.16.840.1.101.3.4.3.17": "NIST FIPS 204 ML-DSA-44 (Post-Quantum)",
    "2.16.840.1.101.3.4.3.18": "NIST FIPS 204 ML-DSA-65 (Post-Quantum)",
    "2.16.840.1.101.3.4.3.19": "NIST FIPS 204 ML-DSA-87 (Post-Quantum)",
    # NIST FIPS 205 (SLH-DSA)
    "2.16.840.1.101.3.4.3.20": "NIST FIPS 205 SLH-DSA-SHA2-128s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.21": "NIST FIPS 205 SLH-DSA-SHA2-128f (Post-Quantum)",
    "2.16.840.1.101.3.4.3.22": "NIST FIPS 205 SLH-DSA-SHA2-192s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.23": "NIST FIPS 205 SLH-DSA-SHA2-192f (Post-Quantum)",
    "2.16.840.1.101.3.4.3.24": "NIST FIPS 205 SLH-DSA-SHA2-256s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.25": "NIST FIPS 205 SLH-DSA-SHA2-256f (Post-Quantum)",
    "2.16.840.1.101.3.4.3.26": "NIST FIPS 205 SLH-DSA-SHAKE-128s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.27": "NIST FIPS 205 SLH-DSA-SHAKE-128f (Post-Quantum)",
    "2.16.840.1.101.3.4.3.28": "NIST FIPS 205 SLH-DSA-SHAKE-192s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.29": "NIST FIPS 205 SLH-DSA-SHAKE-192f (Post-Quantum)",
    "2.16.840.1.101.3.4.3.30": "NIST FIPS 205 SLH-DSA-SHAKE-256s (Post-Quantum)",
    "2.16.840.1.101.3.4.3.31": "NIST FIPS 205 SLH-DSA-SHAKE-256f (Post-Quantum)",
    # X.500 DN Attributes
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    # X.509 v3 Extensions & EKUs
    "2.5.29.14": "subjectKeyIdentifier",
    "2.5.29.15": "keyUsage",
    "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.37": "extKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
}

PQC_OIDS: Dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44 (FIPS 204)",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65 (FIPS 204)",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87 (FIPS 204)",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s (FIPS 205)",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f (FIPS 205)",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s (FIPS 205)",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f (FIPS 205)",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s (FIPS 205)",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f (FIPS 205)",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s (FIPS 205)",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f (FIPS 205)",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s (FIPS 205)",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f (FIPS 205)",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s (FIPS 205)",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f (FIPS 205)",
}

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----"
)

# Deterministic synthetic test certificates (non-production example.com / example.net PKI).
SAMPLES: Dict[str, str] = {
    "ecdsa_47d": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIICJDCCAdGgAwIBAgIFSn8gJgEwCgYIKoZIzj0EAwIwSzEZMBcGA1UECgwQRXhh\n"
        "bXBsZSBUcnVzdCBDQTEuMCwGA1UEAwwlRXhhbXBsZSBBdXRvbWF0ZWQgVExTIElu\n"
        "dGVybWVkaWF0ZSBFMTAeFw0yNjExMTUwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMDkx\n"
        "HTAbBgNVBAoMFEV4YW1wbGUgV2ViIFNlcnZpY2VzMRgwFgYDVQQDDA9hcHAuZXhh\n"
        "bXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQHFCEuO0hVYm98iZaj\n"
        "sL3K1+Tx/gsYJTI/TFlmc4CNmqe0wc7b6PUCDxwpNkNQXWp3hJGeq7jF0t/s+QYT\n"
        "IC06o4GzMIGwMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgCAMB0GA1UdJQQW\n"
        "MBQGCCsGAQUFBwMBBggrBgEFBQcDAjAxBgNVHREEKjAogg9hcHAuZXhhbXBsZS5j\n"
        "b22CD2FwaS5leGFtcGxlLmNvbYcEwAACCjAdBgNVHQ4EFgQUqqqqqqqqqqqqqqqq\n"
        "qqqqqqqqqqowHwYDVR0jBBgwFoAUu7u7u7u7u7u7u7u7u7u7u7u7u7swCgYIKoZI\n"
        "zj0EAwIDQQABJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+k\n"
        "ye4TOF2Cp8zxFjtgharP9Bk+Y4it0vcc\n"
        "-----END CERTIFICATE-----"
    ),
    "chain_2cert": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIICJDCCAdGgAwIBAgIFSn8gJgEwCgYIKoZIzj0EAwIwSzEZMBcGA1UECgwQRXhh\n"
        "bXBsZSBUcnVzdCBDQTEuMCwGA1UEAwwlRXhhbXBsZSBBdXRvbWF0ZWQgVExTIElu\n"
        "dGVybWVkaWF0ZSBFMTAeFw0yNjExMTUwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMDkx\n"
        "HTAbBgNVBAoMFEV4YW1wbGUgV2ViIFNlcnZpY2VzMRgwFgYDVQQDDA9hcHAuZXhh\n"
        "bXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQHFCEuO0hVYm98iZaj\n"
        "sL3K1+Tx/gsYJTI/TFlmc4CNmqe0wc7b6PUCDxwpNkNQXWp3hJGeq7jF0t/s+QYT\n"
        "IC06o4GzMIGwMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgCAMB0GA1UdJQQW\n"
        "MBQGCCsGAQUFBwMBBggrBgEFBQcDAjAxBgNVHREEKjAogg9hcHAuZXhhbXBsZS5j\n"
        "b22CD2FwaS5leGFtcGxlLmNvbYcEwAACCjAdBgNVHQ4EFgQUqqqqqqqqqqqqqqqq\n"
        "qqqqqqqqqqowHwYDVR0jBBgwFoAUu7u7u7u7u7u7u7u7u7u7u7u7u7swCgYIKoZI\n"
        "zj0EAwIDQQABJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+k\n"
        "ye4TOF2Cp8zxFjtgharP9Bk+Y4it0vcc\n"
        "-----END CERTIFICATE-----\n"
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBtDCCAWGgAwIBAgIFEAAgJQEwCgYIKoZIzj0EAwMwODEZMBcGA1UECgwQRXhh\n"
        "bXBsZSBUcnVzdCBDQTEbMBkGA1UEAwwSRXhhbXBsZSBSb290IENBIFIxMB4XDTI1\n"
        "MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowSzEZMBcGA1UECgwQRXhhbXBsZSBU\n"
        "cnVzdCBDQTEuMCwGA1UEAwwlRXhhbXBsZSBBdXRvbWF0ZWQgVExTIEludGVybWVk\n"
        "aWF0ZSBFMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAcUIS47SFVib3yJlqOw\n"
        "vcrX5PH+CxglMj9MWWZzgI2ap7TBztvo9QIPHCk2Q1BdaneEkZ6ruMXS3+z5BhMg\n"
        "LTqjRTBDMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgAGMB0GA1Ud\n"
        "DgQWBBS7u7u7u7u7u7u7u7u7u7u7u7u7uzAKBggqhkjOPQQDAwNBAAEmS3CVut8E\n"
        "KU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbrEDVaf6TJ7hM4XYKnzPEWO2CFqs/0\n"
        "GT5jiK3S9xw=\n"
        "-----END CERTIFICATE-----"
    ),
    "rsa_legacy": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIICmjCCAkSgAwIBAgIFAJmId2YwDQYJKoZIhvcNAQEFBQAwOzEYMBYGA1UECgwP\n"
        "TGVnYWN5IENvcnAgUEtJMR8wHQYDVQQDDBZMZWdhY3kgQ29ycCBJc3N1aW5nIENB\n"
        "MB4XDTI2MDEwMTAwMDAwMFoXDTI3MDIwMzAwMDAwMFowOjEUMBIGA1UECgwLTGVn\n"
        "YWN5IENvcnAxIjAgBgNVBAMMGWxlZ2FjeS1wb3J0YWwuZXhhbXBsZS5vcmcwggEi\n"
        "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAN6tvu8SNFZ5AgMB\n"
        "AAGjaDBmMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwQQYDVR0R\n"
        "BDowOIIZbGVnYWN5LXBvcnRhbC5leGFtcGxlLm9yZ4IbKi5sZWdhY3ktcG9ydGFs\n"
        "LmV4YW1wbGUub3JnMA0GCSqGSIb3DQEBBQUAA0EAZouw1fofRGmOs9j9Ikdskbbb\n"
        "ACVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgQ==\n"
        "-----END CERTIFICATE-----"
    ),
    "pqc_mldsa65": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIB+TCCAaWgAwIBAgIEIEZQATALBglghkgBZQMEAxIwQzEbMBkGA1UECgwSRXhh\n"
        "bXBsZSBQUUMgTGFiIENBMSQwIgYDVQQDDBtFeGFtcGxlIE1MLURTQS02NSBUZXN0\n"
        "IFJvb3QwHhcNMjYxMTIwMDAwMDAwWhcNMjcwMTA0MDAwMDAwWjA4MRgwFgYDVQQK\n"
        "DA9FeGFtcGxlIFBRQyBMYWIxHDAaBgNVBAMME3BxYy1sYWIuZXhhbXBsZS5uZXQw\n"
        "cDALBglghkgBZQMEAxIDYQADFCU2R1hpeoucrb7P4PECEyQ1RldoeYqbrL3O3/AB\n"
        "EiM0RVZneImaq7zN3u8AESIzRFVmd4iZqrvM3e7/ECEyQ1RldoeYqbrL3O3+DyAx\n"
        "QlNkdYaXqLnK2+z9Dh8wQVKjejB4MAwGA1UdEwEB/wQCMAAwHQYDVR0lBBYwFAYI\n"
        "KwYBBQUHAwEGCCsGAQUFBwMCMEkGA1UdEQRCMECCE3BxYy1sYWIuZXhhbXBsZS5u\n"
        "ZXSGKXNwaWZmZTovL2V4YW1wbGUubmV0L3dvcmtsb2FkL3Rscy1nYXRld2F5MAsG\n"
        "CWCGSAFlAwQDEgNBAAEmS3CVut8EKU5zmL3iByxRdpvA5QovVHmew+gNMld8ocbr\n"
        "EDVaf6TJ7hM4XYKnzPEWO2CFqs/0GT5jiK3S9xw=\n"
        "-----END CERTIFICATE-----"
    ),
}


@dataclass
class Asn1Node:
    tag: int
    label: str
    constructed: bool
    start: int
    end: int
    length: int
    raw: bytes
    value: bytes
    children: List["Asn1Node"] = field(default_factory=list)


def to_hex(data: bytes, sep: str = ":") -> str:
    return sep.join(f"{b:02X}" for b in data)


def decode_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    arcs = [first // 40, first % 40]
    val = 0
    for byte in data[1:]:
        val = (val << 7) | (byte & 0x7F)
        if (byte & 0x80) == 0:
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def tag_label(tag: int) -> str:
    names = {
        0x01: "BOOLEAN",
        0x02: "INTEGER",
        0x03: "BIT STRING",
        0x04: "OCTET STRING",
        0x05: "NULL",
        0x06: "OBJECT IDENTIFIER",
        0x0C: "UTF8String",
        0x13: "PrintableString",
        0x14: "TeletexString",
        0x16: "IA5String",
        0x17: "UTCTime",
        0x18: "GeneralizedTime",
        0x1E: "BMPString",
        0x30: "SEQUENCE",
        0x31: "SET",
    }
    if tag in names:
        return names[tag]
    if (tag & 0xC0) == 0x80:
        return f"CONTEXT [{tag & 0x1F}]"
    return f"TAG 0x{tag:02X}"


def parse_der(
    buf: bytes, offset: int = 0, end: Optional[int] = None, depth: int = 0
) -> Asn1Node:
    """Recursively parse a DER-encoded ASN.1 TLV node with depth & bounds checks."""
    limit = len(buf) if end is None else end
    if depth > 24 or offset >= limit:
        raise ValueError("ASN.1 DER bounds or recursion depth exceeded.")

    start = offset
    tag = buf[offset]
    offset += 1
    constructed = (tag & 0x20) != 0

    # Handle high-tag-number form (tag bits 4..0 == 0x1F) if present.
    if (tag & 0x1F) == 0x1F:
        while offset < limit:
            b = buf[offset]
            offset += 1
            if (b & 0x80) == 0:
                break

    if offset >= limit:
        raise ValueError("Unexpected end of ASN.1 DER header.")

    length = buf[offset]
    offset += 1
    if length & 0x80:
        n_bytes = length & 0x7F
        if n_bytes == 0 or n_bytes > 4 or offset + n_bytes > limit:
            raise ValueError("Unsupported or truncated ASN.1 DER length.")
        length = int.from_bytes(buf[offset : offset + n_bytes], "big")
        offset += n_bytes

    content_start = offset
    content_end = offset + length
    if content_end > limit:
        raise ValueError("ASN.1 DER element extends past buffer end.")

    node = Asn1Node(
        tag=tag,
        label=tag_label(tag),
        constructed=constructed,
        start=start,
        end=content_end,
        length=length,
        raw=buf[start:content_end],
        value=buf[content_start:content_end],
    )
    if constructed:
        cur = content_start
        while cur < content_end:
            child = parse_der(buf, cur, content_end, depth + 1)
            node.children.append(child)
            cur = child.end
    return node


def _decode_asn1_string(node: Asn1Node) -> str:
    if node.tag == 0x1E:
        return node.value.decode("utf-16-be", errors="replace")
    return node.value.decode("utf-8", errors="replace")


def parse_asn1_time(node: Asn1Node) -> datetime:
    text = node.value.decode("ascii", errors="strict").strip()
    if node.tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
        yy = int(text[0:2])
        yyyy = 1900 + yy if yy >= 50 else 2000 + yy
        return datetime(
            yyyy,
            int(text[2:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            tzinfo=timezone.utc,
        )
    # GeneralizedTime: YYYYMMDDHHMMSSZ
    return datetime(
        int(text[0:4]),
        int(text[4:6]),
        int(text[6:8]),
        int(text[8:10]),
        int(text[10:12]),
        int(text[12:14]),
        tzinfo=timezone.utc,
    )


def parse_dn(seq_node: Asn1Node) -> str:
    parts: List[str] = []
    for set_node in seq_node.children:
        for pair in set_node.children:
            if len(pair.children) >= 2:
                oid = decode_oid(pair.children[0].value)
                val = _decode_asn1_string(pair.children[1])
                parts.append(f"{OIDS.get(oid, oid)}={val}")
    return ", ".join(parts)


def parse_key_usage(bit_str_node: Asn1Node) -> List[str]:
    if not bit_str_node.value:
        return []
    unused = bit_str_node.value[0]
    raw_bits = bit_str_node.value[1:]
    total_bits = len(raw_bits) * 8 - unused
    bit_val = int.from_bytes(raw_bits, "big") if raw_bits else 0
    names = [
        "digitalSignature",
        "nonRepudiation",
        "keyEncipherment",
        "dataEncipherment",
        "keyAgreement",
        "keyCertSign",
        "cRLSign",
        "encipherOnly",
        "decipherOnly",
    ]
    shift_base = len(raw_bits) * 8 - 1
    out: List[str] = []
    for idx in range(min(len(names), max(0, total_bits))):
        if (bit_val >> (shift_base - idx)) & 1:
            out.append(names[idx])
    return out


def parse_extensions(ext_seq: Optional[Asn1Node]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "sans": [],
        "ekus": [],
        "key_usage": [],
        "is_ca": False,
        "path_len": None,
        "ski": "",
        "aki": "",
    }
    if ext_seq is None:
        return result

    for ext in ext_seq.children:
        if not ext.children:
            continue
        oid = decode_oid(ext.children[0].value)
        oct_node = ext.children[-1]
        try:
            inner = parse_der(oct_node.value)
        except ValueError:
            continue

        if oid == "2.5.29.17":  # subjectAltName
            for gn in inner.children:
                t = gn.tag & 0x1F
                if t == 2:
                    result["sans"].append("DNS:" + gn.value.decode("utf-8", errors="replace"))
                elif t == 1:
                    result["sans"].append("email:" + gn.value.decode("utf-8", errors="replace"))
                elif t == 6:
                    result["sans"].append("URI:" + gn.value.decode("utf-8", errors="replace"))
                elif t == 7:
                    if len(gn.value) in (4, 16):
                        result["sans"].append("IP:" + str(ipaddress.ip_address(gn.value)))
                    else:
                        result["sans"].append("IP:" + to_hex(gn.value))
        elif oid == "2.5.29.19":  # basicConstraints
            for child in inner.children:
                if child.tag == 0x01 and child.value:
                    result["is_ca"] = child.value[0] != 0
                elif child.tag == 0x02 and child.value:
                    result["path_len"] = int.from_bytes(child.value, "big")
        elif oid == "2.5.29.15":  # keyUsage
            result["key_usage"] = parse_key_usage(inner)
        elif oid == "2.5.29.37":  # extKeyUsage
            for child in inner.children:
                e_oid = decode_oid(child.value)
                result["ekus"].append(OIDS.get(e_oid, e_oid))
        elif oid == "2.5.29.14":  # subjectKeyIdentifier
            result["ski"] = to_hex(inner.value)
        elif oid == "2.5.29.35":  # authorityKeyIdentifier
            for child in inner.children:
                if (child.tag & 0x1F) == 0:
                    result["aki"] = to_hex(child.value)
    return result


def extract_rsa_key_bits(spki_bit_str: Asn1Node) -> Optional[int]:
    try:
        raw = spki_bit_str.value[1:]  # skip unused-bits octet
        rsa_seq = parse_der(raw)
        modulus = int.from_bytes(rsa_seq.children[0].value, "big")
        return modulus.bit_length()
    except Exception:
        return None


def compute_spki_pin(spki_raw: bytes) -> Tuple[str, str]:
    """Compute OpenSSL-matching SPKI pin-sha256 and curl --pinnedpubkey token."""
    digest = hashlib.sha256(spki_raw).digest()
    b64 = base64.b64encode(digest).decode("ascii")
    return f'pin-sha256="{b64}"', f"sha256//{b64}"


def extract_der_blocks(data: Union[bytes, str]) -> List[bytes]:
    """Extract one or more X.509 DER certificates from PEM text, Base64, or raw DER bytes."""
    if isinstance(data, (bytes, bytearray)):
        raw_bytes = bytes(data)
        if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
            text = raw_bytes.decode("ascii", errors="ignore")
        elif raw_bytes.startswith(b"\x30"):
            return [raw_bytes]
        else:
            text = raw_bytes.decode("ascii", errors="ignore")
    else:
        text = str(data or "")

    blocks: List[bytes] = []
    for match in PEM_BLOCK_RE.finditer(text):
        b64_clean = re.sub(r"\s+", "", match.group(1))
        blocks.append(base64.b64decode(b64_clean))

    if not blocks:
        stripped = text.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=\s]{64,}", stripped):
            blocks.append(base64.b64decode(re.sub(r"\s+", "", stripped)))

    if not blocks:
        raise ValueError("No PEM CERTIFICATE block or DER certificate detected.")
    return blocks


def parse_single_cert(
    der: bytes, now_utc: Optional[datetime] = None
) -> Tuple[Dict[str, Any], Asn1Node]:
    """Parse one DER-encoded X.509 certificate and evaluate SC-081 & PQC readiness."""
    root = parse_der(der)
    if root.tag != 0x30 or len(root.children) < 3:
        raise ValueError("Invalid X.509 Certificate SEQUENCE structure.")

    tbs = root.children[0]
    idx = 0
    version = 1
    if tbs.children and tbs.children[0].tag == 0xA0:
        version = int.from_bytes(tbs.children[0].children[0].value, "big") + 1
        idx += 1

    serial_hex = to_hex(tbs.children[idx].value)
    idx += 1
    sig_oid = decode_oid(tbs.children[idx].children[0].value)
    idx += 1
    issuer = parse_dn(tbs.children[idx])
    idx += 1
    validity = tbs.children[idx]
    not_before = parse_asn1_time(validity.children[0])
    not_after = parse_asn1_time(validity.children[1])
    idx += 1
    subject = parse_dn(tbs.children[idx])
    idx += 1
    spki = tbs.children[idx]
    idx += 1

    pub_alg_oid = decode_oid(spki.children[0].children[0].value)
    pub_param_oid = ""
    if len(spki.children[0].children) > 1 and spki.children[0].children[1].tag == 0x06:
        pub_param_oid = decode_oid(spki.children[0].children[1].value)
    rsa_bits = (
        extract_rsa_key_bits(spki.children[1])
        if pub_alg_oid == "1.2.840.113549.1.1.1"
        else None
    )

    ext_seq: Optional[Asn1Node] = None
    for child in tbs.children[idx:]:
        if child.tag == 0xA3 and child.children:
            ext_seq = child.children[0]
            break
    exts = parse_extensions(ext_seq)

    sha256_fp = to_hex(hashlib.sha256(der).digest())
    sha1_fp = to_hex(hashlib.sha1(der).digest())
    spki_pin, curl_pin = compute_spki_pin(spki.raw)

    lifetime_days = int(round((not_after - not_before).total_seconds() / 86400.0))
    ref_now = now_utc or datetime.now(timezone.utc)
    days_remaining = int(round((not_after - ref_now).total_seconds() / 86400.0))

    pqc_label = PQC_OIDS.get(pub_alg_oid) or PQC_OIDS.get(sig_oid) or ""
    is_pqc = bool(pqc_label)

    if exts["is_ca"]:
        cab_status = "CA_CERT"
    elif lifetime_days > 398:
        cab_status = "EXCEEDS_398D_LEGACY_LIMIT"
    elif lifetime_days > 200:
        cab_status = "EXCEEDS_2026_200D_LIMIT"
    elif lifetime_days > 100:
        cab_status = "EXCEEDS_2027_100D_LIMIT"
    elif lifetime_days > 47:
        cab_status = "EXCEEDS_2029_47D_TARGET"
    else:
        cab_status = "COMPLIANT_47D"

    findings: List[Dict[str, str]] = []
    if sig_oid in ("1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5"):
        findings.append(
            {
                "severity": "CRITICAL",
                "message": f"Deprecated hash in signature ({OIDS.get(sig_oid, sig_oid)}): Rejected by modern TLS clients.",
            }
        )
    if rsa_bits is not None and rsa_bits < 2048:
        findings.append(
            {
                "severity": "CRITICAL",
                "message": f"Weak RSA modulus ({rsa_bits}-bit): Minimum required is 2048-bit.",
            }
        )
    if not exts["is_ca"]:
        if lifetime_days > 398:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "message": f"Validity ({lifetime_days}d) violates CA/B Forum 398-day maximum for public TLS certificates.",
                }
            )
        elif lifetime_days > 200:
            findings.append(
                {
                    "severity": "WARN",
                    "message": f"Validity ({lifetime_days}d) exceeds CA/B Forum SC-081 200-day cap (2026 milestone); automate ACME renewal.",
                }
            )
        elif lifetime_days > 100:
            findings.append(
                {
                    "severity": "INFO",
                    "message": f"Validity ({lifetime_days}d) passes 200-day cap but exceeds the 100-day (2027) and 47-day (2029) targets.",
                }
            )
        elif lifetime_days > 47:
            findings.append(
                {
                    "severity": "INFO",
                    "message": f"Validity ({lifetime_days}d) passes 100-day cap but exceeds the 47-day (2029) automation target.",
                }
            )
        else:
            findings.append(
                {
                    "severity": "PASS",
                    "message": f"Validity ({lifetime_days}d) is ready for CA/B Forum SC-081 47-day automated lifecycles.",
                }
            )
        if not exts["sans"]:
            findings.append(
                {
                    "severity": "HIGH",
                    "message": "No Subject Alternative Name (SAN) extension: Modern TLS clients reject CN-only leaf certificates.",
                }
            )

    if is_pqc:
        findings.append(
            {
                "severity": "PASS",
                "message": f"Post-Quantum signature/key OID detected: {pqc_label}.",
            }
        )
    else:
        bits_suffix = f" {rsa_bits}-bit" if rsa_bits else ""
        findings.append(
            {
                "severity": "INFO",
                "message": (
                    f"Classical public-key algorithm ({OIDS.get(pub_alg_oid, pub_alg_oid)}{bits_suffix}): "
                    "Not quantum-resistant; pair with hybrid X25519MLKEM768 key exchange and plan FIPS 204 ML-DSA migration."
                ),
            }
        )

    cert_info = {
        "version": version,
        "serial_hex": serial_hex,
        "issuer": issuer,
        "subject": subject,
        "self_signed": issuer == subject,
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lifetime_days": lifetime_days,
        "days_remaining": days_remaining,
        "sig_alg_oid": sig_oid,
        "sig_alg": OIDS.get(sig_oid, sig_oid),
        "pubkey_alg_oid": pub_alg_oid,
        "pubkey_alg": OIDS.get(pub_alg_oid, pub_alg_oid)
        + (f" ({rsa_bits}-bit)" if rsa_bits else ""),
        "pubkey_curve": OIDS.get(pub_param_oid, pub_param_oid) or "-",
        "rsa_bits": rsa_bits,
        "extensions": exts,
        "sha256": sha256_fp,
        "sha1": sha1_fp,
        "spki_pin": spki_pin,
        "curl_pinnedpubkey": curl_pin,
        "is_pqc": is_pqc,
        "pqc_label": pqc_label or "Classical (Non-PQC)",
        "cab_status": cab_status,
        "findings": findings,
    }
    return cert_info, root


def inspect_certificates(
    data: Union[bytes, str], now_utc: Optional[datetime] = None
) -> Tuple[Dict[str, Any], List[Asn1Node]]:
    """Inspect a PEM bundle or DER certificate and validate chain linkage."""
    blocks = extract_der_blocks(data)
    certs: List[Dict[str, Any]] = []
    trees: List[Asn1Node] = []
    for der in blocks:
        cert_info, tree = parse_single_cert(der, now_utc=now_utc)
        certs.append(cert_info)
        trees.append(tree)

    chain_checks: List[Dict[str, str]] = []
    if len(certs) == 1:
        msg = (
            "Single self-signed certificate (Issuer equals Subject)."
            if certs[0]["self_signed"]
            else "Single leaf/intermediate certificate loaded. Provide full PEM bundle to validate chain linkage."
        )
        chain_checks.append({"severity": "INFO", "message": msg})
    else:
        for idx in range(len(certs) - 1):
            child = certs[idx]
            parent = certs[idx + 1]
            dn_match = child["issuer"] == parent["subject"]
            c_aki = child["extensions"]["aki"]
            p_ski = parent["extensions"]["ski"]
            aki_match = (not c_aki) or (not p_ski) or (c_aki == p_ski)
            parent_ca = bool(parent["extensions"]["is_ca"])
            if dn_match and aki_match and parent_ca:
                chain_checks.append(
                    {
                        "severity": "PASS",
                        "message": f"Link #{idx + 1} -> #{idx + 2} VALID: Issuer DN, AKI/SKI, and BasicConstraints cA=TRUE verified.",
                    }
                )
            else:
                issues = []
                if not dn_match:
                    issues.append("Issuer DN != parent Subject DN")
                if not aki_match:
                    issues.append("AKI != parent SKI")
                if not parent_ca:
                    issues.append("Parent missing BasicConstraints cA=TRUE")
                chain_checks.append(
                    {
                        "severity": "CRITICAL",
                        "message": f"Link #{idx + 1} -> #{idx + 2} BROKEN: {'; '.join(issues)}.",
                    }
                )

    return {"count": len(certs), "certificates": certs, "chain_checks": chain_checks}, trees


def format_asn1_tree(node: Asn1Node, indent: int = 0) -> str:
    prefix = "  " * indent
    detail = ""
    if node.tag == 0x06:
        oid = decode_oid(node.value)
        label = OIDS.get(oid)
        detail = f" {oid}" + (f" ({label})" if label else "")
    elif node.tag in (0x0C, 0x13, 0x16, 0x17, 0x18):
        detail = f" {_decode_asn1_string(node)!r}"
    elif node.tag == 0x02 and node.length <= 16:
        detail = f" 0x{to_hex(node.value, sep='')}"
    elif node.tag == 0x01 and node.value:
        detail = f" {'TRUE' if node.value[0] else 'FALSE'}"

    lines = [f"{prefix}{node.label} (tag=0x{node.tag:02X}, len={node.length}){detail}"]
    for child in node.children:
        lines.append(format_asn1_tree(child, indent + 1))
    return "\n".join(lines)


def format_csv_report(bundle: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "cert_index",
            "subject",
            "issuer",
            "not_before",
            "not_after",
            "lifetime_days",
            "cab_status",
            "pubkey_alg",
            "sig_alg",
            "pqc_label",
            "spki_pin",
            "sha256",
            "sans",
        ]
    )
    for idx, cert in enumerate(bundle["certificates"], start=1):
        writer.writerow(
            [
                idx,
                cert["subject"],
                cert["issuer"],
                cert["not_before"],
                cert["not_after"],
                cert["lifetime_days"],
                cert["cab_status"],
                cert["pubkey_alg"],
                cert["sig_alg"],
                cert["pqc_label"],
                cert["spki_pin"],
                cert["sha256"],
                " | ".join(cert["extensions"]["sans"]),
            ]
        )
    return buf.getvalue()


def format_text_report(
    bundle: Dict[str, Any], trees: Optional[Sequence[Asn1Node]] = None, show_tree: bool = False
) -> str:
    lines: List[str] = [f"Certificates Parsed: {bundle['count']}"]
    for idx, cert in enumerate(bundle["certificates"], start=1):
        lines.extend(
            [
                "",
                f"=== Certificate #{idx} (X.509 v{cert['version']}) ===",
                f"Subject:      {cert['subject']}",
                f"Issuer:       {cert['issuer']}",
                f"Validity:     {cert['not_before']} -> {cert['not_after']} ({cert['lifetime_days']}d | {cert['cab_status']})",
                f"Public Key:   {cert['pubkey_alg']} | Curve/Param: {cert['pubkey_curve']}",
                f"Signature:    {cert['sig_alg']} ({cert['sig_alg_oid']})",
                f"PQC Status:   {cert['pqc_label']}",
                f"SPKI Pin:     {cert['spki_pin']}  (curl: {cert['curl_pinnedpubkey']})",
                f"SHA-256:      {cert['sha256']}",
                f"SANs:         {', '.join(cert['extensions']['sans']) or '-'}",
                f"BasicConstr:  cA={cert['extensions']['is_ca']} pathLen={cert['extensions']['path_len']}",
            ]
        )
        if cert["extensions"]["key_usage"]:
            lines.append(f"KeyUsage:     {', '.join(cert['extensions']['key_usage'])}")
        if cert["extensions"]["ekus"]:
            lines.append(f"ExtKeyUsage:  {', '.join(cert['extensions']['ekus'])}")
        lines.append("Findings:")
        for finding in cert["findings"]:
            lines.append(f"  [{finding['severity']}] {finding['message']}")
        if show_tree and trees and idx - 1 < len(trees):
            lines.append("ASN.1 DER Tree:")
            lines.append(format_asn1_tree(trees[idx - 1], indent=1))
    lines.append("")
    lines.append("Chain Validation:")
    for chk in bundle["chain_checks"]:
        lines.append(f"  [{chk['severity']}] {chk['message']}")
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="x509-pqc-pin",
        description=(
            "Offline ASN.1 DER X.509 certificate parser, OpenSSL-matching SPKI pin-sha256 "
            "generator, CA/B Forum SC-081 lifetime auditor, and NIST FIPS 204/205 PQC OID detector."
        ),
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        help="Optional path to .pem/.crt/.cer/.der file (reads stdin if omitted or '-').",
    )
    parser.add_argument(
        "--file",
        "-f",
        dest="file_path",
        help="Path to PEM or DER certificate file.",
    )
    parser.add_argument(
        "--sample",
        choices=sorted(SAMPLES.keys()),
        help="Run against a built-in synthetic certificate sample.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON report.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Output RFC 4180 CSV report.",
    )
    parser.add_argument(
        "--pin-only",
        action="store_true",
        help="Print only OpenSSL-matching SPKI pin-sha256 lines (one per certificate).",
    )
    parser.add_argument(
        "--tree",
        action="store_true",
        help="Include indented ASN.1 DER TLV structure dump in text output.",
    )
    parser.add_argument(
        "--now",
        help="Optional UTC reference date (YYYY-MM-DD) for deterministic days_remaining calculation.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    modes = sum(bool(x) for x in (args.json, args.csv, args.pin_only))
    if modes > 1:
        parser.error("Choose at most one of --json, --csv, or --pin-only.")

    now_utc: Optional[datetime] = None
    if args.now:
        now_utc = datetime.strptime(args.now, "%Y-%m-%d").replace(tzinfo=timezone.utc)

    source_path = args.file_path or args.input_file
    if args.sample:
        raw_input: Union[bytes, str] = SAMPLES[args.sample]
    elif source_path and source_path != "-":
        path = Path(source_path)
        if not path.is_file():
            print(f"error: file not found: {source_path}", file=sys.stderr)
            return 2
        raw_input = path.read_bytes()
    else:
        if sys.stdin.isatty():
            parser.error("Provide --file PATH, --sample NAME, or pipe PEM/DER bytes on stdin.")
        stdin_buf = getattr(sys.stdin, "buffer", None)
        raw_input = stdin_buf.read() if stdin_buf is not None else sys.stdin.read()

    try:
        bundle, trees = inspect_certificates(raw_input, now_utc=now_utc)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(bundle, indent=2, ensure_ascii=False))
    elif args.csv:
        sys.stdout.write(format_csv_report(bundle))
    elif args.pin_only:
        for cert in bundle["certificates"]:
            print(cert["spki_pin"])
    else:
        sys.stdout.write(format_text_report(bundle, trees=trees, show_tree=args.tree))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
