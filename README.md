# x509-pqc-pin

Zero-dependency, pure-Python 3.9+ ASN.1 DER X.509 certificate parser, OpenSSL-matching SPKI `pin-sha256` generator, CA/Browser Forum Ballot SC-081 lifetime auditor (`398d` / `200d` / `100d` / `47d`), and NIST FIPS 204 (`ML-DSA`) / FIPS 205 (`SLH-DSA`) Post-Quantum OID detector.

Prefer a zero-upload interactive browser inspector with ASN.1 tree expansion and drag-and-drop `.pem`/`.der` parsing? Use the companion browser-local tool and open PQC TLS dataset on The Infosiast:
- **Browser Tool & Engineering Guide:** [Offline X.509 PEM Certificate, ASN.1 DER & Post-Quantum Readiness Inspector](https://theinfosiast.com/x509-pem-certificate-inspector/)
- **Open PQC TLS Wire-Size & OID Dataset (`CC-BY-4.0`, `CORS: *`):** [`https://theinfosiast.com/api/v1/pqc-tls-wire-sizes.json`](https://theinfosiast.com/api/v1/pqc-tls-wire-sizes.json)

## Features

- **Pure-Python ASN.1 DER TLV Parser:** Inspects single certificates or multi-cert PEM chains (`.pem`, `.crt`, `.cer`, binary `.der`, or stdin) without requiring `openssl`, `cryptography`, or `pyOpenSSL`.
- **OpenSSL-Matching SPKI Pins:** Hashes the exact DER-encoded `SubjectPublicKeyInfo` TLV slice with SHA-256 to produce both `pin-sha256="<base64>"` and `curl --pinnedpubkey sha256//<base64>` values, plus SHA-256 and SHA-1 certificate fingerprints.
- **CA/B Forum SC-081 Lifetime Checks:** Flags leaf validity windows against the `398d` legacy cap, `200d` (2026), `100d` (2027), and `47d` (2029) automation milestones.
- **Post-Quantum Cryptography OID Detection:** Detects NIST FIPS 204 `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (`2.16.840.1.101.3.4.3.17–19`) and FIPS 205 `SLH-DSA` (`2.16.840.1.101.3.4.3.20–31`) OIDs in public keys and signature algorithms.
- **Chain Linkage Validation:** Checks `Issuer DN == parent Subject DN`, `AKI == parent SKI`, and `BasicConstraints cA=TRUE` across PEM bundles.

## Quick Start

```bash
# Inspect a local PEM chain or binary DER certificate
python x509_pqc_pin.py --file fullchain.pem

# Print only SPKI pin-sha256 lines (ideal for CI/CD and pinning checks)
python x509_pqc_pin.py --file leaf.pem --pin-only

# Export JSON or CSV audit reports
python x509_pqc_pin.py --file fullchain.pem --json
python x509_pqc_pin.py --file fullchain.pem --csv > certs.csv

# Inspect ASN.1 DER TLV structure on a built-in FIPS 204 ML-DSA-65 sample
python x509_pqc_pin.py --sample pqc_mldsa65 --tree
```

Or install locally as an editable console script:

```bash
pip install --no-build-isolation --no-deps -e .
x509-pqc-pin --sample chain_2cert
```

## Running Unit Tests

```bash
python -m unittest discover -s tests -v
```

## License & Author

Licensed under the **Apache License 2.0** (`LICENSE`).
Written and prepared by [Kshitij Gupta](https://www.linkedin.com/in/kshitij-gupta-855535134/) at [The Infosiast](https://theinfosiast.com/).
