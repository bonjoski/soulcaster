# Recipe: Offline Provenance & Integrity Verification

> **Use Case ID:** `SOU-UC-03`  
> **Target Audience:** Consumers, System Administrators, Security Auditors  
> **Platform Mechanism:** Standalone Provenance Verifier  

---

## 1. Problem Statement

Before executing a downloaded CLI binary or deploying an artifact to production, consumers need to verify that the binary was not tampered with, that its SHA-256 matches its signed attestation, and that it originated from the expected Git repository.

---

## 2. When to Use This

Use **`soulcaster verify`** to validate a binary against its `.intoto.jsonl` attestation file offline on any machine, without requiring internet access or third-party cloud trust brokers.

---

## 3. Architecture & Dataflow

```mermaid
flowchart LR
    Binary["Downloaded Binary (bin/app)"] --> Verifier["soulcaster verify --attestation bin/app.intoto.jsonl bin/app"]
    Attestation["Attestation File (bin/app.intoto.jsonl)"] --> Verifier
    
    Verifier --> Check["1. Recompute SHA-512 & SHA-256 of Binary<br/>2. Match against Statement Subject<br/>3. Verify ML-DSA-87 DSSE Signature"]
    
    Check -->|Matches| Pass["✅ VERIFIED: Binary matches provenance perfectly"]
    Check -->|Mismatch| Fail["🚨 REJECTED: Cryptographic digest mismatch!"]
```

---

## 4. Prerequisites

1. **Soulcaster:** Version `v0.5.2+` on `$PATH`.

---

## 5. Step-by-Step Recipe

### Step 1: Verify Binary Integrity
```bash
soulcaster verify \
  --attestation bin/myapp.intoto.jsonl \
  --public-key release.mldsa87.pub \
  --cnsa2-strict \
  bin/myapp
```
Expected output includes:
```text
CRYPTO: ML-DSA-87 DSSE
[SOULCASTER] Attestation VERIFIED for bin/myapp
```
You can also inspect metadata read-only or stream an attestation from stdin (`--attestation -`):
```bash
cat bin/myapp.intoto.jsonl | soulcaster verify --attestation - --public-key release.mldsa87.pub bin/myapp
```

---

## 6. Verification & Expected Output

Simulate a tampering attack by modifying a single byte in the binary:
```bash
echo "tamper" >> bin/myapp
soulcaster verify --attestation bin/myapp.intoto.jsonl --public-key release.mldsa87.pub bin/myapp
```
Expected output:
```text
[SOULCASTER] Attestation VERIFICATION FAILED!
Subject digest mismatch: fails closed with non-zero exit code (exit 10 on cryptographic/policy failure).
```

---

## 7. Security Invariants & Blast Radius

- **Offline Independence:** Verification does not query any external network endpoint or certificate authority.

---

## 8. Troubleshooting & Common Pitfalls

- **Issue:** Attestation file format unrecognized.  
  **Remediation:** Verify that the attestation adheres to the in-toto v1 Statement specification.
