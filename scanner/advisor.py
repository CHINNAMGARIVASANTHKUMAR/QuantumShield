"""Quantum-risk knowledge base, replacement advice, data-sensitivity and Mosca-style estimate (assumptions, not measurements)."""
ADV = {  # algorithm -> (quantum status, replacement, why)
 "MD5": ("Broken today", "SHA-256 / SHA-3", "Collisions are practical now."),
 "SHA-1": ("Broken today", "SHA-256 / SHA-3", "Collision attacks are practical."),
 "RSA": ("Quantum-broken (Shor)", "ML-KEM-768 hybrid with X25519 for key exchange; ML-DSA-65 for signatures", "A large quantum computer recovers the private key."),
 "ECC": ("Quantum-broken (Shor)", "ML-KEM-768 hybrid with X25519; ML-DSA-65 or SLH-DSA signatures", "A large quantum computer recovers the private key."),
 "DES/3DES/RC4": ("Broken today", "AES-256-GCM", "Weak key or cipher, breakable classically."),
 "AES (check mode)": ("Quantum-reduced (Grover)", "AES-256-GCM (avoid CBC without MAC)", "128-bit keys lose half their strength; CBC lacks authentication."),
 "Classical key exchange": ("Recorded traffic is quantum-exposed", "Enable hybrid X25519MLKEM768 in TLS (OpenSSL 3.5+, recent nginx/Cloudflare/CDN settings)", "Traffic captured today can be decrypted later once a quantum computer exists."),
 "Plain HTTP": ("No encryption", "TLS 1.3 with hybrid X25519MLKEM768 key exchange", "Traffic is readable by anyone on the path."),
}
SHELF = {"payment": 5, "credentials": 3, "gov_id": 30, "health": 30, "pii": 15, "financial": 10}
SIGNALS = {"payment": r"card|cvv|cvc|ccnum|expiry", "credentials": r"password|passwd|otp|pin", "gov_id": r"aadhaar|aadhar|\bpan\b|ssn|passport",
           "health": r"patient|diagnos|medical|prescription", "pii": r"email|phone|mobile|dob|birth|address", "financial": r"iban|ifsc|account.?no|bank"}
SEV = {"Critical": 25, "High": 15, "Medium": 7, "Low": 3, "Info": 0}
MIGRATION_YEARS, CRQC_YEARS = 3, 10   # ASSUMPTIONS: no one knows when a cryptographically relevant quantum computer will exist
def score(findings): return max(0, 100 - sum(SEV.get(f["severity"], 0) for f in findings))
def data_value(cats):
    shelf = max((SHELF[c] for c in cats), default=0)
    w = {"payment": 30, "credentials": 20, "gov_id": 30, "health": 30, "pii": 12, "financial": 20}
    return {"categories": sorted(cats), "sensitivity": min(100, sum(w[c] for c in cats)), "shelf_life_years": shelf,
            "hndl_risk": "High" if shelf + MIGRATION_YEARS > CRQC_YEARS else ("Low" if cats else "Unknown"),
            "note": f"Heuristic from form fields/keywords only. Real monetary value is unknown. Assumes migration {MIGRATION_YEARS}y and quantum threat in {CRQC_YEARS}y (estimates)."}
def recommendations(findings):
    seen, out = set(), []
    for f in findings:
        a = ADV.get(f["algorithm"])
        if a and f["algorithm"] not in seen:
            seen.add(f["algorithm"]); out.append({"algorithm": f["algorithm"], "status": a[0], "replace_with": a[1], "why": a[2]})
    return out

def exposure(records, value_per_record, data):
    """Pure arithmetic on numbers YOU supply; nothing here is measured."""
    at = records * value_per_record
    return {"records": records, "value_per_record": value_per_record, "amount_exposed_if_decrypted": at, "counts_as_risk": data["hndl_risk"] == "High",
            "note": "records x value per record, both entered by you; not a measured or predicted loss."}

METHOD = {"formula": "score = 100 - sum of penalties per finding (floor 0). A rough indicator, not proof that a system is secure.", "penalties": SEV}
