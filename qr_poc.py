"""
Proof of concept: the EMV QR checksum (CRC) detects accidental damage but does
not stop deliberate tampering, because anyone can recompute it.

ETHICS (proposal Section 3.7): this script uses ONLY fictitious merchant data in
an EMV-style tag-length-value (TLV) payload built here. It does not read, scan,
generate or modify any real merchant's QR code, and it contacts no payment system.
The merchant-account template below is a generic mock, NOT the real Bangla QR
template; check field details against the EMVCo MPM specification before citing.

Usage:  python qr_poc.py
"""


def tlv(tag, value):
    """Encode one EMV QR field: 2-digit tag, 2-digit length, value."""
    return f"{tag}{len(value):02d}{value}"


def crc16_ccitt(data: str) -> str:
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF), as used by EMV QR tag 63."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return f"{crc:04X}"


def build_payload(merchant_id, name, city):
    """Static merchant-presented payload with fictitious data."""
    account = tlv("00", "bd.example.mock") + tlv("01", merchant_id)
    body = (
        tlv("00", "01")          # payload format indicator
        + tlv("01", "11")        # point of initiation: 11 = static
        + tlv("26", account)     # merchant account information (mock template)
        + tlv("52", "5411")      # merchant category code (grocery)
        + tlv("53", "050")       # currency: 050 = BDT
        + tlv("58", "BD")        # country
        + tlv("59", name)        # merchant name
        + tlv("60", city)        # city
        + "6304"                 # CRC tag + length; CRC covers everything up to here
    )
    return body + crc16_ccitt(body)


def parse(payload):
    """Parse top-level TLV fields into a dict."""
    fields, i = {}, 0
    while i < len(payload):
        tag, length = payload[i:i + 2], int(payload[i + 2:i + 4])
        fields[tag] = payload[i + 4:i + 4 + length]
        i += 4 + length
    return fields


def crc_valid(payload):
    return crc16_ccitt(payload[:-4]) == payload[-4:]


def show(label, payload):
    f = parse(payload)
    acct = parse(f["26"])
    print(f"{label}\n  payload : {payload}\n  merchant: {f['59']} / account {acct['01']}"
          f"\n  CRC     : {'VALID' if crc_valid(payload) else 'INVALID'}\n")


if __name__ == "__main__":
    original = build_payload("MOCK0001", "RAHIM STORE", "DHAKA")
    show("1. Original (fictitious) merchant payload", original)

    # Accidental damage: one character changes, CRC not updated -> detected
    damaged = original.replace("MOCK0001", "MOCK0007")
    show("2. Accidental change without CRC update", damaged)

    # Deliberate tampering: attacker changes the account AND recomputes the CRC.
    # Keeping the merchant name means the app still shows 'RAHIM STORE'.
    tampered = build_payload("MOCK9999", "RAHIM STORE", "DHAKA")
    show("3. Deliberate tampering with recomputed CRC", tampered)

    print("Result: the CRC catches case 2 but accepts case 3. It is an error check, "
          "not authentication,\nso it cannot defend against payee substitution "
          "(STRIDE: Tampering/Spoofing on D0).")
