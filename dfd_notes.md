# DFD v1.0 source check (30 Nov 2026)

Sources: PKSF Bangla QR guide v1.0 (BB PSD circular 01/2021 on p.13);
BB Payment Systems Report 2025 (PSR); EMVCo MPM spec v1.1, Nov 2020 (EMVCo)

ok = written in the source; partly = inferred from the source

```
E1 Customer         - ok     - p.4 (5.2), p.6 (6.2)
E2 Merchant         - ok     - p.4 (5.2), p.6 (6.3)
D0 Printed QR       - ok     - p.3 (4.1), p.6; EMVCo p.14, p.20-21
P1 Acquirer system  - ok     - p.4 (5.1), p.5 (6.1)
D1 Merchant account - ok     - p.5 (6.0)
P2 Payment app      - ok     - p.4 (5.2), p.6 (6.2)
P3 Issuer + NPSB    - ok     - PSR p.11 (2.6), p.26 (4.2: routed through NPSB)
D2 Ledger           - partly - p.4 (5.3)

1  account details  - ok     - EMVCo p.12 (acquirer checks merchant account info); p.4 (5.1)
2  QR made          - ok     - p.4 (5.1), p.11 (8.1)
3  put up           - ok     - p.4 (5.2), p.11 (8.1)
4  scan             - ok     - p.4 (5.2), p.6 (6.2)
5  login, PIN       - ok     - p.4 (5.5), p.6
6  pay request      - ok     - EMVCo p.13 (Fig 2.1 step 3); p.4 (5.2)
7  record           - partly - p.4 (5.3)
8  settle           - ok     - p.4 (5.3); PSR p.27 (instant from 15 Dec 2025)
9  result           - ok     - EMVCo p.12-13 (network informs consumer); p.4 (5.2)
10 confirm          - ok     - p.4 (5.2, 5.5)
11 notify           - ok     - p.4 (5.2, 5.4), p.11 (7.4)
```

17 ok, 2 partly (where records are stored is not described in public sources).

## Changes from v0.1

- P1 renamed: Acquirer bank system
- Flow 1 reversed: D1 -> P1
- D1 renamed: merchant account
- Flow 5 includes login

## Open

- D2 and flow 7 (record storage) still inferred
- Flow 8 simplified: EMVCo p.12 says the acquirer credits the merchant account; money reaches it via NPSB
