# Project log

## 30 Nov 2026
- DFD v1.0 finalised and checked against three public sources (PKSF guide, BB Payment Systems Report 2025, EMVCo MPM v1.1): 17 of 19 elements confirmed directly, 2 inferred (see dfd/dfd_notes.md).
- P1 renamed "Acquirer bank system"; flow 1 reversed (D1 -> P1).
- ATT&CK pinned to Mobile v20.1 (13 Oct 2026); Excel file archived in data/attack/.

## 1 Dec 2026: pilot on D0 and F4 (6 items)
- Coders trained on the codebook (Appendix A.2), including two clarifications:
  1. Denial of service includes physical damage or covering that prevents legitimate use, not only overloading a server.
  2. A threat is assigned to the element where the attacker acts, not where the effect appears.
- Coders A and B coded independently: kappa = 0.67 (5 of 6 agree; threshold 0.6 met).
- Disagreement: F4-I. Coder B counts malware leaking customer data during the scan; coder A places this inside the phone (P2). To be resolved by member C and revisited when P2 is coded.
