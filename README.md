# Threat Analysis of Static Merchant-Presented QR Payments under Bangla QR

CSE791 project, BRAC University: a comparative evaluation of STRIDE and MITRE ATT&CK on the static Bangla QR payment flow.
Group: Junaid Ahmed Sifat, Mrittika Devi Mati, Tahseen Hossain.

## Repository layout

| Path | Contents |
|---|---|
| `dfd/` | Data flow diagram v1.0 (`bqrFinal.png`) and its source check (`dfd_notes.md`) |
| `sources/` | Archived public documents (S01-S11) and `sources.csv` |
| `data/attack/` | Pinned MITRE ATT&CK Mobile v20.1 (Excel) |
| `data/real/` | Templates for the coded threat catalogue |
| `data/demo/` | Synthetic data to test the scripts (not results) |
| `pilot/` | Pilot calibration on D0 and flow 4: both coders' files and `agreement.csv` |
| `analysis.py` | All statistics in the analysis plan (RQ1-RQ3, Cohen's kappa) |
| `qr_poc.py` | Proof of concept: the EMV QR checksum does not authenticate the payload (fictitious data only) |
| `log.md` | Dated record of decisions and changes |

## Run

Needs Python 3.8 or newer, standard library only.

```bash
python analysis.py                                   # demo run on synthetic data
python analysis.py --data pilot --only agreement     # pilot kappa (0.67)
python analysis.py --data data/real                  # full analysis, once data/real is filled
python qr_poc.py                                     # checksum proof of concept
```

## Data format

**`threats.csv`**: one row per STRIDE threat, columns
`threat_id, element_id, trust_boundary, stride, description, attack_id, mapping, likelihood, impact, risk_round2, incident_count`.
Element IDs follow the DFD (E1, E2, P1-P3, D0-D2, F1-F11); mapping is `direct`, `partial` or `none`; likelihood and impact are 1-3.

**`attack_only.csv`**: ATT&CK Mobile techniques relevant to the flow that no STRIDE threat covers.

**`agreement.csv`**: `item, field, coder_1, coder_2` for inter-coder kappa.

## Ethics

No live payment system, merchant QR code, provider app or backend is accessed. `qr_poc.py` builds a mock EMV-style payload with fictitious merchant data.
