# Hostile-logo gate report

Target safe coverage = 0.16. Every EMITTED code was independently re-decoded by a standard decoder.

| payload | logo | outcome | ecc | max_coverage | re-decoded_ok |
|---|---|---|---|---|---|
| short_url | simple_circle | EMITTED | Q | 0.26 | YES |
| short_url | solid_dark_square | EMITTED | Q | 0.26 | YES |
| short_url | thin_rings | EMITTED | Q | 0.26 | YES |
| short_url | low_contrast | EMITTED | Q | 0.26 | YES |
| long_url | simple_circle | EMITTED | H | 0.3 | YES |
| long_url | solid_dark_square | EMITTED | H | 0.3 | YES |
| long_url | thin_rings | EMITTED | H | 0.3 | YES |
| long_url | low_contrast | EMITTED | H | 0.3 | YES |

**Emitted codes that failed re-decode (must be 0): 0**

## Decode cliff (short_url, ECC-Q, simple_circle)

| coverage | decoder |
|---|---|
| 0.1 | decodes |
| 0.15 | decodes |
| 0.2 | decodes |
| 0.25 | decodes |
| 0.3 | FAILS |
| 0.35 | FAILS |
| 0.4 | FAILS |
| 0.45 | FAILS |
| 0.5 | FAILS |
| 0.55 | FAILS |
| 0.6 | FAILS |
| 0.65 | FAILS |
| 0.7 | FAILS |

First failure at coverage **0.3** — the gate keeps emitted codes strictly below this.

## Decoder-flakiness finding
At ECC-H, OpenCV's decoder read only 0/3 of the same light overlays that ECC-Q read cleanly. The gate compensates by trying multiple ECC levels and emitting only what actually decodes — but this is direct evidence for the plan's requirement to add a SECOND independent decoder and real-phone camera tests before any pilot.

## Fail-loud test
With every rendering forced undecodable, the gate raised `LogoTooDifficult` = **True** (never returned a broken code).