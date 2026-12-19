# Jumpcheck brand (working, 2026-12-06)

Status: cycle 1. The name is a working name; its trademark check is not finished.

## Brief

- **What it is:** access evidence your customer, your vendor and your auditor can each verify, without trusting each
  other or you. A small jump node, approver-signed tickets bound to the person's key, and a witnessed log that
  verifies offline with standard tools.
- **Audience:** OT security leads, machine builders' service managers, MSP owners, auditors and certification bodies
  in the Benelux; technical, sceptical, allergic to marketing.
- **Attributes:** verifiable (it can be checked, not just believed), plain (small, honest, no theatre), industrial
  (belongs next to a control cabinet, not on a SaaS landing page).
- **Must NOT look like:** a shield, padlock or key (the whole category); purple, violet or cyan-on-navy SaaS identity;
  neon accents on near-black (hacker aesthetic); a generic "verified" badge (check in a circle).

## Category map (scan 2026-12-06, `scan.json`)

| Cluster | Who | Signal |
|---|---|---|
| Purple and violet | Teleport (#512FC9), StrongDM/Delinea (#231556 plus neon), Tosibox (#5226EF plus lime), Dispel (#7554DA) | the crowded centre of access tooling |
| Cyan or electric blue on navy | Xage (#24C3F9 on #081F2F), CyberArk/Palo Alto (#00C0E8), SSH (#001AFF) | identity and zero-trust |
| Orange with navy | WALLIX (#F37324 on #172542), Palo Alto orange | European PAM |
| Multi-colour or magenta | Claroty (#E20AB7), Cyolo (yellow, lime, teal) | OT platforms |

Shapes in the category: shields, locks, keys, X marks, hexagons, abstract network blobs. Nobody uses green, nobody
uses an evidence or inspection vocabulary.

Position: deep green ink and a tag-yellow accent (inspection tags, calibration stickers, the colour of a checked
item on a plant floor), a mark built from the product's own structure (checked hops, a log), never a lock.

## Concepts (cycle 1)

| File | Idea |
|---|---|
| `concepts/a-landing.svg` | a hop that lands in a check: one stroke, take-off dot |
| `concepts/b-tri-seal.svg` | a seal ring with three parties around a check |
| `concepts/c-merkle-tick.svg` | a check built from log nodes: two hops joined at the checked node |
| `concepts/d-tag.svg` | an inspection tag with a check knocked out |

## Reviews (cycle 1) and master (cycle 2)

Two independent reviews (design by pixels, technical by SVG source) converged: concept C is the only ownable mark
(evidence as a chain of checked hops; reads at 24 px; the yellow does real work); B is the generic verified badge and
is retired; D is the stock tag icon, kept only as an idea for a container; A loses its jump cue below 32 px. Work-list
applied in cycle 2: equal end nodes, optical centring, the checked node as the focal point with a ring (also fixes
yellow on paper, 1.69:1, which cannot carry a shape alone), its own dark variant, `aria-label="Jumpcheck"`.

**Master: `mark.svg` (light) and `mark-dark.svg`** = concept C3: stroke 9, end nodes r7.5, checked node r10 in tag
yellow with a 3-unit ring in the ink green. Reads down to 16 px on both grounds. The tile (`concepts/c4-tile.svg`) is
the container for app icons and favicon, to be redrawn from the master geometry.

## Palette (palette_check 2026-12-06)

| Role | Light | Dark | Notes |
|---|---|---|---|
| ink (text) | #16211D | #E6EBE7 | 14.3:1 and 13.7:1 on paper |
| brand green | #1F5C46 | #6FBF9A | 6.8:1 on light paper (text-safe); 7.6:1 on dark paper |
| tag yellow (checked) | #E2B33C | #E2B33C | 1.7:1 on light paper: fill only, always on or ringed by green (4.0:1); 8.5:1 on dark paper |
| paper | #EDEFEA | #16211D | cool off-white, not cream |
| failure (UI only, SQ8) | #A3332B | #F08A80 | 5.9:1 on light paper, 6.8:1 on dark; fill #F6E3E0 / #3A2522. Only 1.14:1 against brand green: always with the word and a non-round shape, never colour alone |

Colour-blind: every pair keeps Delta E above 20 under protan, deutan and tritan simulation; yellow never carries
meaning alone (it is always the ringed node).

## Wordmark, motto and lockup (cycle 3)

- Typeface: **B612** (Airbus cockpit-display face, OFL 1.1), bold for the wordmark, regular for the motto; glyph check
  for Dutch and French accents and the euro sign: none missing. See `fonts/README.md`.
- Motto: **Every jump, checked.** (operator, 2026-12-06). The long pitch stays the descriptor.
- Lockup: `lockup-light.svg`, `lockup-dark.svg` (lowercase wordmark), `lockup-light-cap.svg` (capitalised), text
  outlined; live-text sources `*-src.svg` kept for re-typesetting. Mark at 2.5x beside the wordmark, motto under it.
- Decided 2026-12-06: lowercase wordmark; master mark adopted (the arch, cycle 8).

## Cycle 4 to 7: the stone arch (2026-12-06)

The operator rejected the node marks (C3: "too generic, looks like generic git clone") and then two rounds of
alternatives (j-seal, ticket, tamper seal, hop gate; spirit level, three-way overlap, gap jump). The keystone arch
was chosen and refined over three rounds (`keystone/`, sheets 5 and 6): the operator picked the **two-party stone
arch** (v1) and asked for an optimisation pass.

**Candidate master: `arch/arch-teal.svg` and `arch/arch-teal-dark.svg`** (generated by `arch/gen.py`): a round stone
arch whose left stones and pier are brand green (one party), right stones and pier teal (the other party), held
together by a yellow keystone ringed in green (the approval). Meaning: no passage without the approval that both
sides lean on. Joints 3 degrees; springing line at y 33; keystone lifted 4 units above the extrados.

| Role | Light | Dark |
|---|---|---|
| party A (brand green) | #1F5C46 | #5FAE8C |
| party B (teal) | #2A7F78 | #7FCBC3 |
| keystone | #E2B33C ringed #1F5C46 | #E2B33C ringed by the dark paper |

Teal against brand green: Delta E 17.2 normal, 15.6 or more under all three colour-blind simulations; the parties
are also told apart by position, so colour never carries meaning alone.

Lockups: `arch-lockup-light.svg`, `arch-lockup-dark.svg` (lowercase B612 wordmark, motto under it). The C3 node mark
and its lockups are superseded.

## Cycle 8: arch against corbel, final master (2026-12-06)

The operator asked for the same optimisation of the corbel and a comparison. Best corbel: `corbel/c3-keycap.svg`
(three steps, keystone-shaped capstone). Two independent reviews both chose the **arch**: design 8.0 against 6.4
(the corbel reads as stairs, toy blocks or a letter A at 24 px, and its capstone floats); technical: the arch is one
connected silhouette, the corbel seven tiles whose 2-unit gaps fuse below 32 px. Strongest case for the corbel: the
more ownable silhouette, usable as a large illustration.

Review fixes applied (`arch/gen2.py`): a **small cut** for 32 px and below (`mark-small.svg`, solid halves, no
joints); keystone wider and 5 units above the arch; mark shifted down 1 unit; party B teal darkened to **#246B6E**
(luminance 0.12 against the green's 0.08, was 0.17; Delta E 17 normal, 8 under tritan, so position carries the
parties, never colour alone); dark party B **#6DBBB5**.

**Final master:** `mark.svg`, `mark-dark.svg` (large), `mark-small.svg`, `mark-small-dark.svg`; lockups
`lockup-light.svg`, `lockup-dark.svg`. Earlier marks stay in `concepts*/`, `keystone/`, `corbel/` as history.

## Adopted and derived (2026-12-06)

The operator adopted the arch ("go with the arch"). Derived by `icons/gen_icons.py` from the master:
- Android adaptive: `icons/android-foreground.svg` (small cut, 56 dp inside the 66 dp safe zone),
  `android-background.svg` (paper), `android-monochrome.svg` (one colour; the keystone separated by a 2-unit gap
  from a shrunk keystone, since cairosvg does not apply masks reliably); PNGs at 432 px.
- iOS: `icons/ios-1024.png` (paper ground, no transparency, no corner mask).
- Web: `icons/favicon.svg` (small cut, dark variant by `prefers-color-scheme`), `icons/favicon.ico` (16, 32, 48),
  `icons/apple-touch-icon.png` (180).
- Social preview: `social-preview.png` (1280x640) from `lockup-light-transparent.svg`; GitHub has no API for it:
  the operator uploads it in Settings, General, Social preview.

Keystone as the dot of the j (operator question): `icons/keystone_j.py` builds the wordmark with the j's dot
contour removed and a keystone in its place (`wordmark-keystone-*.svg`). Beside the arch it repeats the keystone and
competes with it (`compare-j.png`). **Decided (operator, 2026-12-06):** the plain j wherever the arch is present
(lockup, social card); the keystone j only where the wordmark stands alone (README header, docs, CLI banner, narrow
spaces). Wordmark stays lowercase.

## Changelog
- 2026-12-06: brief, category map, name check, cycle 1 concepts; reviews; cycle 2 master (C3) and palette; cycle 3 typeface, motto, lockup; cycles 4-7 stone arch (C3 superseded); cycle 8 arch beats corbel, final master and small cut; adopted; icons, favicon, social card; keystone-j wordmark; usage rule decided.
- 2026-12-06: failure token for the product UI (decision SQ8, docs/decisions/2026-12-06-operator-and-auditor-screens.md).
