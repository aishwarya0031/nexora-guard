# NEXORA GUARD — Brand Kit

## Positioning
- **Name:** NEXORA GUARD
- **Tagline:** *Control what your AI agents can do.*
- **Promise:** Deterministic MCP security controls — fail-closed permissions, human approvals for risky actions, changed-tool detection (tool pinning), multi-tenant isolation, and tamper-evident audit chains. Never claim reliable general prompt-injection detection.

## Palette
| Token | Hex | Usage |
| --- | --- | --- |
| `--bg` | `#070B10` | Page background |
| `--panel` | `#0B1118` | Cards, panels, sidebar |
| `--border` | `#2B3A4A` | Hairlines, dividers, strokes |
| `--text` | `#EAF2F8` | Primary text |
| `--muted` | `#8FA3B5` | Secondary / metadata text |
| `--allow` | `#2DE2B1` | Allow signal, checkpoint dot, valid audit |
| `--review` | `#F5B544` | Needs human approval / review signal |
| `--block` | `#FF5C6C` | Denied / blocked / invalid signal |

Use the **same three signal colors** (`#2DE2B1`, `#F5B544`, `#FF5C6C`) consistently across marketing animations, dashboard badges, charts, and docs.

## Typography
- **Headings / wordmark:** Space Grotesk (`700` for `NEXORA`, letter-spacing `.12em`; `500` for `GUARD`, letter-spacing `.35em`)
- **Body UI:** Inter (`400`, `500`, `600`)
- **Code / hashes / IDs:** JetBrains Mono (`400`, `500`)

## Logo Assets
- `logo-mark.svg` — shield + `N` with checkpoint gap dot (readable down to `16 px`)
- `logo-lockup-dark.svg` — primary dark-surface lockup
- `logo-lockup-light.svg` — light-surface lockup (shield unchanged, wordmark recolored)
- `logo-mono.svg` — single-color `currentColor` mark
- `favicon.svg` — rounded dark favicon tile
- `og-image.svg` — `1200×630` Open Graph card

## Usage Rules
- **Clear space:** Maintain at least `0.25×` shield height on all sides.
- **Minimum size:** `16 px` for the mark; `120 px` width for the full lockup.
- **Do:** Keep the green checkpoint dot centered in the N diagonal gap; use dark/light lockups matched to surface contrast.
- **Don't:** Stretch, rotate, drop-shadow, replace signal colors with gradients, or place the dark lockup on a busy photo without a solid `#070B10` scrim.
