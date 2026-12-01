# NxtVault brand

| File | Use |
|---|---|
| `nxtvault-logo.svg` | Primary mark: indigo badge, combination-dial ring with graduations, bold "N". 48 px and up. |
| `nxtvault-logo-small.svg` | Simplified mark for 16–32 px (no graduations, heavier strokes). |
| `nxtvault-wordmark.svg` | Mark + "NxtVault" ("Nxt" in accent blue, "Vault" in `currentColor` for light/dark). |
| `png/`, `NxtVault.ico` | Rendered sizes and the Windows icon (16–256 px, PNG-in-ICO). |
| `preview.png` | Light/dark preview sheet. |

Colors: gradient `#5B86FF` → `#1B2A7A`, accent `#3D6BFF`, mark in white.

Regenerate every rendered asset (app `src/Vault.App/Assets/`, extension `extension/public/icons/`,
`png/`, `.ico`, preview) after editing an SVG:

```powershell
node tools/render-brand.mjs   # needs extension dev dependencies (Playwright Chromium)
```
