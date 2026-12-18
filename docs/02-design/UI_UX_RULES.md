# UI/UX & Accessibility Rules — Workspace OS (`ACCESSIBILITY.md`)

**Layer:** Layer 2 — Architecture & Design (Covers Supporting `ACCESSIBILITY.md`)  
**Applicability:** Applicable  

## 1. Security-First DOM Rendering Rules (Verified by `scripts/verify.py`)
- **Zero `.innerHTML`:** All dynamic SVG charts, Kanban cards, transaction rows, QR SVGs, and audit logs use `document.createElement` / `document.createElementNS` + `.textContent`.
- **Zero inline JS handlers (`on*=`):** All interactions bind via `addEventListener`.

## 2. Accessibility (`WCAG`) Compliance
- All form fields associate `<label for="...">` and `aria-describedby` linked to `role="alert"` error elements.
- Native `<dialog id="legal-dialog">` handles modal focus trapping, `Escape` dismissal, and backdrop clicks cleanly.
- Password visibility toggles maintain `aria-pressed` state updates.
- High-contrast text (`#141413` on `#FFFFFF` / `#F6F5F1`) and `@media (prefers-reduced-motion: reduce)` ensure readability without motion sickness triggers.
- Live status banners and lists use `role="status"` / `aria-live="polite"`.
