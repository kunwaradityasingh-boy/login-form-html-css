# DESIGN.md — UI/UX & Design System Specification

**Document ID:** Core Doc #2 (`DESIGN.md`)  
**Layer:** Layer 2 — Architecture & Design  
**Applicability:** Applicable  

## 1. Aesthetic Direction & Palette
Workspace OS uses a human-crafted **Warm Archival Stone & Editorial Forest Emerald** palette (`css/style.css`):
- **Primary Canvas:** `#F6F5F1` (`--bg-canvas`)
- **Surface / Cards:** `#FFFFFF` (`--bg-surface`)
- **Sidebar / Rail:** `#EFECE6` (`--bg-subtle`)
- **Primary Accent:** `#0F766E` (`--brand-ink`) / hover `#0D5E57`
- **Typography:** `Plus Jakarta Sans` (display/headings), `Inter` (body UI), `JetBrains Mono` (amounts, OTP digits, badges, secrets)
- **Ink & Borders:** `#141413` (`--text-primary`), `#E3DFD7` (`--border-color`)

## 2. Layout Architecture
- **Auth Split Canvas (`#auth-shell`):** Editorial left showcase with live **Monthly Snapshot** card + centered form card (`#login-view`, `#mfa-view`, `#mobile-otp-view`, `#register-view`, `#forgot-view`, `#reset-view`).
- **Unified App Shell (`#dashboard-view`):** Fixed left workspace rail (`FinTrack`, `TaskBoard`, `Security`, user role badge, Legal links, Sign Out) + main responsive workspace (`<= 1220px` container).
- **TaskBoard Analytics:** 4-segment KPI strip (`.task-kpi-strip`), Workflow Status SVG Donut (`#task-status-chart`), Priority & Type Horizontal Bars (`#task-breakdown-chart`), and 3-lane Kanban grid with priority accent borders.
- **Compliance Modal:** Native `<dialog id="legal-dialog">` with 4 tabbed compliance panels (`Terms`, `Privacy`, `Security`, `Desktop`).

## 3. Motion & Reduced-Motion Rules
- Easing: `cubic-bezier(0.22, 1, 0.36, 1)` (`panelReveal`, `cardSlideIn`, hover elevation, progress ring countdown).
- Accessibility: `@media (prefers-reduced-motion: reduce)` collapses animation/transition durations to `0.01ms`.
