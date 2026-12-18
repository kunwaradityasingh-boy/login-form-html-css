# MCP.md — Model Context Protocol Integrations

**Document ID:** Core Doc #11 (`MCP.md`)  
**Layer:** Layer 3 — Implementation Documentation  
**Applicability:** **N/A** (Not Applicable to Workspace OS Runtime)  

## Applicability Rationale
Per Global Workflow rules, every core document is evaluated explicitly rather than silently omitted:
- Workspace OS is a standalone Python standard-library + Vanilla JS full-stack web application (`app.py`, `server/`, `js/`).
- It **does not expose or consume any runtime MCP servers, MCP tool endpoints, or external agent tool protocols**.
- Therefore runtime MCP integration is **`N/A`**. If future AI-assistant tooling is added to Workspace OS, this document will define server schemas, auth scopes, and read/write confirmation gates.
