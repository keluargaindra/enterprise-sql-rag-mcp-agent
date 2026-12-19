# Enterprise SQL & Document RAG Agent (Go + Frontend + MCP + ISO/IEC 27001)

Full-stack AI data & compliance assistant built with **Go (Golang)**, embedded **SQLite**, **Model Context Protocol (MCP)** tool orchestration, and **Anthropic Claude API** with strict read-only database guardrails.

## Key Capabilities
- **Read-Only SQL Guardrails (ISO/IEC 27001 Aligned):** Enforces strict `SELECT`/`WITH` validation and blocks destructive SQL keywords (`DROP`, `DELETE`, `UPDATE`, `INSERT`, stacked queries) before database execution.
- **Document RAG Policy Grounding:** Cross-references relational metrics with internal company SOPs (`SOP-FIN-01`, `SOP-OPS-02`, `SOP-SEC-27001`) to prevent hallucinated policy advice.
- **Zero-CGO Go Backend + Interactive UI:** Embedded pure-Go SQLite (`modernc.org/sqlite`) paired with an interactive execution trace and latency/token telemetry dashboard.
- **Production-Ready CI & Containerization:** Includes automated Go security unit tests (`go test`), GitHub Actions CI, and multi-stage `Dockerfile`.

## Quick Start
```bash
cd backend
go mod tidy
go run main.go
# Open http://localhost:8080
```
