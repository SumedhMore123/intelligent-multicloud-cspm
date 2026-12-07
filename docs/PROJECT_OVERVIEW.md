# SPIDY Project Overview

SPIDY is an AI-assisted multi-cloud security posture and incident management project. The implemented backend is FastAPI/SQLAlchemy, and the frontend is React/Vite. The system includes database-backed cloud account, finding, resource, incident, remediation, approval, audit, and AIML route surfaces.

## Architecture

- Frontend: React, Vite, Nginx in production containers
- Backend: FastAPI, Uvicorn
- Database: SQLAlchemy with MySQL-compatible migrations
- AI: advisory scikit-learn models and RAG, currently not guaranteed operational
- LLM: Gemini is not integrated live and its key must remain server-side
- Scanner: persisted queue lifecycle exists; provider execution is not operational
- Remediation: proposal and approval safety only; cloud execution remains disabled

## Known limitations

- Tenant and account scoping is not implemented
- AIML loading may fail due runtime/artifact compatibility
- Gemini integration awaits configuration
- Scanner workers and live provider connectors are not verified
- No live public deployment exists
