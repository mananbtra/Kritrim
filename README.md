# KRITRIM — Local-First AI SOC Copilot & Detection Engineer

A modular, dual-mode AI agent engineered to run completely locally on consumer hardware (4GB VRAM / 16GB RAM). **Kritrim** ingests SIEM CSV telemetry to perform automated threat hunting (**Analysis Mode**) and synthesizes, compiles, and unit-tests production-ready Sigma detection rules (**Engineering Mode**).

## Architecture (3-Tier Workload Split)
1. **Deterministic Data & Retrieval Layer (0% LLM Cost):** Uses **DuckDB** for sub-second schema introspection and multi-million-row SQL statistical profiling, YAML-driven baseline noise filtering, and a two-stage hybrid RAG reranker (**ChromaDB** + **BM25** with 65% schema field-overlap weighting across 3,700+ SigmaHQ rules).
2. **Task-Chained SLM Worker:** Uses quantized local models via **Ollama** (`qwen2.5-coder:3b` + `nomic-embed-text`) with strict **Pydantic** JSON contracts and dynamic VRAM unloading (`keep_alive`) to stay within a 4GB VRAM budget.
3. **Deterministic Unit-Test & Self-Correction Guardrail:** Transpiles generated Sigma rules into SQL via **pySigma** (`SqliteBackend`) and tests them in DuckDB against synthetic malicious and benign rows—automatically feeding error tracebacks back to the model on failure.

## Quickstart (Windows / Linux)

```bash
# 1. Clone and set up virtual environment
git clone [https://github.com/](https://github.com/)<your-username>/kritrim.git
cd kritrim
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1 | Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

# 2. Pull local Ollama models (fits inside 4GB VRAM)
ollama pull qwen2.5-coder:3b
ollama pull nomic-embed-text

# 3. Seed SigmaHQ rules and build the local Hybrid RAG index (one-time setup)
git clone --depth 1 [https://github.com/SigmaHQ/sigma.git](https://github.com/SigmaHQ/sigma.git) data/skills_db/sigma
python main.py --build-index

# 4. Run Engineering Mode (Generate & unit-test Sigma rules from CSV schema)
python main.py --mode engineering --csv data/raw_logs/sample_sysmon.csv

# 5. Run Analysis Mode (DuckDB telemetry profiling & MITRE Threat Hunt Report)
python main.py --mode analysis --csv data/raw_logs/sample_sysmon.csv

