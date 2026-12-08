# KRITRIM — Local-First AI SOC Copilot & Detection Engineer

A modular, dual-mode AI agent engineered to run completely locally on consumer hardware (4GB VRAM / 16GB RAM). **Kritrim** ingests SIEM CSV telemetry to perform automated threat hunting (**Analysis Mode**) and synthesizes, compiles, and unit-tests production-ready Sigma detection rules (**Engineering Mode**).

## Architecture (3-Tier Workload Split)
1. **Deterministic Data & Retrieval Layer (0% LLM Cost):** Uses **DuckDB** for sub-second schema introspection and multi-million-row SQL statistical profiling, YAML-driven baseline noise filtering, and a two-stage hybrid RAG reranker (**ChromaDB** + **BM25** with 65% schema field-overlap weighting across 3,700+ SigmaHQ rules).
2. **Task-Chained SLM Worker:** Uses quantized local models via **Ollama** (`qwen2.5-coder:3b` + `nomic-embed-text`) with strict **Pydantic** JSON contracts and dynamic VRAM unloading (`keep_alive`) to stay within a 4GB VRAM budget.
3. **Deterministic Unit-Test & Self-Correction Guardrail:** Transpiles generated Sigma rules into SQL via **pySigma** (`SqliteBackend`) and tests them in DuckDB against synthetic malicious and benign rows—automatically feeding error tracebacks back to the model on failure.

## Quickstart (Windows / Linux)

Follow the steps below to set up and run Kritrim locally.

## Prerequisites

Before getting started, make sure you have the following installed:

- **Python 3.10+**
- **Git**
- **Ollama** – [Download Ollama](https://ollama.com/download)
- **4 GB VRAM GPU** (recommended for local model inference; actual requirements depend on quantization and configuration)

## 1. Clone the Repository

Clone the Kritrim repository from GitHub and navigate to the project directory.

```bash
git clone https://github.com/mananbtra/kritrim.git
cd kritrim
```

## 2. Set Up the Python Virtual Environment

Create an isolated Python virtual environment to manage project dependencies.

```bash
python -m venv .venv
```

### Activate the Virtual Environment

**Windows (PowerShell):**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

Once activated, install the required Python dependencies:

```bash
pip install -r requirements.txt
```

## 3. Download the Required Ollama Models

Kritrim uses locally hosted Ollama models for code generation and text embeddings.

First, make sure Ollama is installed and running.

Pull the following models:

### Code Generation Model

```bash
ollama pull qwen2.5-coder:3b
```

### Embedding Model

```bash
ollama pull nomic-embed-text
```

These models support local inference and embedding generation without requiring external LLM API access.

## 4. Initialize the SigmaHQ Rules Repository

Kritrim uses SigmaHQ's open-source detection rules as part of its detection engineering and threat-hunting workflow.

Clone the SigmaHQ repository into the project's skills database directory:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git data/skills_db/sigma
```

This downloads the latest available SigmaHQ repository snapshot with limited Git history.

## 5. Build the Local Hybrid RAG Index

After downloading the SigmaHQ rules, build the local Hybrid Retrieval-Augmented Generation (RAG) index.

Run:

```bash
python main.py --build-index
```

This is a one-time initialization step that prepares the local knowledge base for retrieval during subsequent operations.

> **Note:** Rebuild the index whenever you make changes to the underlying knowledge base or SigmaHQ rules.

## 6. Run Engineering Mode

Engineering Mode is designed to generate and unit-test Sigma detection rules using the structure and schema of the provided CSV telemetry.

Run the following command:

```bash
python main.py --mode engineering --csv data/raw_logs/sample_sysmon.csv
```

### What This Mode Does

- Reads the provided CSV telemetry.
- Analyzes the available log fields and schema.
- Generates Sigma detection rules based on the observed telemetry structure.
- Performs rule validation and unit testing.

## 7. Run Analysis Mode

Analysis Mode performs security telemetry analysis and threat-hunting operations using DuckDB.

Run:

```bash
python main.py --mode analysis --csv data/raw_logs/sample_sysmon.csv
```

### What This Mode Does

- Loads and profiles the provided CSV telemetry.
- Performs telemetry analysis using DuckDB.
- Identifies potentially suspicious activity and behavioral patterns.
- Supports MITRE ATT&CK-aligned threat hunting.
- Generates a threat-hunting analysis report.

## Project Setup Workflow

The complete setup and execution sequence is:

```text
Clone Kritrim Repository
          |
          v
Create Python Virtual Environment
          |
          v
Install Dependencies
          |
          v
Download Ollama Models
          |
          v
Clone SigmaHQ Rules
          |
          v
Build Local Hybrid RAG Index
          |
          v
     Choose a Mode
       /       \
      v         v
Engineering   Analysis
   Mode         Mode
      |          |
      v          v
Sigma Rule   Threat Hunting
Generation     & Analysis
      |          |
      v          v
Rule Testing  MITRE ATT&CK
              Report
```

## Important Notes

- Make sure Ollama is installed and running before executing Engineering Mode or Analysis Mode.
- Ensure that `data/raw_logs/sample_sysmon.csv` exists in the project directory before running either mode for sample testing.
- The SigmaHQ repository should be cloned only once. If the directory already exists, avoid cloning it again.
- The Hybrid RAG index needs to be built before running the main workflows.
- Model memory requirements depend on quantization, context length, GPU configuration, and runtime settings. A 4 GB VRAM GPU is a target configuration, not a guaranteed requirement for every setup.
- Activate the Python virtual environment whenever you open a new terminal session.

---