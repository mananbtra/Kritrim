# core/vector_store.py
import json
import pickle
import re
from pathlib import Path
from typing import Any, Dict, List, Set
import chromadb
import ollama
import yaml
from rank_bm25 import BM25Okapi
from rich.console import Console

console = Console()


class SigmaHybridStore:
    def __init__(
        self,
        rules_dir: str = "data/skills_db/sigma/rules",
        persist_dir: str = "data/skills_db/chroma_index",
        embed_model: str = "nomic-embed-text",
    ):
        self.rules_dir = Path(rules_dir)
        self.persist_dir = Path(persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.embed_model = embed_model

        # Persistent ChromaDB client
        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.collection = self.client.get_or_create_collection(
            name="sigma_rules",
            metadata={"hnsw:space": "cosine"},
        )

        # Local BM25 + rule lookup cache for instant millisecond keyword search
        self.bm25_cache_path = self.persist_dir / "bm25_cache.pkl"
        self.bm25: BM25Okapi | None = None
        self.rule_docs: List[Dict[str, Any]] = []
        self._load_bm25_cache()

    def _tokenize(self, text: str) -> List[str]:
        return re.findall(r"[a-z0-9_]+", text.lower())

    def _extract_detection_fields(self, detection_block: Any) -> Set[str]:
        """
        Recursively extracts base field names from a Sigma detection block,
        stripping modifiers like '|contains', '|endswith', '|re', etc.
        """
        fields = set()
        if isinstance(detection_block, dict):
            for key, val in detection_block.items():
                if key in ("condition", "timeframe"):
                    continue
                # If key has a field modifier or looks like a log field (not selection/filter)
                if "|" in key:
                    base_field = key.split("|", 1)[0].strip()
                    if base_field:
                        fields.add(base_field)
                elif isinstance(val, (str, int, float, list)):
                    # Direct field match inside a selection dictionary
                    fields.add(key.strip())
                else:
                    fields.update(self._extract_detection_fields(val))
        elif isinstance(detection_block, list):
            for item in detection_block:
                fields.update(self._extract_detection_fields(item))
        return fields

    def _parse_sigma_file(self, file_path: Path) -> Dict[str, Any] | None:
        try:
            raw_yaml = file_path.read_text(encoding="utf-8", errors="ignore")
            data = yaml.safe_load(raw_yaml)
            if not isinstance(data, dict) or "detection" not in data or "title" not in data:
                return None

            title = str(data.get("title", ""))
            description = str(data.get("description", ""))
            logsource = data.get("logsource", {}) or {}
            category = str(logsource.get("category", ""))
            product = str(logsource.get("product", ""))
            service = str(logsource.get("service", ""))
            tags = [str(t) for t in (data.get("tags") or [])]

            fields = sorted(self._extract_detection_fields(data.get("detection", {})))
            if not fields:
                return None

            # Searchable document text combining intent + logsource + exact field names
            search_text = (
                f"Title: {title}\n"
                f"Logsource: {product} {category} {service}\n"
                f"Tags: {' '.join(tags)}\n"
                f"Fields: {' '.join(fields)}\n"
                f"Description: {description}"
            )

            return {
                "id": str(data.get("id", file_path.stem)),
                "title": title,
                "category": category,
                "product": product,
                "tags": tags,
                "fields": fields,
                "search_text": search_text,
                "raw_yaml": raw_yaml.strip(),
            }
        except Exception:
            return None

    def build_index(self, max_rules: int | None = None, batch_size: int = 64):
        """
        Parses Sigma YAML files, embeds them via Ollama in batches,
        and saves both ChromaDB vectors and the BM25 keyword index.
        """
        if not self.rules_dir.exists():
            raise FileNotFoundError(
                f"Sigma rules folder not found at '{self.rules_dir}'. "
                "Run: git clone --depth 1 https://github.com/SigmaHQ/sigma.git data\\skills_db\\sigma"
            )

        yaml_files = list(self.rules_dir.rglob("*.yml"))
        if max_rules:
            yaml_files = yaml_files[:max_rules]

        console.print(f"[cyan]Parsing {len(yaml_files)} Sigma rule files...[/cyan]")
        parsed_rules = []
        seen_ids = set()

        for fp in yaml_files:
            rule = self._parse_sigma_file(fp)
            if rule and rule["id"] not in seen_ids:
                seen_ids.add(rule["id"])
                parsed_rules.append(rule)

        console.print(f"[green]Valid detection rules extracted: {len(parsed_rules)}[/green]")

        # Reset existing collection cleanly
        try:
            self.client.delete_collection("sigma_rules")
        except Exception:
            pass
        self.collection = self.client.create_collection(
            name="sigma_rules",
            metadata={"hnsw:space": "cosine"},
        )

        # Batch embed with Ollama (nomic-embed-text)
        for i in range(0, len(parsed_rules), batch_size):
            batch = parsed_rules[i : i + batch_size]
            texts = [r["search_text"] for r in batch]

            response = ollama.embed(model=self.embed_model, input=texts)
            embeddings = response["embeddings"]

            self.collection.add(
                ids=[r["id"] for r in batch],
                embeddings=embeddings,
                documents=texts,
                metadatas=[
                    {
                        "title": r["title"],
                        "category": r["category"],
                        "product": r["product"],
                        "fields_json": json.dumps(r["fields"]),
                        "tags_json": json.dumps(r["tags"]),
                    }
                    for r in batch
                ],
            )
            if (i // batch_size) % 10 == 0:
                console.print(f"  Embedded {min(i + batch_size, len(parsed_rules))}/{len(parsed_rules)} rules...")

        # Build & persist BM25 index
        self.rule_docs = parsed_rules
        tokenized_corpus = [self._tokenize(r["search_text"]) for r in parsed_rules]
        self.bm25 = BM25Okapi(tokenized_corpus)

        with self.bm25_cache_path.open("wb") as f:
            pickle.dump({"rules": self.rule_docs, "bm25": self.bm25}, f)

        console.print("[bold green]Hybrid ChromaDB + BM25 index built and cached successfully![/bold green]")

    def _load_bm25_cache(self):
        if self.bm25_cache_path.exists():
            with self.bm25_cache_path.open("rb") as f:
                cached = pickle.load(f)
                self.rule_docs = cached["rules"]
                self.bm25 = cached["bm25"]

    def search_and_rerank(
        self,
        query: str,
        csv_columns: List[str],
        top_k: int = 5,
        stage1_pool: int = 25,
    ) -> List[Dict[str, Any]]:
        """
        Stage 1: Broad Hybrid Search (ChromaDB Vector + BM25 Keyword).
        Stage 2: Deterministic Field-Overlap Reranking against active CSV headers.
        """
        if not self.bm25 or not self.rule_docs:
            raise RuntimeError("RAG index is empty. Run `python main.py --build-index` first.")

        rule_lookup = {r["id"]: r for r in self.rule_docs}
        candidate_scores: Dict[str, float] = {}

        # --- STAGE 1A: Semantic Vector Retrieval (ChromaDB) ---
        q_embed = ollama.embed(model=self.embed_model, input=query,keep_alive=0)["embeddings"][0]
        vec_res = self.collection.query(query_embeddings=[q_embed], n_results=stage1_pool)

        if vec_res["ids"] and vec_res["ids"][0]:
            for rank, rid in enumerate(vec_res["ids"][0]):
                # Reciprocal rank score (1.0 down to ~0.04)
                candidate_scores[rid] = candidate_scores.get(rid, 0.0) + (1.0 / (rank + 1))

        # --- STAGE 1B: Keyword & Field Match Retrieval (BM25) ---
        enriched_query = f"{query} {' '.join(csv_columns)}"
        bm25_scores = self.bm25.get_scores(self._tokenize(enriched_query))
        top_bm25_indices = sorted(
            range(len(bm25_scores)), key=lambda idx: bm25_scores[idx], reverse=True
        )[:stage1_pool]

        for rank, idx in enumerate(top_bm25_indices):
            if bm25_scores[idx] > 0:
                rid = self.rule_docs[idx]["id"]
                candidate_scores[rid] = candidate_scores.get(rid, 0.0) + (1.0 / (rank + 1))

        # --- STAGE 2: Field-Overlap Reranker ---
        csv_cols_lower = {c.lower() for c in csv_columns}
        reranked = []

        for rid, retrieval_score in candidate_scores.items():
            rule = rule_lookup.get(rid)
            if not rule:
                continue

            rule_fields_lower = {f.lower() for f in rule["fields"]}
            matched_fields = rule_fields_lower.intersection(csv_cols_lower)
            overlap_ratio = (
                len(matched_fields) / len(rule_fields_lower) if rule_fields_lower else 0.0
            )

            # Weight: 65% schema field compatibility, 35% normalized hybrid retrieval score
            norm_retrieval = min(retrieval_score / 2.0, 1.0)
            final_score = (0.65 * overlap_ratio) + (0.35 * norm_retrieval)

            reranked.append({
                "id": rule["id"],
                "title": rule["title"],
                "category": rule["category"],
                "product": rule["product"],
                "tags": rule["tags"],
                "required_fields": rule["fields"],
                "matched_csv_fields": sorted(matched_fields),
                "field_overlap_pct": round(overlap_ratio * 100, 1),
                "final_score": round(final_score, 4),
                "raw_yaml": rule["raw_yaml"],
            })

        reranked.sort(key=lambda x: x["final_score"], reverse=True)
        return reranked[:top_k]