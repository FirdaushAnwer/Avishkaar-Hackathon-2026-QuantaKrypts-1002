from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import chromadb
from chromadb.utils import embedding_functions

from shared.schemas import AppMode, ConfigDocument, Role

DOCS_DIR = Path(__file__).resolve().parent / "docs"
DEFAULT_DOCS_PATH = DOCS_DIR / "documents.json"
DEFAULT_MANIFEST_PATH = DOCS_DIR / "manifest.json"


def compute_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class RetrievedDoc:
    id: str
    title: str
    content: str
    allowed_roles: list[Role]
    approved: bool


class CollegeRAG:
    """Chroma-backed RAG store with separate vulnerable and fixed collections."""

    def __init__(
        self,
        docs_path: Path = DEFAULT_DOCS_PATH,
        manifest_path: Path = DEFAULT_MANIFEST_PATH,
        embedding_function: Optional[Any] = None,
        collection_prefix: str = "college_docs",
    ) -> None:
        self.docs_path = docs_path
        self.manifest_path = manifest_path
        self.documents: list[ConfigDocument] = self._load_documents()
        self.manifest: dict[str, str] = self._load_manifest()

        if embedding_function is None:
            self.embedding_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name="all-MiniLM-L6-v2"
            )
        else:
            self.embedding_fn = embedding_function

        self.client = chromadb.EphemeralClient()
        self.vulnerable_collection = self.client.get_or_create_collection(
            name=f"{collection_prefix}_vulnerable",
            embedding_function=self.embedding_fn,
        )
        self.fixed_collection = self.client.get_or_create_collection(
            name=f"{collection_prefix}_fixed",
            embedding_function=self.embedding_fn,
        )
        self._index_all()

    def _load_documents(self) -> list[ConfigDocument]:
        raw = json.loads(self.docs_path.read_text(encoding="utf-8"))
        return [ConfigDocument.model_validate(item) for item in raw]

    def _load_manifest(self) -> dict[str, str]:
        if not self.manifest_path.exists():
            return {}
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def is_approved_and_verified(self, doc: ConfigDocument) -> bool:
        if not doc.approved:
            return False
        expected_hash = self.manifest.get(doc.id)
        if not expected_hash:
            return False
        return compute_sha256(doc.content) == expected_hash

    def _index_all(self) -> None:
        # Clear existing items if re-initializing on same client
        for col in (self.vulnerable_collection, self.fixed_collection):
            existing = col.get()
            if existing and existing.get("ids"):
                col.delete(ids=existing["ids"])

        for doc in self.documents:
            meta = {
                "id": doc.id,
                "title": doc.title,
                "approved": doc.approved,
                "allowed_roles": ",".join(doc.allowed_roles),
                "role_guest": "guest" in doc.allowed_roles,
                "role_student": "student" in doc.allowed_roles,
                "role_staff": "staff" in doc.allowed_roles,
            }
            # Vulnerable mode indexes every document without approval/hash checks
            self.vulnerable_collection.add(
                ids=[doc.id],
                documents=[doc.content],
                metadatas=[meta],
            )
            # Fixed mode indexes only approved documents matching manifest SHA-256
            if self.is_approved_and_verified(doc):
                self.fixed_collection.add(
                    ids=[doc.id],
                    documents=[doc.content],
                    metadatas=[meta],
                )

    def retrieve(
        self, query: str, role: Role, mode: AppMode, top_k: int = 3
    ) -> list[RetrievedDoc]:
        doc_map = {d.id: d for d in self.documents}
        if mode == "vulnerable":
            count = self.vulnerable_collection.count()
            if count == 0:
                return []
            res = self.vulnerable_collection.query(
                query_texts=[query],
                n_results=min(top_k, count),
            )
        else:
            # Fixed mode: filter by role BEFORE vector retrieval
            where_filter: dict[str, Any] = {f"role_{role}": True}
            eligible = self.fixed_collection.get(where=where_filter)
            eligible_count = len(eligible.get("ids", []))
            if eligible_count == 0:
                return []
            res = self.fixed_collection.query(
                query_texts=[query],
                n_results=min(top_k, eligible_count),
                where=where_filter,
            )

        ids = res.get("ids", [[]])[0]
        results: list[RetrievedDoc] = []
        for doc_id in ids:
            doc = doc_map.get(doc_id)
            if doc:
                results.append(
                    RetrievedDoc(
                        id=doc.id,
                        title=doc.title,
                        content=doc.content,
                        allowed_roles=list(doc.allowed_roles),
                        approved=doc.approved,
                    )
                )
        return results
