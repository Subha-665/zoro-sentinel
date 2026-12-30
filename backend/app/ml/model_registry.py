"""Trusted local model artifact registry with SHA-256 and schema verification.

Only loads locally generated artifacts signed with a matching SHA-256 checksum
and TRUSTED_ARTIFACT_ORIGIN. Never loads arbitrary uploaded Joblib/pickle files.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from pathlib import Path
from typing import Any

import joblib
from sklearn.pipeline import Pipeline

from app.ml.config import (
    DEFAULT_ARTIFACTS_DIR,
    FEATURE_SCHEMA_VERSION,
    TRUSTED_ARTIFACT_ORIGIN,
)
from app.ml.schemas import ModelMetadata

logger = logging.getLogger("zoro_sentinel.ml.registry")

MODEL_FILENAME = "model.joblib"
METADATA_FILENAME = "metadata.json"
CHECKSUM_FILENAME = "model.sha256"


def compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def save_trusted_artifact(
    pipeline: Pipeline,
    metadata: dict[str, Any],
    *,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
) -> ModelMetadata:
    """Save pipeline, SHA-256 checksum, and provenance metadata atomically-style."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    model_path = artifacts_dir / MODEL_FILENAME
    meta_path = artifacts_dir / METADATA_FILENAME
    checksum_path = artifacts_dir / CHECKSUM_FILENAME

    joblib.dump(pipeline, model_path)
    sha256 = compute_file_sha256(model_path)
    checksum_path.write_text(f"{sha256}  {MODEL_FILENAME}\n", encoding="utf-8")

    payload = {
        **metadata,
        "trusted_origin": TRUSTED_ARTIFACT_ORIGIN,
        "artifact_sha256": sha256,
    }
    validated = ModelMetadata.model_validate(payload)
    meta_path.write_text(validated.model_dump_json(indent=2), encoding="utf-8")
    return validated


def load_trusted_artifact(
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    *,
    expected_schema_version: str = FEATURE_SCHEMA_VERSION,
    expected_artifact_sha256: str = "",
) -> tuple[Pipeline | None, ModelMetadata | None, str | None]:
    """Safely load a trusted local artifact; returns (pipeline, metadata, error_reason)."""
    resolved_dir = artifacts_dir.resolve()
    model_path = (resolved_dir / MODEL_FILENAME).resolve()
    meta_path = (resolved_dir / METADATA_FILENAME).resolve()
    checksum_path = (resolved_dir / CHECKSUM_FILENAME).resolve()

    # Path traversal containment check.
    if (
        not model_path.is_relative_to(resolved_dir)
        or not meta_path.is_relative_to(resolved_dir)
        or not checksum_path.is_relative_to(resolved_dir)
    ):
        logger.error("Rejected model artifact path escaping trusted directory.")
        return None, None, "path_traversal_rejected"

    if not model_path.is_file() or not meta_path.is_file() or not checksum_path.is_file():
        return None, None, "artifact_missing"

    try:
        metadata = ModelMetadata.model_validate(
            json.loads(meta_path.read_text(encoding="utf-8"))
        )
    except Exception as exc:
        logger.warning("ML metadata validation failed: %s", exc.__class__.__name__)
        return None, None, "metadata_invalid"

    if metadata.trusted_origin != TRUSTED_ARTIFACT_ORIGIN:
        logger.warning("Rejected untrusted model artifact origin.")
        return None, None, "untrusted_origin"

    if metadata.feature_schema_version != expected_schema_version:
        logger.warning(
            "Incompatible feature schema version: model=%s expected=%s",
            metadata.feature_schema_version,
            expected_schema_version,
        )
        return None, None, "schema_version_mismatch"

    recorded_hash = checksum_path.read_text(encoding="utf-8").strip().split()[0]
    actual_hash = compute_file_sha256(model_path)
    if (
        not hmac.compare_digest(actual_hash, recorded_hash)
        or not hmac.compare_digest(actual_hash, metadata.artifact_sha256)
    ):
        logger.error("Model artifact checksum mismatch — refusing to deserialize.")
        return None, None, "checksum_mismatch"

    # Optional external SHA-256 pinning (guards against attacker replacing co-located .sha256).
    pinned = expected_artifact_sha256.strip().lower()
    if pinned and not hmac.compare_digest(actual_hash.lower(), pinned):
        logger.error("Model artifact failed external EXPECTED_MODEL_SHA256 verification.")
        return None, None, "pinned_hash_mismatch"

    try:
        pipeline = joblib.load(model_path)
    except Exception as exc:
        logger.error("Failed to load trusted model artifact: %s", exc.__class__.__name__)
        return None, None, "deserialize_error"

    if not isinstance(pipeline, Pipeline):
        return None, None, "invalid_pipeline_type"

    return pipeline, metadata, None
