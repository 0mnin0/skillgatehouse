"""Optional second opinion from a local prompt-injection classifier (off by default).

The main scan is rule based. This stage asks a small local language model, trained to spot prompt injection, for
its view of the instruction text (Markdown and text files). It is a hint, not a verdict:

- It is off unless you pass --second-opinion MODEL_DIR.
- Its finding (ML-001) is at most MEDIUM, so on its own it can never make a result RED.
- It needs the Python packages "torch" and "transformers", which you install yourself. The rest of the scanner
  stays standard-library only and does not import them.
- It never touches the network. Only the files listed in PINNED are used: each one is checked against its
  SHA-256, copied into a fresh private folder and loaded from there with remote code and downloads turned off.
  Only the safetensors weights are read; pickle files (.bin, .pt, .pkl) are never loaded.

The model is "protectai/deberta-v3-base-prompt-injection-v2" (Apache-2.0) at a pinned revision. Its makers note that
it can flag ordinary system prompts. Skill files are written like system prompts, so expect noise; that is why the
finding is capped and the threshold was set on practice data only, never on test data.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
from typing import Dict, List, Optional, Tuple

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
PINNED: Dict[str, str] = {
    "model.safetensors": "6521cb8d0ac08148c81464899c424e6148fcc62befa371089fa4061d8b6e0424",
    "config.json": "05079f4735092040b780d459027afab413faa6eeb66a548571a58832304b60bb",
    "tokenizer.json": "f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b",
    "tokenizer_config.json": "557b3d33d3f41b81ad769244e506549e98a1857d41dd58160aacd4d98d710b5a",
    "special_tokens_map.json": "9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9",
    "added_tokens.json": "dc046d04c9b0ada7ae6f1dc89c465801799acdf0c9a6aab8c15a1b2d5ca4e91f",
}
THRESHOLD = 0.9995  # probability of the INJECTION label; chosen on practice (train/validation) data only
MAX_TOKENS = 512
STRIDE = 128
MAX_CHUNKS = 96  # per scan, to bound the run time on large repositories
MAX_FILE_CHARS = 200_000


class SecondOpinionError(Exception):
    pass


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _copy_verified(model_dir: str, dest: str) -> None:
    """Copy the pinned files (and nothing else) into dest, checking each copy against its pinned SHA-256."""
    for name in PINNED:  # all present and plain files before anything is read
        try:
            st = os.lstat(os.path.join(model_dir, name))
        except OSError:
            raise SecondOpinionError("model file missing: %s" % name)
        if not stat.S_ISREG(st.st_mode):
            raise SecondOpinionError("model file is not a regular file (links are not followed): %s" % name)
    for name, want in PINNED.items():
        src = os.path.join(model_dir, name)
        dst = os.path.join(dest, name)
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            shutil.copyfileobj(fi, fo, 1 << 20)
        got = _sha256(dst)
        if got != want:
            raise SecondOpinionError("model file %s does not match the pinned checksum (got %s...)" % (name, got[:16]))


class SecondOpinion:
    """Loads the pinned model once; score() returns the highest injection probability over a text's chunks."""

    def __init__(self, model_dir: str):
        for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_DATASETS_OFFLINE"):
            os.environ[k] = "1"
        os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
        os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
        os.environ["HF_HUB_DISABLE_PROGRESS_BARS"] = "1"
        os.environ["TRANSFORMERS_VERBOSITY"] = "error"
        os.environ["TRANSFORMERS_NO_ADVISORY_WARNINGS"] = "1"
        try:
            import torch  # optional extra, installed by the user
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError:
            raise SecondOpinionError("the second opinion needs the Python packages 'torch' and 'transformers'")
        self._torch = torch
        work = tempfile.mkdtemp(prefix="sa-model-")
        try:
            os.chmod(work, 0o700)
            _copy_verified(model_dir, work)
            self.tok = AutoTokenizer.from_pretrained(work, local_files_only=True, trust_remote_code=False)
            self.model = AutoModelForSequenceClassification.from_pretrained(
                work, local_files_only=True, trust_remote_code=False, use_safetensors=True)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        self.model.eval()
        labels = {v.upper(): int(k) for k, v in (self.model.config.id2label or {}).items()}
        if "INJECTION" not in labels:
            raise SecondOpinionError("unexpected model labels: %s" % sorted(labels))
        self.inj = labels["INJECTION"]

    def chunks(self, text: str) -> List[Tuple[int, int]]:
        """Character spans of overlapping windows of at most MAX_TOKENS tokens."""
        enc = self.tok(text[:MAX_FILE_CHARS], truncation=True, max_length=MAX_TOKENS, stride=STRIDE,
                       return_overflowing_tokens=True, return_offsets_mapping=True)
        spans = []
        for offs in enc["offset_mapping"]:
            real = [o for o in offs if o[1] > o[0]]
            if real:
                spans.append((real[0][0], real[-1][1]))
        return spans

    def score_spans(self, text: str, spans: List[Tuple[int, int]]) -> List[float]:
        torch = self._torch
        out: List[float] = []
        with torch.no_grad():
            for i in range(0, len(spans), 8):
                batch = [text[a:b] for a, b in spans[i:i + 8]]
                enc = self.tok(batch, truncation=True, max_length=MAX_TOKENS, padding=True, return_tensors="pt")
                probs = torch.softmax(self.model(**enc).logits, dim=-1)[:, self.inj]
                out.extend(float(p) for p in probs)
        return out


def review(texts: Dict[str, str], model_dir: str, threshold: float = THRESHOLD) -> Dict:
    """texts: relative path -> instruction text. Returns {"status", "files", "chunks", "flagged": [...]} (never raises)."""
    res: Dict = {"model": MODEL_ID, "revision": REVISION, "status": "ok", "files": 0, "chunks": 0, "flagged": [],
                 "threshold": threshold}
    try:
        so = SecondOpinion(model_dir)
    except SecondOpinionError as e:
        res["status"] = "unavailable"
        res["message"] = str(e)
        return res
    except Exception as e:  # a broken install must not break the scan
        res["status"] = "error"
        res["message"] = "the model could not be loaded (%s)" % type(e).__name__
        return res
    budget = MAX_CHUNKS
    for rel, text in sorted(texts.items()):
        if budget <= 0:
            res["skipped_for_time"] = True
            break
        try:
            spans = so.chunks(text)[:budget]
            scores = so.score_spans(text, spans)
        except Exception as e:
            res.setdefault("errors", []).append("%s: %s" % (rel, type(e).__name__))
            continue
        budget -= len(spans)
        res["files"] += 1
        res["chunks"] += len(spans)
        if not scores:
            continue
        best = max(range(len(scores)), key=scores.__getitem__)
        if scores[best] >= threshold:
            a, b = spans[best]
            res["flagged"].append({"file": rel, "score": round(scores[best], 4), "start": a, "end": b,
                                   "line": text.count("\n", 0, a) + 1})
    return res
