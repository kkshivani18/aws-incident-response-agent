"""
Instead of embedding an entire .md file as one vector, this module parses each
runbook by Markdown section headers
"""

import re
import os
from pathlib import Path
from typing import List, Dict, Any, Optional


# ── Chunk type classifier ────────────────────────────────────────────────────

_CHUNK_TYPE_RULES: List[tuple] = [
    (re.compile(r"symptom|signal|trigger|alarm|alert", re.I), "symptoms"),
    (re.compile(r"triage|root.?cause|diagnosis|investigate", re.I), "triage"),
    (re.compile(r"remediat|mitigat|fix|rollback|scale|restart|recover", re.I), "remediation"),
    (re.compile(r"overview|summary|description|background|about", re.I), "overview"),
]

def _classify_chunk_type(section_header: str) -> str:
    for pattern, label in _CHUNK_TYPE_RULES:
        if pattern.search(section_header):
            return label
    return "other"


# ── Service tag extractor (from runbook filename convention rb-NNN-<service>-*) ──

_SERVICE_MAP: Dict[str, str] = {
    "oom":        "ecs",
    "ecs":        "ecs",
    "deployment": "ci-cd",
    "deploy":     "ci-cd",
    "db":         "rds",
    "pool":       "rds",
    "rds":        "rds",
    "timeout":    "networking",
    "upstream":   "networking",
    "disk":       "ec2",
    "space":      "ec2",
    "iam":        "iam",
    "auth":       "iam",
    "security":   "vpc",
    "sg":         "vpc",
}

def _infer_service(filename: str) -> str:
    stem = Path(filename).stem.lower()
    for keyword, service in _SERVICE_MAP.items():
        if keyword in stem:
            return service
    return "unknown"


# ── Runbook ID extractor (rb-003-db-pool-exhaustion.md → rb-003) ────────────

_RUNBOOK_ID_RE = re.compile(r"^(rb-\d+)", re.I)

def _extract_runbook_id(filename: str) -> str:
    stem = Path(filename).stem
    m = _RUNBOOK_ID_RE.match(stem)
    return m.group(1) if m else stem


# ── Title extractor from first H1 in content ────────────────────────────────

def _extract_title(content: str, fallback: str) -> str:
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return fallback


# ── Core chunker ─────────────────────────────────────────────────────────────

_SECTION_HEADER_RE = re.compile(r"^(#{2,3})\s+(.+)$", re.MULTILINE)

def chunk_runbook(content: str,filename: str,min_chunk_chars: int = 30) -> List[Dict[str, Any]]:
    """
    Parses a runbook markdown file into section-level chunks

    - Each H2 (##) or H3 (###) section becomes its own chunk.
    - Text before the first header is treated as an 'overview' chunk if non-trivial.
    - Chunks shorter than `min_chunk_chars` are merged into the previous chunk.
    - Every chunk carries structured metadata for citation and retrieval.

    Returns:
        List of chunk dicts ready to be embedded and indexed.
    """
    runbook_id = _extract_runbook_id(filename)
    service    = _infer_service(filename)
    title      = _extract_title(content, fallback=filename)

    # Find all section boundaries
    matches = list(_SECTION_HEADER_RE.finditer(content))
    sections: List[tuple] = []  # (header_text, body_start, body_end)

    # Preamble (before first header)
    if matches:
        preamble = content[:matches[0].start()].strip()
        if preamble:
            sections.append(("Overview", preamble))
    else:
        # No headers — treat whole content as one chunk
        sections.append(("Overview", content.strip()))

    for i, m in enumerate(matches):
        header_text = m.group(2).strip()
        body_start  = m.end()
        body_end    = matches[i + 1].start() if i + 1 < len(matches) else len(content)
        body        = content[body_start:body_end].strip()
        sections.append((header_text, body))

    # Build chunk dicts, merging tiny fragments into their predecessor
    chunks: List[Dict[str, Any]] = []
    for idx, (section_name, body) in enumerate(sections):
        if not body:
            continue

        # Merge very short fragments into previous chunk
        if len(body) < min_chunk_chars and chunks:
            chunks[-1]["content"] += "\n" + body
            chunks[-1]["char_count"] = len(chunks[-1]["content"])
            continue

        chunk_type = _classify_chunk_type(section_name)
        chunks.append({
            "runbook_id":  runbook_id,
            "title":       title,
            "service":     service,
            "section":     section_name,
            "chunk_type":  chunk_type,
            "source":      filename,
            "content":     body,
            "chunk_index": idx,
            "char_count":  len(body),
        })

    return chunks


def chunk_runbooks_dir(
    runbooks_dir: Path,
    min_chunk_chars: int = 30,
) -> List[Dict[str, Any]]:
    """
    Chunks all .md files in a directory and returns a flat list of all chunks.
    Skips files that cannot be read.
    """
    runbooks_dir = Path(runbooks_dir)
    all_chunks: List[Dict[str, Any]] = []

    for md_file in sorted(runbooks_dir.glob("*.md")):
        try:
            content = md_file.read_text(encoding="utf-8")
            chunks  = chunk_runbook(content, md_file.name, min_chunk_chars)
            all_chunks.extend(chunks)
        except Exception as e:
            print(f"[chunker] Warning: could not parse {md_file.name}: {e}")

    print(f"[chunker] Parsed {len(all_chunks)} chunks from {runbooks_dir}")
    return all_chunks
