"""
Keeps the local runbook knowledge base in sync with an S3 bucket.
In production this script will be triggered by an S3 PutObject
EventBridge rule firing a Lambda function.  Running locally it performs the
same logic so you can test freshness without deploying infrastructure.

Flow:
  1. List objects in s3://<BUCKET>/runbooks/
  2. For each .md object, check if ETag (or LastModified) differs from the
     local file on disk.
  3. Download only changed / new files.
  4. Run the semantic_hash on the downloaded content.
  5. If the hash differs from what is stored in .embeddings_cache.json,
     delete the stale cache entry so RunbookRetriever re-embeds it on next
     index_runbooks() call.
  6. Report a full sync summary.

Usage:
    python scripts/sync_s3_runbooks.py                   # sync from env S3_RUNBOOKS_BUCKET
    python scripts/sync_s3_runbooks.py --bucket my-bucket --prefix ops/runbooks/
    python scripts/sync_s3_runbooks.py --dry-run         # list what would change, no downloads
"""

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv
import boto3
from botocore.exceptions import ClientError

from agent.tools.retriever import RunbookRetriever

load_dotenv()

# ── Defaults from environment ─────────────────────────────────────────────────

DEFAULT_BUCKET = os.getenv("S3_RUNBOOKS_BUCKET", "")
DEFAULT_PREFIX = os.getenv("S3_RUNBOOKS_PREFIX", "runbooks/")
DEFAULT_LOCAL_DIR = PROJECT_ROOT / "knowledge" / "runbooks"
CACHE_FILE = PROJECT_ROOT / "knowledge" / ".embeddings_cache.json"


def _s3_client():
    return boto3.client(
        "s3",
        region_name=os.getenv("AWS_REGION_NAME", "us-east-1"),
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
    )


def _load_cache() -> dict:
    if CACHE_FILE.exists():
        try:
            return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except Exception as e:
        print(f"[sync] Warning: could not save cache: {e}")


def list_s3_runbooks(s3, bucket: str, prefix: str) -> list[dict]:
    """Returns list of {key, etag, size, last_modified} for .md objects under prefix."""
    objects = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".md"):
                objects.append({
                    "key":           obj["Key"],
                    "etag":          obj["ETag"].strip('"'),
                    "size":          obj["Size"],
                    "last_modified": obj["LastModified"].isoformat(),
                    "filename":      Path(obj["Key"]).name,
                })
    return objects


def sync_runbooks(
    bucket: str,
    prefix: str,
    local_dir: Path,
    dry_run: bool = False,
) -> dict:
    """
    Syncs runbooks from S3 to local_dir using ETag-based change detection.
    Returns a summary dict: {downloaded, skipped, cache_invalidated, errors}.
    """
    if not bucket:
        print("[sync] ERROR: No S3 bucket specified. Set S3_RUNBOOKS_BUCKET in .env or pass --bucket.")
        sys.exit(1)

    local_dir.mkdir(parents=True, exist_ok=True)
    s3 = _s3_client()
    cache = _load_cache()
    etag_cache_key = "__s3_etags__"
    etag_store: dict = cache.get(etag_cache_key, {})

    print(f"[sync] Listing s3://{bucket}/{prefix} ...")
    try:
        remote_objects = list_s3_runbooks(s3, bucket, prefix)
    except ClientError as e:
        print(f"[sync] S3 ListObjects failed: {e}")
        sys.exit(1)

    if not remote_objects:
        print(f"[sync] No .md objects found under s3://{bucket}/{prefix}")
        return {"downloaded": 0, "skipped": 0, "cache_invalidated": 0, "errors": 0}

    print(f"[sync] Found {len(remote_objects)} runbook(s) in S3.")

    summary = {"downloaded": 0, "skipped": 0, "cache_invalidated": 0, "errors": 0}

    for obj in remote_objects:
        filename   = obj["filename"]
        s3_key     = obj["key"]
        s3_etag    = obj["etag"]
        local_path = local_dir / filename
        cached_etag = etag_store.get(filename)

        # ETag comparison — if unchanged, skip download entirely
        if cached_etag == s3_etag and local_path.exists():
            print(f"  [skip] {filename}  (ETag unchanged: {s3_etag[:8]}...)")
            summary["skipped"] += 1
            continue

        print(f"  [{'dry-run' if dry_run else 'download'}] {filename}  (ETag: {s3_etag[:8]}...  Size: {obj['size']} bytes)")

        if dry_run:
            summary["downloaded"] += 1
            continue

        # Download the file
        try:
            s3.download_file(bucket, s3_key, str(local_path))
        except ClientError as e:
            print(f"  [error] Failed to download {filename}: {e}")
            summary["errors"] += 1
            continue

        # Semantic-hash check — invalidate embedding cache only on real content changes
        new_content = local_path.read_text(encoding="utf-8")
        new_hash    = RunbookRetriever.compute_semantic_hash(new_content)
        old_entry   = cache.get(filename)
        old_hash    = old_entry.get("hash") if old_entry else None

        if old_hash != new_hash:
            # Remove stale embedding so it gets re-embedded on next index_runbooks() call
            if filename in cache:
                del cache[filename]
            summary["cache_invalidated"] += 1
            print(f"  [cache] Invalidated embedding for {filename} (content changed).")
        else:
            print(f"  [cache] Content unchanged (semantic hash match) — reusing embedding.")

        etag_store[filename] = s3_etag
        summary["downloaded"] += 1

    # Persist updated ETag store and embedding cache
    if not dry_run:
        cache[etag_cache_key] = etag_store
        _save_cache(cache)

    return summary


def main():
    parser = argparse.ArgumentParser(
        description="Sync SRE runbooks from S3 into the local knowledge base."
    )
    parser.add_argument("--bucket",  default=DEFAULT_BUCKET, help="S3 bucket name")
    parser.add_argument("--prefix",  default=DEFAULT_PREFIX, help="S3 key prefix (e.g. runbooks/)")
    parser.add_argument("--local-dir", default=str(DEFAULT_LOCAL_DIR), help="Local runbooks directory")
    parser.add_argument("--dry-run", action="store_true",  help="List changes without downloading")
    args = parser.parse_args()

    local_dir = Path(args.local_dir)

    print("\n" + "=" * 60)
    print("SRE Runbook S3 Sync — Lesson 5C Freshness Pipeline".center(60))
    print("=" * 60)
    if args.dry_run:
        print("MODE: DRY-RUN — No files will be downloaded or cache modified.")
    print(f"Bucket : s3://{args.bucket}/{args.prefix}")
    print(f"Local  : {local_dir}")
    print("=" * 60 + "\n")

    summary = sync_runbooks(
        bucket=args.bucket,
        prefix=args.prefix,
        local_dir=local_dir,
        dry_run=args.dry_run,
    )

    print("\n" + "-" * 60)
    print("Sync Summary")
    print(f"  Downloaded / Changed : {summary['downloaded']}")
    print(f"  Skipped (unchanged)  : {summary['skipped']}")
    print(f"  Cache entries purged : {summary['cache_invalidated']}")
    print(f"  Errors               : {summary['errors']}")
    print("-" * 60 + "\n")


if __name__ == "__main__":
    main()
