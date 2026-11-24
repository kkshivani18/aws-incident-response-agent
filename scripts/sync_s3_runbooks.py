"""Bidirectional sync between local runbooks/vector cache and Amazon S3."""

import argparse
import os
import sys
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from dotenv import load_dotenv

from agent.tools.retriever import RunbookRetriever

load_dotenv()

DEFAULT_BUCKET = os.getenv("S3_RUNBOOKS_BUCKET", "aira-sre-runbooks-523234425765-us-east-1")
DEFAULT_PREFIX = os.getenv("S3_RUNBOOKS_PREFIX", "runbooks/")
DEFAULT_CACHE_KEY = os.getenv("S3_CACHE_KEY", "cache/chunk_embeddings_cache.json")
DEFAULT_LOCAL_DIR = PROJECT_ROOT / "knowledge" / "runbooks"
LOCAL_CACHE_FILE = PROJECT_ROOT / "knowledge" / ".chunk_embeddings_cache.json"


def _s3_client():
    # Falls back to default IAM credential chain when explicit keys are unset
    return boto3.client(
        "s3",
        region_name=os.getenv("AWS_REGION_NAME", "us-east-1"),
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
    )


def validate_s3_bucket(s3, bucket: str, region: str) -> bool:
    """Verify the target S3 bucket exists and is accessible."""
    try:
        s3.head_bucket(Bucket=bucket)
        return True
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code in ("404", "NoSuchBucket"):
            print(f"[s3] Bucket '{bucket}' not found in '{region}'.")
        elif code == "403":
            print(f"[s3] Access denied (403) for bucket '{bucket}'.")
        else:
            print(f"[s3] Bucket check failed ({code}): {e}")
        return False
    except EndpointConnectionError as e:
        print(f"[s3] Connection error: {e}")
        return False


def upload_runbooks_to_s3(
    s3,
    bucket: str,
    prefix: str,
    local_dir: Path,
    dry_run: bool = False,
) -> int:
    """Upload local markdown runbooks to S3 with semantic hash metadata."""
    md_files = sorted(local_dir.glob("*.md"))
    if not md_files:
        print(f"[upload] No markdown files found in {local_dir}")
        return 0

    uploaded = 0
    for f in md_files:
        s3_key = f"{prefix.rstrip('/')}/{f.name}"
        content = f.read_text(encoding="utf-8")
        s_hash = RunbookRetriever.compute_semantic_hash(content)

        if dry_run:
            print(f"[dry-run] Upload {f.name} -> s3://{bucket}/{s3_key} (hash: {s_hash[:8]})")
            uploaded += 1
            continue

        try:
            s3.put_object(
                Bucket=bucket,
                Key=s3_key,
                Body=content.encode("utf-8"),
                ContentType="text/markdown",
                Metadata={"semantic-hash": s_hash},
            )
            print(f"[upload] {f.name} -> s3://{bucket}/{s3_key}")
            uploaded += 1
        except Exception as e:
            print(f"[upload] Failed for {f.name}: {e}")

    return uploaded


def sync_cloud_cache(
    s3,
    bucket: str,
    cache_key: str,
    upload: bool = False,
    dry_run: bool = False,
) -> bool:
    """Upload or download the chunk embeddings cache file."""
    if upload:
        if not LOCAL_CACHE_FILE.exists():
            print(f"[cache] {LOCAL_CACHE_FILE.name} not found; skipping upload.")
            return False
        if dry_run:
            print(f"[dry-run] Upload cache -> s3://{bucket}/{cache_key}")
            return True
        try:
            cache_bytes = LOCAL_CACHE_FILE.read_bytes()
            s3.put_object(
                Bucket=bucket,
                Key=cache_key,
                Body=cache_bytes,
                ContentType="application/json",
            )
            print(f"[cache] Uploaded -> s3://{bucket}/{cache_key} ({len(cache_bytes)} bytes)")
            return True
        except Exception as e:
            print(f"[cache] Upload failed: {e}")
            return False

    if dry_run:
        print(f"[dry-run] Fetch cache <- s3://{bucket}/{cache_key}")
        return True
    try:
        resp = s3.get_object(Bucket=bucket, Key=cache_key)
        data = resp["Body"].read()
        LOCAL_CACHE_FILE.write_bytes(data)
        print(f"[cache] Downloaded <- s3://{bucket}/{cache_key} ({len(data)} bytes)")
        return True
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code not in ("NoSuchKey", "404"):
            print(f"[cache] Fetch failed ({code}): {e}")
        return False
    except Exception as e:
        print(f"[cache] Fetch skipped ({type(e).__name__}): {e}")
        return False


def pull_runbooks_from_s3(
    s3,
    bucket: str,
    prefix: str,
    local_dir: Path,
    dry_run: bool = False,
) -> Dict[str, int]:
    """Download markdown runbooks from S3 to local storage."""
    summary = {"downloaded": 0, "errors": 0}
    local_dir.mkdir(parents=True, exist_ok=True)

    try:
        paginator = s3.get_paginator("list_objects_v2")
        pages = paginator.paginate(Bucket=bucket, Prefix=prefix)
        remote_files = [
            obj
            for page in pages
            for obj in page.get("Contents", [])
            if obj["Key"].endswith(".md")
        ]
    except Exception as e:
        print(f"[sync] Failed to list s3://{bucket}/{prefix}: {e}")
        return summary

    if not remote_files:
        print(f"[sync] No .md runbooks found under s3://{bucket}/{prefix}")
        return summary

    for obj in remote_files:
        s3_key = obj["Key"]
        filename = Path(s3_key).name
        local_path = local_dir / filename

        if dry_run:
            print(f"[dry-run] Download {filename} ({obj['Size']} bytes)")
            summary["downloaded"] += 1
            continue

        try:
            s3.download_file(bucket, s3_key, str(local_path))
            print(f"[sync] Downloaded {filename}")
            summary["downloaded"] += 1
        except Exception as e:
            print(f"[sync] Failed to download {filename}: {e}")
            summary["errors"] += 1

    return summary


def main():
    parser = argparse.ArgumentParser(description="S3 Runbook & Embeddings Cache Sync")
    parser.add_argument("--bucket", default=DEFAULT_BUCKET, help="S3 bucket name")
    parser.add_argument("--prefix", default=DEFAULT_PREFIX, help="S3 runbooks prefix")
    parser.add_argument("--cache-key", default=DEFAULT_CACHE_KEY, help="S3 key for chunk cache")
    parser.add_argument("--upload", action="store_true", help="Upload local runbooks and cache to S3")
    parser.add_argument("--dry-run", action="store_true", help="Preview actions without modifying S3 or disk")
    args = parser.parse_args()

    region = os.getenv("AWS_REGION_NAME", "us-east-1")
    s3 = _s3_client()

    if not validate_s3_bucket(s3, args.bucket, region) and not args.dry_run:
        sys.exit(1)

    if args.upload:
        count = upload_runbooks_to_s3(s3, args.bucket, args.prefix, DEFAULT_LOCAL_DIR, dry_run=args.dry_run)
        sync_cloud_cache(s3, args.bucket, args.cache_key, upload=True, dry_run=args.dry_run)
        print(f"[done] Uploaded {count} runbook(s) to s3://{args.bucket}/{args.prefix}")
    else:
        summary = pull_runbooks_from_s3(s3, args.bucket, args.prefix, DEFAULT_LOCAL_DIR, dry_run=args.dry_run)
        sync_cloud_cache(s3, args.bucket, args.cache_key, upload=False, dry_run=args.dry_run)
        print(f"[done] Synced {summary['downloaded']} runbook(s) ({summary['errors']} errors)")


if __name__ == "__main__":
    main()