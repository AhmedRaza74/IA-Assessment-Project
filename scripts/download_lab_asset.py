"""Resume a public lab asset download and verify its published checksum."""
import argparse
import hashlib
from pathlib import Path
import time

import requests

parser = argparse.ArgumentParser()
parser.add_argument("--url", required=True)
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--sha256", required=True)
args = parser.parse_args()
args.output.parent.mkdir(parents=True, exist_ok=True)

for attempt in range(1, 4):
    offset = args.output.stat().st_size if args.output.exists() else 0
    try:
        headers = {"Range": f"bytes={offset}-"} if offset else {}
        with requests.get(args.url, headers=headers, stream=True, timeout=(20, 60)) as response:
            response.raise_for_status()
            append = offset > 0 and response.status_code == 206
            if not append:
                offset = 0
            downloaded = offset
            next_report = downloaded + 50 * 1024 * 1024
            with args.output.open("ab" if append else "wb") as target:
                for chunk in response.iter_content(1024 * 1024):
                    if not chunk:
                        continue
                    target.write(chunk)
                    downloaded += len(chunk)
                    if downloaded >= next_report:
                        print(f"Downloaded {downloaded / 1024 / 1024:.0f} MiB", flush=True)
                        next_report = downloaded + 50 * 1024 * 1024
        break
    except requests.RequestException as error:
        print(f"Download attempt {attempt}: {type(error).__name__}", flush=True)
        if attempt == 3:
            raise SystemExit(1)
        time.sleep(2)

with args.output.open("rb") as stream:
    actual = hashlib.file_digest(stream, "sha256").hexdigest()
if actual.lower() != args.sha256.lower():
    raise SystemExit("Checksum mismatch; do not import this asset")
print("SHA256 verified:", actual, flush=True)
