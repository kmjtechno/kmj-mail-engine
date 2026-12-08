#!/usr/bin/env python3
"""Conservative PR build optimization; never skips a required build or security check."""
import argparse
import os
import re
import subprocess

SHA = re.compile(r"[0-9a-f]{40}\Z")
# A single new/unknown path (including workflow, build scripts, Rust, manifests,
# lockfiles, generated assets, or nonregular files) forces the original profile.
PYTHON = re.compile(rb"kmj/[A-Za-z0-9_-]+\.py\Z")
MAX_DIFF = 1024 * 1024

def choose(event, records):
    if event != "pull_request" or not records or len(records) > MAX_DIFF:
        return "full"
    if not records.endswith(b"\0"):
        return "full"
    fields = records[:-1].split(b"\0")
    if len(fields) % 2:
        return "full"
    for meta, path in zip(fields[::2], fields[1::2]):
        # --raw -z --no-renames --no-abbrev: ordinary existing file modifications
        # only; creations/deletions/renames/mode changes are intentionally full.
        if not re.fullmatch(rb":100644 100644 [0-9a-f]{40} [0-9a-f]{40} M", meta):
            return "full"
        if not PYTHON.fullmatch(path):
            return "full"
    return "fast-pr"

def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True,
                          timeout=60).stdout

def plan(event, base, head):
    if event != "pull_request" or not SHA.fullmatch(base) or not SHA.fullmatch(head):
        return "full"
    try:
        if git("rev-parse", "HEAD").decode().strip() != head:
            return "full"
        # Fetch immutable base only. Do not run any base/PR-provided shell.
        git("fetch", "--no-tags", "--depth=1", "origin", base)
        raw = git("diff", "--raw", "-z", "--no-renames", "--no-abbrev",
                  "--no-ext-diff", base, head, "--")
        return choose(event, raw)
    except (OSError, ValueError, subprocess.SubprocessError):
        return "full"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    a = parser.parse_args()
    profile = plan(a.event, a.base, a.head)
    print("KMJ_SMART_CI_PROFILE=" + profile)
    print("KMJ_REQUIRED_BUILD=UNCHANGED")
    # Never publish this plan as release admission or a reused binary receipt.
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="ascii") as out:
        out.write("profile=" + profile + "\n")
if __name__ == "__main__":
    main()
