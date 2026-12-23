"""A SHA256 a file states under its own key, and the notations left alone."""

from __future__ import annotations

import pytest

from dirsift.analyze import analyze
from dirsift.asn import AsnTable
from dirsift.detections.collect import NOT_SHAREABLE, collect
from dirsift.detections.options import Options
from dirsift.extract import extract_iocs
from dirsift.models import Entry, ScanResult

DIGEST = "591a7a90a873d78f7498fafae03e422f8ec76fd14790e298f9428e32e41d2e7d"
URL = "http://203.0.113.24/files/manifest.json"


def hashes(text: str) -> list[str]:
    return [i.value for i in extract_iocs(text, URL) if i.ioc_type == "hash"]


@pytest.mark.parametrize(
    "text",
    [
        f'{{"sha256":"{DIGEST}"}}',
        f'{{"expected_sha256": "{DIGEST.upper()}"}}',
        f"sha256 = {DIGEST}",
        f"SHA-256: {DIGEST}",
    ],
)
def test_a_stated_hash_is_lifted(text: str):
    assert hashes(text) == [DIGEST]


@pytest.mark.parametrize(
    "text",
    [
        f'hash = "sha256:{DIGEST}"',
        f"image@sha256:{DIGEST}",
        f"requests==2.32.0 --hash=sha256:{DIGEST}",
        f'"sha256": "{DIGEST}00"',
        f"{DIGEST}  file.bin",
    ],
)
def test_lock_files_digests_and_bare_hashes_are_left_alone(text: str):
    assert hashes(text) == []


def test_a_stated_hash_never_reaches_a_rule():
    text = f'{{"sha256":"{DIGEST}"}}'
    entry = Entry(url=URL, name="manifest.json", depth=1, kind="config", text_preview=text,
                  parent_url="http://203.0.113.24/files/", fetched_bytes=len(text))
    result, _ = analyze(
        ScanResult(root_url="http://203.0.113.24/files/", entries=[entry]), asn_table=AsnTable()
    )
    collected = collect(result, Options())
    assert DIGEST not in [i.value for i in collected.indicators]
    assert ("hash", NOT_SHAREABLE) in collected.dropped
