# SPDX-License-Identifier: EPL-2.0
"""Read a one-file multipart request into an automatically closed staging file."""
from __future__ import annotations

import re
from hashlib import sha256
from contextlib import contextmanager
from dataclasses import dataclass
from email import policy
from email.parser import BytesHeaderParser
from tempfile import TemporaryFile
from typing import BinaryIO

MAX_CONTENT = 64 * 1024 * 1024
FRAMING_LIMIT = 1024 * 1024
CHUNK = 64 * 1024
HEADER_LIMIT = 16 * 1024


class InputError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class StagedUpload:
    filename: str
    media_type: str
    content: BinaryIO
    size: int
    sha256_digest: str


def part_metadata(staged):
    headers = bytearray()
    while len(headers) < HEADER_LIMIT:
        line = staged.readline(HEADER_LIMIT - len(headers))
        if not line.endswith(b"\r\n"):
            break
        if line == b"\r\n":
            break
        headers.extend(line)
    else:
        raise InputError(400, "Multipart headers are too large")
    if line != b"\r\n":
        raise InputError(400, "Malformed multipart headers")
    message = BytesHeaderParser(policy=policy.default).parsebytes(bytes(headers))
    if message.defects or len(message.get_all("Content-Disposition", [])) != 1:
        raise InputError(400, "Expected one content disposition")
    disposition = message["Content-Disposition"]
    if (
        disposition.defects
        or disposition.content_disposition != "form-data"
        or disposition.params.get("name") != "content"
    ):
        raise InputError(400, "Expected a file part named content")
    name = disposition.params.get("filename", "")
    if (
        not name.strip()
        or name in (".", "..")
        or len(name.encode("utf-8")) > 255
        or re.search(r"[\\/\x00-\x1f\x7f]", name)
    ):
        raise InputError(400, "Expected a valid file name")
    media_headers = message.get_all("Content-Type", [])
    if (
        len(media_headers) > 1
        or (media_headers and media_headers[0].defects)
        or message.get("Content-Transfer-Encoding") is not None
    ):
        raise InputError(400, "Invalid multipart content headers")
    media = message.get_content_type() if media_headers else "application/octet-stream"
    if len(media.encode("utf-8")) > 128:
        raise InputError(400, "Invalid file media type")
    return name, media


def content_end(staged, start, size, boundary):
    marker = b"\r\n--" + boundary
    pattern = re.compile(re.escape(marker))
    # Overlap adjacent blocks so a delimiter split across reads is recognized.
    for offset in range(start, size, CHUNK):
        staged.seek(offset)
        block = staged.read(CHUNK + len(marker) - 1)
        for candidate in pattern.finditer(block):
            staged.seek(offset + candidate.end())
            line = staged.readline(HEADER_LIMIT + 1)
            if line.endswith(b"\r\n"):
                line = line[:-2]
            elif staged.tell() != size:
                continue
            suffix = line.rstrip(b" \t")
            if suffix == b"":
                raise InputError(400, "Expected exactly one content file")
            if suffix == b"--":
                if staged.tell() != size:
                    raise InputError(400, "Unexpected data after closing boundary")
                return offset + candidate.start()
    raise InputError(400, "Missing closing multipart boundary")


@contextmanager
def read_upload(stream, size, boundary):
    if size > MAX_CONTENT + FRAMING_LIMIT:
        raise InputError(413, "Multipart request exceeds the upload limit")
    if (
        not boundary
        or not re.fullmatch(r"[0-9A-Za-z'()+_,./:=? -]{1,70}", boundary)
        or boundary.endswith(" ")
    ):
        raise InputError(400, "Invalid multipart boundary")
    delimiter = boundary.encode("ascii")
    with TemporaryFile("w+b") as staged:
        remaining = size
        while remaining:
            data = stream.read(min(CHUNK, remaining))
            if not data:
                raise InputError(400, "Incomplete multipart request")
            staged.write(data)
            remaining -= len(data)
        staged.seek(0)
        opening = staged.readline(HEADER_LIMIT + 1)
        if (
            not opening.endswith(b"\r\n")
            or opening[:-2].rstrip(b" \t") != b"--" + delimiter
        ):
            raise InputError(400, "Missing opening multipart boundary")
        filename, media_type = part_metadata(staged)
        start = staged.tell()
        end = content_end(staged, start, size, delimiter)
        if end == start:
            raise InputError(400, "Content file is empty")
        if end - start > MAX_CONTENT:
            raise InputError(413, "Content file exceeds the upload limit")
        staged.truncate(end)
        staged.seek(start)
        digest = sha256()
        while chunk := staged.read(CHUNK):
            digest.update(chunk)
        staged.seek(start)
        yield StagedUpload(filename, media_type, staged, end - start, digest.hexdigest())
