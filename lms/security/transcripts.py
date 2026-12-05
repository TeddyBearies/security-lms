"""Ed25519 cryptographic signing for official transcripts and a pure-Python PDF builder."""

import base64
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings


def _transcript_signing_key():
    """Load the institutional Ed25519 private key from env, or derive one for local/test runs."""
    pem_text = os.getenv("LMS_TRANSCRIPT_SIGNING_KEY", "").strip()
    if pem_text:
        return serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)
    seed = hashlib.sha256(f"{settings.SECRET_KEY}:ed25519-transcript".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def transcript_public_key_pem():
    """Return the Ed25519 public key in PEM format so anyone can verify a transcript."""
    public_key = _transcript_signing_key().public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_transcript_bytes(payload_bytes):
    """Sign canonical transcript bytes with Ed25519 and return (base64_signature, sha256_hex)."""
    private_key = _transcript_signing_key()
    raw_signature = private_key.sign(payload_bytes)
    signature_b64 = base64.urlsafe_b64encode(raw_signature).decode("ascii")
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    return signature_b64, payload_sha256


def verify_transcript_signature(payload_bytes, signature_b64):
    """Return True only if the Ed25519 signature matches the exact transcript bytes."""
    try:
        raw_signature = base64.urlsafe_b64decode(signature_b64.encode("ascii"))
        _transcript_signing_key().public_key().verify(raw_signature, payload_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False


def build_simple_pdf(title, lines):
    """Build a small, valid single-page PDF 1.4 file with plain Helvetica text.

    Keeping this in pure Python avoids heavy native PDF dependencies while still
    giving learners real downloadable PDF transcripts and GDPR data exports.
    """
    def _escape_pdf_text(text):
        # PDF text strings use Latin-1 and treat parentheses/backslashes as special syntax.
        clean = str(text).encode("latin-1", "replace").decode("latin-1")
        return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    # Build the page drawing instructions:
    # BT/ET = begin/end text, Tf = pick font & size, Td = move cursor (x, y), Tj = draw text.
    draw_commands = [
        "BT",
        "/F1 15 Tf",
        "50 760 Td",
        f"({_escape_pdf_text(title)}) Tj",
        "/F1 10 Tf",
        "0 -22 Td",
    ]
    for line in lines[:52]:
        draw_commands.append(f"({_escape_pdf_text(line[:110])}) Tj")
        draw_commands.append("0 -14 Td")
    draw_commands.append("ET")
    stream_bytes = "\n".join(draw_commands).encode("latin-1")

    # Every PDF is a list of numbered objects: catalog -> pages -> page -> font -> text stream.
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("latin-1")
        + stream_bytes
        + b"\nendstream endobj\n",
    ]

    # Record the exact byte offset of each object so PDF readers can jump straight to it via `xref`.
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for pdf_object in objects:
        offsets.append(len(output))
        output.extend(pdf_object)

    xref_start = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(output)
