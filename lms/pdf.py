"""Minimal pure-Python PDF 1.4 writer for personal data exports."""

LINES_PER_PAGE = 45


def _escape_pdf_text(text):
    """Escape characters that have special meaning inside PDF text strings."""
    clean = str(text).encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_page_stream(title, page_lines, page_number, total_pages):
    """Turn one page of lines into PDF drawing instructions."""
    heading = title if total_pages == 1 else f"{title} (Page {page_number} of {total_pages})"
    ops = [
        "BT",
        "/F1 14 Tf",
        "50 760 Td",
        f"({_escape_pdf_text(heading)}) Tj",
        "/F1 10 Tf",
        "0 -22 Td",
    ]
    for line in page_lines:
        ops.append(f"({_escape_pdf_text(line)}) Tj")
        ops.append("0 -14 Td")
    ops.append("ET")
    return "\n".join(ops).encode("latin-1")


def build_simple_pdf(title, lines):
    """Build a valid multi-page PDF 1.4 document with plain Helvetica text.

    Keeping this in pure Python avoids extra native PDF dependencies while
    still handling exports that spill onto more than one page.
    """
    chunks = [
        lines[i : i + LINES_PER_PAGE]
        for i in range(0, max(len(lines), 1), LINES_PER_PAGE)
    ]
    total_pages = len(chunks)

    # Object 1 is the catalog, object 2 is the page tree, object 3 is the font.
    # Each page then takes two objects: the Page dictionary and its Contents stream.
    page_ids = []
    page_objects = []
    next_id = 4
    for index, page_lines in enumerate(chunks, start=1):
        page_id = next_id
        stream_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)

        stream = _build_page_stream(title, page_lines, index, total_pages)
        page_objects.append(
            f"{page_id} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {stream_id} 0 R >> endobj\n".encode(
                "ascii"
            )
        )
        page_objects.append(
            f"{stream_id} 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
            + stream
            + b"\nendstream endobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {total_pages} >> endobj\n".encode(
            "ascii"
        ),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        *page_objects,
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)

    xref_pos = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(output)
