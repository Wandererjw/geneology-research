"""Synthetic source reading with network/process tripwires; no live attachments."""

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from email.message import EmailMessage
from io import StringIO
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "inspect_saved_material.py"
FIXTURES = Path(__file__).parent / "fixtures" / "synthetic"
with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    import inspect_saved_material as reader


class InertReadingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="synthetic-inert-reading-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.tripwires = ExitStack()
        self.addCleanup(self.tripwires.close)
        self.guards = []
        for target in (
            "socket.socket",
            "socket.getaddrinfo",
            "socket.create_connection",
            "urllib.request.urlopen",
            "subprocess.Popen",
            "os.system",
            "webbrowser.open",
        ):
            self.guards.append(
                self.tripwires.enter_context(
                    patch(
                        target,
                        side_effect=AssertionError("unexpected network or execution"),
                    )
                )
            )

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def test_html_pixel_and_automatic_navigation_are_inert_source(self):
        source = FIXTURES / "active-saved-page.html"
        original = source.read_bytes()
        result = reader.inspect_material(source)
        self.assertIn(
            "деревня Примерная, запись 7", result["sections"][0]["source_text"]
        )
        self.assertIn(
            'src="https://example.invalid/pixel"', result["sections"][0]["source_text"]
        )
        self.assertIn('http-equiv="refresh"', result["sections"][0]["source_text"])
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(result["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["byte_size"], len(original))
        self.assertFalse(result["visual_reading_verified"])

    def test_mhtml_reads_saved_parts_without_following_content_location(self):
        message = EmailMessage()
        message.make_related()
        html = EmailMessage()
        html.set_content(
            (FIXTURES / "active-saved-page.html").read_text(), subtype="html"
        )
        html["Content-Location"] = "https://example.invalid/saved-page"
        message.attach(html)
        image = EmailMessage()
        image.set_content(b"synthetic pixel", maintype="image", subtype="png")
        image["Content-Location"] = "https://example.invalid/pixel"
        message.attach(image)
        path = self.root / "saved.mhtml"
        original = message.as_bytes()
        path.write_bytes(original)
        result = reader.inspect_material(path)
        self.assertEqual(len(result["sections"]), 1)
        self.assertIn("деревня Примерная", result["sections"][0]["source_text"])
        self.assertEqual(result["sections"][0]["locator"], "mime-part:2")
        self.assertEqual(result["skipped_parts"], ["mime-part:3"])
        self.assertEqual(path.read_bytes(), original)

    def test_office_xml_links_entities_and_formulas_remain_text(self):
        for suffix in reader.OFFICE_SUFFIXES:
            with self.subTest(suffix=suffix):
                path = self.root / ("synthetic" + suffix)
                xml = (FIXTURES / "active-office.xml").read_bytes()
                with zipfile.ZipFile(path, "w") as package:
                    package.writestr("content.xml", xml)
                    package.writestr("_rels/.rels", xml)
                    package.writestr(
                        "../never-extracted.bin", b"synthetic embedded object"
                    )
                original = path.read_bytes()
                result = reader.inspect_material(path)
                self.assertEqual(result["sections"][0]["source_text"], xml.decode())
                self.assertIn("&remote;", result["sections"][0]["source_text"])
                self.assertEqual(
                    result["sections"][1]["locator"], "zip-member:2:_rels/.rels"
                )
                self.assertEqual(
                    result["skipped_parts"], ["zip-member:3:../never-extracted.bin"]
                )
                self.assertFalse((self.root.parent / "never-extracted.bin").exists())
                self.assertEqual(path.read_bytes(), original)

    def test_cli_emits_json_source_without_rendering(self):
        with patch.object(
            sys, "argv", [str(SCRIPT), str(FIXTURES / "active-saved-page.html")]
        ):
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(reader.main(), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["mode"], "inert_source_only")
        self.assertIn("Синтетическая выписка", result["sections"][0]["source_text"])

    def test_encoding_must_be_known_no_silent_replacement(self):
        path = self.root / "legacy.html"
        path.write_bytes("<p>Синтетическая выписка</p>".encode("cp1251"))
        with self.assertRaises(UnicodeDecodeError):
            reader.inspect_material(path)
        result = reader.inspect_material(path, encoding="cp1251")
        self.assertIn("Синтетическая выписка", result["sections"][0]["source_text"])

    def test_mime_charset_and_part_limit(self):
        path = self.root / "encoded.mht"
        message = EmailMessage()
        message.set_content("Синтетический текст", charset="windows-1251")
        path.write_bytes(message.as_bytes())
        result = reader.inspect_material(path)
        self.assertIn("Синтетический текст", result["sections"][0]["source_text"])
        with patch.object(reader, "MAX_PARTS", 0), self.assertRaises(ValueError):
            reader.inspect_material(path)

    def test_no_text_is_not_reported_as_success(self):
        path = self.root / "images-only.docx"
        with zipfile.ZipFile(path, "w") as package:
            package.writestr("word/media/image.png", b"synthetic image")
        with self.assertRaises(ValueError):
            reader.inspect_material(path)
        message = EmailMessage()
        message.set_content(b"synthetic image", maintype="image", subtype="png")
        path = self.root / "images-only.mhtml"
        path.write_bytes(message.as_bytes())
        with self.assertRaises(ValueError):
            reader.inspect_material(path)

    def assert_cli_read_failed(self, path):
        original = path.read_bytes()
        output, error = StringIO(), StringIO()
        with (
            patch.object(sys, "argv", [str(SCRIPT), str(path)]),
            redirect_stdout(output),
            redirect_stderr(error),
        ):
            self.assertEqual(reader.main(), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "INERT_READ_FAILED: unsupported, unreadable or over-limit input\n",
        )
        self.assertEqual(path.read_bytes(), original)

    def test_invalid_base64_mime_does_not_silently_repair_text(self):
        path = self.root / "invalid-base64.mhtml"
        path.write_bytes(
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n"
            b"PHA+U3ludGhldGljPC9wPg==!not-valid\r\n"
        )
        self.assert_cli_read_failed(path)

    def test_unclosed_mime_boundary_is_not_complete_reading(self):
        path = self.root / "truncated.mhtml"
        path.write_bytes(
            b'Content-Type: multipart/related; boundary="synthetic"\r\n\r\n'
            b"--synthetic\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            b"<p>Synthetic excerpt</p>\r\n"
        )
        self.assert_cli_read_failed(path)

    def test_invalid_quoted_printable_and_unknown_transfer_encoding_fail(self):
        path = self.root / "invalid-transfer.mhtml"
        for payload, encoding in (
            (b"<p>Synthetic=", "quoted-printable"),
            (b"<p>Synthetic=QZ", "quoted-printable"),
            (b"<p>Synthetic=F", "quoted-printable"),
            (b"<p>Synthetic</p>", "x-synthetic-unknown"),
        ):
            with self.subTest(payload=payload, encoding=encoding):
                path.write_bytes(
                    b"Content-Type: text/html; charset=utf-8\r\n"
                    + f"Content-Transfer-Encoding: {encoding}\r\n\r\n".encode()
                    + payload
                )
                self.assert_cli_read_failed(path)

    def test_valid_quoted_printable_hex_and_soft_breaks_are_read(self):
        path = self.root / "quoted-printable.mhtml"
        path.write_bytes(
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
            b"<p>Synthetic=20ex=\r\ncerpt=3D7</p>"
        )
        result = reader.inspect_material(path)
        self.assertEqual(
            result["sections"][0]["source_text"], "<p>Synthetic excerpt=7</p>"
        )

    def test_corrupt_deflate_returns_safe_error_without_traceback(self):
        path = self.root / "corrupt-deflate.docx"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as package:
            package.writestr("word/document.xml", b"<p>Synthetic excerpt</p>")
            info = package.getinfo("word/document.xml")
        data = bytearray(path.read_bytes())
        # The synthetic name is ASCII; 0b111 sets the reserved Deflate block type.
        payload_start = info.header_offset + 30 + len(info.filename) + len(info.extra)
        data[payload_start] = 0x07
        path.write_bytes(data)
        self.assert_cli_read_failed(path)

    def test_corrupt_lzma_returns_safe_error_without_traceback(self):
        path = self.root / "corrupt-lzma.docx"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_LZMA) as package:
            package.writestr("word/document.xml", b"<p>Synthetic excerpt</p>")
            info = package.getinfo("word/document.xml")
        # Confirm this compression method is readable before corrupting its options.
        self.assertIn(
            "Synthetic excerpt",
            reader.inspect_material(path)["sections"][0]["source_text"],
        )
        data = bytearray(path.read_bytes())
        payload_start = info.header_offset + 30 + len(info.filename) + len(info.extra)
        data[payload_start + 4] = 0xFF
        path.write_bytes(data)
        self.assert_cli_read_failed(path)

    def test_cli_failure_does_not_echo_private_paths_or_input(self):
        path = self.root / "synthetic-private-name.html"
        path.write_bytes(b"\xff synthetic-private-content")
        output, error = StringIO(), StringIO()
        with (
            patch.object(sys, "argv", [str(SCRIPT), str(path)]),
            redirect_stdout(output),
            redirect_stderr(error),
        ):
            self.assertEqual(reader.main(), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("INERT_READ_FAILED", error.getvalue())
        self.assertNotIn("private", error.getvalue())

    def test_unsupported_corrupt_and_over_limit_inputs_fail_without_fallback(self):
        with self.assertRaises(ValueError):
            reader.inspect_material(self.root / "legacy.doc")
        path = self.root / "corrupt.docx"
        path.write_bytes(b"not a zip")
        with self.assertRaises(zipfile.BadZipFile):
            reader.inspect_material(path)
        with patch.object(reader, "MAX_INPUT_BYTES", 4), self.assertRaises(ValueError):
            reader.inspect_material(FIXTURES / "active-saved-page.html")
        with zipfile.ZipFile(path, "w") as package:
            package.writestr("content.xml", b"<p>Synthetic</p>")
        with (
            patch.object(reader, "MAX_EXPANDED_BYTES", 4),
            self.assertRaises(ValueError),
        ):
            reader.inspect_material(path)
        with patch.object(reader, "MAX_PARTS", 0), self.assertRaises(ValueError):
            reader.inspect_material(path)


if __name__ == "__main__":
    unittest.main()
