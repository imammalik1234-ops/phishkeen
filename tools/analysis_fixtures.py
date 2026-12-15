"""Harmless generated qualification inputs; never reads a private email corpus."""
import base64
from email.message import EmailMessage
from email.policy import SMTP
import io
import zipfile


def raster(payload, *, rotate=False):
    from PIL import Image
    import zxingcpp
    symbol = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    pixels = memoryview(zxingcpp.write_barcode_to_image(symbol, scale=3))
    image = Image.frombytes("L", (pixels.shape[1], pixels.shape[0]), pixels.tobytes())
    if rotate:
        image = image.rotate(90, expand=True)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()


def attachment(raw, name, media):
    message = EmailMessage(policy=SMTP)
    message["From"] = "fixture@example.test"
    message["To"] = "analyst@example.test"
    message["Subject"] = "Synthetic attachment inspection"
    message.set_content("Harmless generated qualification input. No attachment is executed.")
    main, sub = media.split("/", 1)
    message.add_attachment(raw, maintype=main, subtype=sub, filename=name)
    return message.as_bytes()


def cases():
    benign = b"From: Alice <alice@example.test>\r\nReply-To: alice@example.test\r\nSubject: Synthetic meeting notes\r\n\r\nMeeting notes: https://example.test/notes\r\n"
    suspicious = (b'From: "ceo@trusted.example" <sender@other.example>\r\nReply-To: reply@third.example\r\n'
        b'Subject: Synthetic deceptive link\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'
        b'<script>window.__pk_xss=1</script><a href="https://bank.example.attacker.test/login">https://bank.example/</a>'
        b'<img src="https://remote.invalid/pixel">')
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
        output.writestr("../../outside.txt", "inert")
        output.writestr("word/vbaProject.bin", b"0" * 50000)
    qr = b"From: fixture@example.test\r\nSubject: Synthetic QR link\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    return {
        "benign": (benign, "completed", "none_detected", set()),
        "suspicious": (suspicious, "completed", "elevated", {"url.display_mismatch", "identity.display_address", "identity.reply_domain"}),
        "qr": (qr + base64.b64encode(raster(b"https://bank.example@127.0.0.1/collect", rotate=True)), "completed", "elevated", {"url.userinfo", "url.ip_literal"}),
        "executable": (attachment(b"MZINERT SYNTHETIC HEADER ONLY", "invoice.pdf.exe", "application/octet-stream"), "partial", "elevated", {"attachment.executable", "attachment.double_extension"}),
        "archive": (attachment(archive.getvalue(), "invoice.docm", "application/vnd.ms-word.document.macroEnabled.12"), "partial", "elevated", {"attachment.archive_path", "attachment.archive_expansion", "attachment.macro"}),
        "body_limit": (b"From: fixture@example.test\r\n\r\n" + b"x" * 65537, "partial", "undetermined", set()),
        "malformed_transfer": (b"From: fixture@example.test\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%", "partial", "undetermined", set()),
        "invalid_image": (qr + base64.b64encode(b"not a PNG"), "partial", "undetermined", set()),
    }
