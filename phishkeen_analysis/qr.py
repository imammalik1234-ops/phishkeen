"""PNG/JPEG single-frame QR reading. Call only in a disposable limited process."""
import io
import struct
import warnings

PIXELS = 262144
SYMBOLS = 8


def decode(raw):
    from PIL import Image, UnidentifiedImageError
    import zxingcpp
    # This module is child-only; no shared application-global decoder state.
    Image.MAX_IMAGE_PIXELS = PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw), formats=["PNG", "JPEG"]) as image:
                width, height = image.size
                if width * height > PIXELS or max(width, height) > 2048:
                    return None, [], "image_pixel_limit"
                if getattr(image, "n_frames", 1) != 1:
                    return None, [], "animated_image_unsupported"
                gray = image.convert("L")
                raster = b"PK-GRAY1\0" + struct.pack("!II", width, height) + gray.tobytes()
                symbols = zxingcpp.read_barcodes(gray, formats=zxingcpp.BarcodeFormat.QRCode,
                    try_rotate=True, try_invert=True)
                payloads = [bytes(symbol.bytes) for symbol in symbols[:SYMBOLS] if symbol.valid]
                gap = "qr_symbol_limit" if len(symbols) >= SYMBOLS else None
                if any(len(payload) > 4096 for payload in payloads):
                    gap = "qr_payload_limit"
                return raster, [p for p in payloads if len(p) <= 4096], gap
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        return None, [], "image_pixel_limit"
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        return None, [], "image_decode_failed"
