"""QR code SVG generator for ephemeral pairing payloads."""

from __future__ import annotations

import io
import json
from typing import Any, Dict


def generate_qr_svg(payload: Dict[str, Any]) -> str:
    """Render a JSON payload as an inline SVG QR code without logging secrets."""
    import qrcode
    import qrcode.image.svg

    serialized = json.dumps(payload, separators=(",", ":"))
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(serialized)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")
