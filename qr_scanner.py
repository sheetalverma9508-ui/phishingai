"""
PhishGuard AI - Offline QR Code Image Decoder
=============================================
Extracts embedded text/URLs from uploaded QR code images safely on the server
without ever visiting, opening, or fetching the decoded destination.
"""

from __future__ import annotations

import io
import os
from typing import Iterable

import cv2
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

MAX_QR_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}


def _pil_to_bgr(img: Image.Image) -> np.ndarray:
    """Convert any PIL image (including RGBA with transparent background) to OpenCV BGR."""
    img = ImageOps.exif_transpose(img)
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        white_bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        composited = Image.alpha_composite(white_bg, rgba).convert("RGB")
    else:
        composited = img.convert("RGB")
    rgb_array = np.array(composited)
    return cv2.cvtColor(rgb_array, cv2.COLOR_RGB2BGR)


def _candidate_variants(bgr: np.ndarray) -> Iterable[np.ndarray]:
    """Yield progressively enhanced image variants to maximize QR decode reliability."""
    yield bgr
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    yield gray

    # Add quiet-zone border in case QR was cropped tightly to the edge
    bordered = cv2.copyMakeBorder(gray, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
    yield bordered

    # Upscale small QR images for sharper module boundaries
    h, w = bordered.shape[:2]
    if min(h, w) < 400:
        yield cv2.resize(bordered, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)

    # Adaptive/Otsu binary threshold for noisy or low-contrast photos
    _, otsu = cv2.threshold(bordered, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield otsu


def decode_qr_from_bytes(image_bytes: bytes, filename: str = "") -> str:
    """
    Safely decode the first readable QR payload from uploaded image bytes.
    Raises ValueError with an actionable message on invalid files or missing QR codes.
    """
    if not image_bytes:
        raise ValueError("Uploaded file is empty. Please choose a QR code image.")
    if len(image_bytes) > MAX_QR_FILE_BYTES:
        raise ValueError("QR image is too large (maximum allowed size is 5 MB).")

    if filename:
        ext = os.path.splitext(filename.lower())[1]
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise ValueError(
                "Unsupported image format. Please upload a PNG, JPG, WEBP, BMP, or GIF image."
            )

    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            pil_img.load()
            bgr = _pil_to_bgr(pil_img)
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ValueError("Could not read this image file. Please upload a valid QR code image.") from exc

    detector = cv2.QRCodeDetector()

    for variant in _candidate_variants(bgr):
        data, _, _ = detector.detectAndDecode(variant)
        if data and data.strip():
            return data.strip()

        ok, decoded_info, _, _ = detector.detectAndDecodeMulti(variant)
        if ok and decoded_info:
            for item in decoded_info:
                if item and item.strip():
                    return item.strip()

    raise ValueError(
        "No readable QR code was detected in this image. Ensure the QR code is clear, "
        "unblurred, and has a white border around it."
    )
