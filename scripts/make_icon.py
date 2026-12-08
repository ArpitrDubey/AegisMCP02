"""Generate AegisMCP02 shield icon (.ico) using Pillow."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont


def make_shield_icon(output_path: Path) -> Path:
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer shield polygon
    outer = [
        (128, 16),
        (228, 56),
        (224, 134),
        (196, 194),
        (128, 240),
        (60, 194),
        (32, 134),
        (28, 56),
    ]
    draw.polygon(outer, fill=(17, 24, 39, 255), outline=(16, 185, 129, 255))

    # Thicker emerald border
    for i in range(8):
        draw.line(outer + [outer[0]], fill=(16, 185, 129, 255), width=8)

    # Inner accent shield
    inner = [
        (128, 34),
        (210, 68),
        (206, 132),
        (182, 182),
        (128, 222),
        (74, 182),
        (50, 132),
        (46, 68),
    ]
    draw.polygon(inner, fill=(10, 14, 26, 255), outline=(59, 130, 246, 220))

    # Crisp geometric "A" in the center
    # Left leg, right leg, crossbar
    draw.polygon([(128, 66), (80, 186), (102, 186), (128, 114), (154, 186), (176, 186)], fill=(16, 185, 129, 255))
    draw.rectangle([(102, 142), (154, 158)], fill=(16, 185, 129, 255))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(
        str(output_path),
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    return output_path


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    out = make_shield_icon(root / "aegismcp02.ico")
    print(f"Generated {out}")
