import { useMemo } from "react";
import { encode } from "uqr";

export interface QrCodeSvgProps {
  value: string;
  label?: string;
}

const QUIET_ZONE = 2;

/**
 * Declarative React SVG QR matrix renderer.
 * Uses only `<svg>` and `<rect>` elements with CSS classes (no innerHTML, no data URLs, no inline styles).
 */
export function QrCodeSvg({
  value,
  label = "Device link QR code",
}: QrCodeSvgProps) {
  const matrix = useMemo(() => encode(value, { ecc: "M" }), [value]);
  const totalSize = matrix.size + QUIET_ZONE * 2;

  const rects: Array<{ x: number; y: number; key: string }> = [];
  for (let y = 0; y < matrix.size; y += 1) {
    const row = matrix.data[y];
    for (let x = 0; x < matrix.size; x += 1) {
      if (row[x]) {
        rects.push({ x: x + QUIET_ZONE, y: y + QUIET_ZONE, key: `${x}-${y}` });
      }
    }
  }

  return (
    <svg
      className="qr-svg"
      viewBox={`0 0 ${totalSize} ${totalSize}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect className="qr-bg" x={0} y={0} width={totalSize} height={totalSize} />
      {rects.map((cell) => (
        <rect
          key={cell.key}
          className="qr-module"
          x={cell.x}
          y={cell.y}
          width={1}
          height={1}
        />
      ))}
    </svg>
  );
}
