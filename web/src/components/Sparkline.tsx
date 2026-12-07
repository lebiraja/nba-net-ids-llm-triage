interface SparklineProps {
  bins: number[];
  accentHex?: string;
  label?: string;
}

export function Sparkline({
  bins,
  accentHex = "#0F766E",
  label = "Alert activity over time",
}: SparklineProps) {
  const values = bins.length > 0 ? bins : [0];
  const width = 112;
  const height = 24;
  const padX = 3;
  const padY = 3;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;
  const maxVal = Math.max(1, ...values);

  const count = values.length;
  const stepX = count > 1 ? plotW / (count - 1) : 0;

  const points = values.map((val, idx) => {
    const x = count > 1 ? padX + idx * stepX : width / 2;
    const y = padY + plotH - (val / maxVal) * plotH;
    return { x, y, val };
  });

  const polylinePoints = points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");

  let peak = points[0];
  for (const pt of points) {
    if (pt.val > peak.val) {
      peak = pt;
    }
  }

  const barW = Math.max(3, Math.floor(plotW / Math.max(count, 1)) - 2);

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={`${label}: ${values.join(", ")}`}
      className="shrink-0 overflow-visible"
    >
      <line
        x1={padX}
        y1={height - padY}
        x2={width - padX}
        y2={height - padY}
        stroke="#E2E8F0"
        strokeWidth="1"
      />
      {points.map((pt, idx) => {
        const barH = pt.val > 0 ? Math.max(2, (pt.val / maxVal) * plotH) : 0;
        if (barH === 0) {
          return null;
        }
        return (
          <rect
            key={idx}
            x={(pt.x - barW / 2).toFixed(1)}
            y={(padY + plotH - barH).toFixed(1)}
            width={barW}
            height={barH.toFixed(1)}
            rx="1"
            fill={accentHex}
            fillOpacity="0.18"
          />
        );
      })}
      {count > 1 ? (
        <polyline
          fill="none"
          stroke={accentHex}
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={polylinePoints}
        />
      ) : null}
      {peak && peak.val > 0 ? (
        <circle
          cx={peak.x.toFixed(1)}
          cy={peak.y.toFixed(1)}
          r="2.5"
          fill={accentHex}
          stroke="#FFFFFF"
          strokeWidth="1"
        />
      ) : null}
    </svg>
  );
}
