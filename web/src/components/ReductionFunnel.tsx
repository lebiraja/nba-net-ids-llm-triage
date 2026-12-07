interface ReductionFunnelProps {
  alerts: number;
  groups: number;
  reductionRatio: number;
}

export function ReductionFunnel({
  alerts,
  groups,
  reductionRatio,
}: ReductionFunnelProps) {
  const ratioLabel =
    groups > 0 ? `${reductionRatio.toFixed(1)}x` : "—";

  return (
    <div
      className="flex items-center gap-3 bg-slate-50 border border-slate-200 rounded-md px-3 py-2 shrink-0"
      aria-label={`${alerts} raw alerts collapsed into ${groups} ranked incidents`}
    >
      <div className="min-w-[56px]">
        <div className="text-[32px] leading-none font-semibold text-slate-900 tabular-nums">
          {alerts}
        </div>
        <div className="text-[13px] font-medium text-slate-600 mt-0.5 leading-tight">
          Raw alerts
        </div>
      </div>

      <svg
        width="72"
        height="34"
        viewBox="0 0 96 48"
        aria-hidden="true"
        className="shrink-0"
      >
        <polygon
          points="4,4 88,16 88,32 4,44"
          fill="#CCFBF1"
          stroke="#0F766E"
          strokeWidth="1.5"
        />
        <line
          x1="28"
          y1="8"
          x2="28"
          y2="40"
          stroke="#0F766E"
          strokeOpacity="0.35"
          strokeDasharray="2 2"
        />
        <line
          x1="58"
          y1="12"
          x2="58"
          y2="36"
          stroke="#0F766E"
          strokeOpacity="0.35"
          strokeDasharray="2 2"
        />
      </svg>

      <div className="min-w-[62px]">
        <div className="text-[32px] leading-none font-semibold text-teal-800 tabular-nums">
          {groups}
        </div>
        <div className="text-[13px] font-medium text-slate-600 mt-0.5 leading-tight">
          Incidents
        </div>
      </div>

      <div className="border-l border-slate-200 pl-3 min-w-[60px]">
        <div className="text-[22px] leading-none font-semibold text-slate-900 tabular-nums">
          {ratioLabel}
        </div>
        <div className="text-[13px] font-medium text-slate-600 mt-1 leading-tight">
          Reduction
        </div>
      </div>
    </div>
  );
}
