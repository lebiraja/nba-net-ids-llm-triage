import { useEffect, useMemo, useRef } from "react";
import * as echarts from "echarts/core";
import { BarChart, LineChart } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import type { GroupTimelineResponse } from "../types";
import { formatDuration, formatUtcTime } from "../utils/format";

echarts.use([BarChart, LineChart, GridComponent, TooltipComponent, CanvasRenderer]);

interface TimelineChartProps {
  timeline: GroupTimelineResponse | null;
  sparkline: number[];
  firstEpoch: number;
  lastEpoch: number;
  loading?: boolean;
}

interface ChartPoint {
  label: string;
  count: number;
}

function canUseCanvas(): boolean {
  if (
    typeof document === "undefined" ||
    (typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent))
  ) {
    return false;
  }
  try {
    const probe = document.createElement("canvas");
    return Boolean(probe.getContext?.("2d"));
  } catch {
    return false;
  }
}

export function TimelineChart({
  timeline,
  sparkline,
  firstEpoch,
  lastEpoch,
  loading = false,
}: TimelineChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  const points: ChartPoint[] = useMemo(() => {
    if (timeline && timeline.buckets.length > 1) {
      return timeline.buckets.map((bucket) => ({
        label: formatUtcTime(bucket.start_epoch).replace(" UTC", ""),
        count: bucket.count,
      }));
    }

    const bins = sparkline.length > 0 ? sparkline : [timeline?.buckets[0]?.count ?? 0];
    const span = Math.max(0, lastEpoch - firstEpoch);
    return bins.map((count, idx) => {
      if (span <= 0) {
        return { label: `Bin ${idx + 1}`, count };
      }
      const offsetS = ((idx + 0.5) / bins.length) * span;
      if (span < 0.01) {
        return { label: `+${Math.round(offsetS * 1_000_000)}µs`, count };
      }
      if (span < 2) {
        return { label: `+${Math.round(offsetS * 1000)}ms`, count };
      }
      return {
        label: `+${offsetS.toFixed(1)}s`,
        count,
      };
    });
  }, [timeline, sparkline, firstEpoch, lastEpoch]);

  const isSubSecondMode = Boolean(timeline && timeline.buckets.length <= 1);
  const peakCount = useMemo(
    () => Math.max(0, ...points.map((p) => p.count)),
    [points],
  );
  const totalCount = useMemo(
    () => points.reduce((acc, p) => acc + p.count, 0),
    [points],
  );

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !canUseCanvas()) {
      return;
    }

    const chart = echarts.init(el, undefined, { renderer: "canvas" });
    chartRef.current = chart;

    const handleResize = () => {
      chart.resize();
    };
    window.addEventListener("resize", handleResize);
    const observer =
      typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => chart.resize())
        : null;
    observer?.observe(el);

    return () => {
      window.removeEventListener("resize", handleResize);
      observer?.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) {
      return;
    }

    chart.setOption({
      animation: false,
      grid: {
        left: 44,
        right: 16,
        top: 20,
        bottom: 34,
      },
      tooltip: {
        trigger: "axis",
        renderMode: "richText",
        backgroundColor: "#FFFFFF",
        borderColor: "#CBD5E1",
        borderWidth: 1,
        textStyle: {
          color: "#0F172A",
          fontSize: 13,
          fontFamily: '"Inter Variable", system-ui, sans-serif',
        },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          const first = list[0] as { name?: string; value?: number } | undefined;
          if (!first) {
            return "";
          }
          const val = Number(first.value ?? 0);
          return `${first.name ?? ""}\n${val} ${val === 1 ? "alert" : "alerts"}`;
        },
      },
      xAxis: {
        type: "category",
        data: points.map((p) => p.label),
        axisLine: { lineStyle: { color: "#CBD5E1" } },
        axisTick: { alignWithLabel: true, lineStyle: { color: "#CBD5E1" } },
        axisLabel: {
          color: "#475569",
          fontSize: 13,
          fontFamily: '"JetBrains Mono Variable", monospace',
          interval: points.length > 8 ? Math.ceil(points.length / 6) - 1 : 0,
        },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: "#F1F5F9" } },
        axisLabel: {
          color: "#475569",
          fontSize: 13,
          fontFamily: '"JetBrains Mono Variable", monospace',
        },
      },
      series: [
        {
          name: "Alerts",
          type: "bar",
          data: points.map((p) => p.count),
          barMaxWidth: 28,
          itemStyle: {
            color: "#CCFBF1",
            borderColor: "#0F766E",
            borderWidth: 1.5,
            borderRadius: [3, 3, 0, 0],
          },
        },
        {
          name: "Trend",
          type: "line",
          data: points.map((p) => p.count),
          symbol: "circle",
          symbolSize: 6,
          lineStyle: {
            color: "#0F766E",
            width: 2,
          },
          itemStyle: {
            color: "#0F766E",
            borderColor: "#FFFFFF",
            borderWidth: 1.5,
          },
        },
      ],
    });
  }, [points]);

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2 text-[13px] text-slate-600">
        <span>
          {loading && !timeline
            ? "Loading alert timeline..."
            : isSubSecondMode
              ? `Burst fit inside 1s API bucket (${formatDuration(firstEpoch, lastEpoch)} span) — showing 12 intra-burst intervals`
              : `${timeline?.buckets.length ?? 0} intervals of ${timeline?.bucket_s ?? 1}s`}
        </span>
        <span className="font-mono tabular-nums text-slate-700">
          {totalCount} total · peak {peakCount}/bin
        </span>
      </div>
      <div
        ref={containerRef}
        role="img"
        aria-label={`Alert timeline showing ${totalCount} alerts with peak ${peakCount} alerts per bin`}
        className="w-full h-[188px] border border-slate-100 rounded-md bg-white"
      />
    </div>
  );
}
