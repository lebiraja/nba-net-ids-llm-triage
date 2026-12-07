import { useEffect, useRef } from "react";
import * as echarts from "echarts/core";
import { BarChart } from "echarts/charts";
import {
  GridComponent,
  LegendComponent,
  TooltipComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import type { EvalLabel, GroupingEvalResult } from "../types";

echarts.use([
  BarChart,
  GridComponent,
  LegendComponent,
  TooltipComponent,
  CanvasRenderer,
]);

interface EvalGroupingChartProps {
  grouping: GroupingEvalResult;
  labels: EvalLabel[];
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

function shortRuleName(sid: string, scenario?: string): string {
  const fallback: Record<string, string> = {
    "1000001": "Port scan",
    "1000002": "Path traversal",
    "1000003": "SQL injection",
    "1000004": "Login brute force",
    "1000005": "DNS C2 lookup",
    "1000006": "Health check",
  };
  if (fallback[sid]) {
    return `${sid} · ${fallback[sid]}`;
  }
  if (scenario) {
    return `${sid} · ${scenario.slice(0, 18)}`;
  }
  return `SID ${sid}`;
}

export function EvalGroupingChart({
  grouping,
  labels,
}: EvalGroupingChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  const rows = Object.entries(grouping.per_sid)
    .sort(([a], [b]) => Number(a) - Number(b))
    .map(([sid, res]) => {
      const labelMatch = labels.find((l) => String(l.signature_id) === sid);
      return {
        sid,
        label: shortRuleName(sid, labelMatch?.scenario),
        alerts: res.alerts,
        groups: res.groups,
      };
    });

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !canUseCanvas()) {
      return;
    }

    const chart = echarts.init(el, undefined, { renderer: "canvas" });
    chartRef.current = chart;
    const handleResize = () => chart.resize();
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
      legend: {
        top: 0,
        left: 0,
        textStyle: {
          color: "#334155",
          fontSize: 13,
          fontFamily: '"Inter Variable", system-ui, sans-serif',
        },
      },
      grid: {
        containLabel: true,
        left: 8,
        right: 40,
        top: 38,
        bottom: 12,
      },
      tooltip: {
        trigger: "axis",
        renderMode: "richText",
        axisPointer: { type: "shadow" },
        backgroundColor: "#FFFFFF",
        borderColor: "#CBD5E1",
        borderWidth: 1,
        textStyle: {
          color: "#0F172A",
          fontSize: 13,
          fontFamily: '"Inter Variable", system-ui, sans-serif',
        },
      },
      xAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: "#F1F5F9" } },
        axisLabel: {
          color: "#475569",
          fontSize: 13,
          fontFamily: '"JetBrains Mono Variable", monospace',
        },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: rows.map((r) => r.label),
        axisLine: { lineStyle: { color: "#CBD5E1" } },
        axisLabel: {
          color: "#0F172A",
          fontSize: 13,
          fontFamily: '"JetBrains Mono Variable", monospace',
        },
      },
      series: [
        {
          name: "Raw alerts",
          type: "bar",
          data: rows.map((r) => r.alerts),
          barMaxWidth: 14,
          itemStyle: {
            color: "#CBD5E1",
            borderColor: "#475569",
            borderWidth: 1,
            borderRadius: [0, 3, 3, 0],
          },
          label: {
            show: true,
            position: "right",
            color: "#334155",
            fontSize: 13,
            fontFamily: '"JetBrains Mono Variable", monospace',
          },
        },
        {
          name: "Incident groups",
          type: "bar",
          data: rows.map((r) => r.groups),
          barMaxWidth: 14,
          itemStyle: {
            color: "#0F766E",
            borderRadius: [0, 3, 3, 0],
          },
          label: {
            show: true,
            position: "right",
            color: "#0F766E",
            fontSize: 13,
            fontWeight: 600,
            fontFamily: '"JetBrains Mono Variable", monospace',
          },
        },
      ],
    });
  }, [rows]);

  return (
    <div
      ref={containerRef}
      role="img"
      aria-label={`Grouping reduction chart comparing raw alerts to incident groups across ${rows.length} rules`}
      className="w-full h-[270px]"
    />
  );
}
