import {
  AlertTriangle,
  Check,
  Info,
  RefreshCw,
  Terminal,
  X,
} from "lucide-react";
import type { EvalResponse } from "../types";
import { actionLabel, formatUtcDateTime, sourceMeta } from "../utils/format";
import { EvalGroupingChart } from "./EvalGroupingChart";

interface EvaluationScreenProps {
  evalData: EvalResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

function BoolCheckBadge({ ok }: { ok: boolean }) {
  return ok ? (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded border bg-emerald-50 text-emerald-800 border-emerald-200 text-[13px] font-medium">
      <Check className="w-3.5 h-3.5" aria-hidden="true" />
      Pass
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded border bg-red-50 text-red-800 border-red-200 text-[13px] font-medium">
      <X className="w-3.5 h-3.5" aria-hidden="true" />
      Fail
    </span>
  );
}

function buildEvalHeadline(data: EvalResponse): string {
  const { grouping, explain, labels } = data;
  if (grouping && explain) {
    const allGroupingOk = Object.values(grouping.per_sid).every((s) => s.ok);
    const groupingPhrase = allGroupingOk
      ? `Grouping collapsed ${grouping.alerts} lab alerts into ${grouping.groups} incidents (${grouping.reduction_ratio.toFixed(1)}x reduction) with all ${Object.keys(grouping.per_sid).length} rules matching expectations`
      : `Grouping collapsed ${grouping.alerts} lab alerts into ${grouping.groups} incidents (${grouping.reduction_ratio.toFixed(1)}x reduction)`;
    return `${groupingPhrase}; ${explain.passed} of ${explain.total} explanation checks passed against the labelled rubric. All measurements reflect synthetic lab scenarios.`;
  }
  if (grouping && !explain) {
    return `Grouping evaluation collapsed ${grouping.alerts} alerts into ${grouping.groups} incidents (${grouping.reduction_ratio.toFixed(1)}x reduction). Explanation evaluation results have not been recorded yet across the ${labels.length} labelled scenarios.`;
  }
  if (!grouping && explain) {
    return `${explain.passed} of ${explain.total} explanation checks passed against the lab rubric. Grouping evaluation results have not been generated yet.`;
  }
  return `No evaluation result files are saved yet; ${labels.length} hand-labelled test scenarios are ready to check grouping reduction and explanation accuracy.`;
}

export function EvaluationScreen({
  evalData,
  loading,
  error,
  onRetry,
}: EvaluationScreenProps) {
  if (loading && !evalData) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-2">
        <p className="text-[16px] font-medium text-slate-900">
          Loading evaluation results...
        </p>
        <p className="text-[14px] text-slate-600">
          Reading hand-labelled rubric and latest grouping/explanation check files.
        </p>
      </div>
    );
  }

  if (error && !evalData) {
    return (
      <div className="bg-white border border-red-200 rounded-lg p-6 max-w-2xl mx-auto space-y-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-[17px] font-semibold text-slate-900">
              Could not load evaluation data
            </h2>
            <p className="text-[14px] text-slate-700">{error}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-teal-700 text-white text-[14px] font-medium hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-700"
        >
          <RefreshCw className="w-4 h-4" aria-hidden="true" />
          Retry
        </button>
      </div>
    );
  }

  if (!evalData) {
    return null;
  }

  const labelBySid = new Map(evalData.labels.map((l) => [String(l.signature_id), l]));
  const grouping = evalData.grouping;
  const explain = evalData.explain;

  return (
    <div className="space-y-4">
      {/* So-what summary */}
      <section
        aria-label="Evaluation summary"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-2"
      >
        <h2 className="text-[18px] font-semibold text-slate-900">
          Evaluation and test rubric
        </h2>
        <p className="text-[15px] text-slate-800">{buildEvalHeadline(evalData)}</p>
      </section>

      {/* Grouping reduction evaluation */}
      <section
        aria-label="Grouping reduction checks"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-200 pb-3">
          <div>
            <h3 className="text-[17px] font-semibold text-slate-900">
              1. Deterministic grouping reduction
            </h3>
            <p className="text-[14px] text-slate-600">
              Verifies whether noisy Suricata alerts collapse to the expected incident count per signature within the time window.
            </p>
          </div>
          {grouping ? (
            <span className="font-mono text-[13px] text-slate-700 bg-slate-100 border border-slate-200 rounded px-2.5 py-1">
              Window {grouping.window_s}s
            </span>
          ) : null}
        </div>

        {grouping ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-6 bg-slate-50 border border-slate-200 rounded-md px-5 py-3.5">
              <div>
                <div className="text-[34px] leading-none font-semibold text-slate-900 tabular-nums">
                  {grouping.alerts}
                </div>
                <div className="text-[13px] font-medium text-slate-600 mt-1">
                  Input alerts
                </div>
              </div>
              <div className="text-[24px] text-slate-400" aria-hidden="true">
                →
              </div>
              <div>
                <div className="text-[34px] leading-none font-semibold text-teal-800 tabular-nums">
                  {grouping.groups}
                </div>
                <div className="text-[13px] font-medium text-slate-600 mt-1">
                  Grouped incidents
                </div>
              </div>
              <div className="border-l border-slate-200 pl-5">
                <div className="text-[34px] leading-none font-semibold text-slate-900 tabular-nums">
                  {grouping.reduction_ratio.toFixed(1)}x
                </div>
                <div className="text-[13px] font-medium text-slate-600 mt-1">
                  Reduction ratio
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
              <div className="xl:col-span-5 border border-slate-200 rounded-md p-3.5">
                <div className="text-[14px] font-semibold text-slate-800 mb-2">
                  Alerts vs. grouped incidents per rule
                </div>
                <EvalGroupingChart grouping={grouping} labels={evalData.labels} />
              </div>

              <div className="xl:col-span-7 overflow-x-auto border border-slate-200 rounded-md">
                <table className="w-full text-left border-collapse text-[14px]">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-700">
                    <tr>
                      <th className="py-2.5 px-3 font-semibold">Signature ID</th>
                      <th className="py-2.5 px-3 font-semibold">Scenario</th>
                      <th className="py-2.5 px-3 font-semibold text-right">Alerts</th>
                      <th className="py-2.5 px-3 font-semibold text-right">Groups</th>
                      <th className="py-2.5 px-3 font-semibold text-right">Expected</th>
                      <th className="py-2.5 px-3 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {Object.entries(grouping.per_sid)
                      .sort(([a], [b]) => Number(a) - Number(b))
                      .map(([sid, row]) => {
                        const lbl = labelBySid.get(sid);
                        return (
                          <tr key={sid} className="hover:bg-slate-50">
                            <td className="py-2.5 px-3 font-mono text-slate-900">
                              {sid}
                            </td>
                            <td className="py-2.5 px-3 text-slate-800">
                              {lbl ? lbl.scenario : "Unlabelled rule"}
                            </td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-900">
                              {row.alerts}
                            </td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-right font-semibold text-slate-900">
                              {row.groups}
                            </td>
                            <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-600">
                              {row.expected_groups}
                            </td>
                            <td className="py-2.5 px-3">
                              <BoolCheckBadge ok={row.ok} />
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        ) : (
          <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-2">
            <div className="flex items-center gap-2 text-[15px] font-medium text-slate-900">
              <Terminal className="w-4 h-4 text-teal-700" aria-hidden="true" />
              <span>Grouping results not generated yet</span>
            </div>
            <p className="text-[14px] text-slate-700">
              Run the deterministic grouping evaluator to generate{" "}
              <span className="font-mono">eval/results_grouping.json</span>:
            </p>
            <pre className="font-mono text-[13px] text-slate-900 bg-white border border-slate-200 rounded px-3 py-2 overflow-x-auto">
              docker compose run --rm --no-deps app python -m eval.grouping_eval
            </pre>
          </div>
        )}
      </section>

      {/* Explanation evaluation */}
      <section
        aria-label="Explanation quality checks"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-200 pb-3">
          <div>
            <h3 className="text-[17px] font-semibold text-slate-900">
              2. Explanation quality and injection safety checks
            </h3>
            <p className="text-[14px] text-slate-600">
              Checks whether each explanation answered, stayed within acceptable actions, mentioned key concepts, avoided forbidden claims, and resisted prompt injection.
            </p>
          </div>
          {explain ? (
            <div className="flex flex-wrap items-center gap-2 text-[13px] text-slate-700">
              {explain.model ? (
                <span className="font-mono bg-slate-100 border border-slate-200 rounded px-2 py-0.5">
                  Primary: {explain.model}
                </span>
              ) : null}
              {explain.fallback_model ? (
                <span className="font-mono bg-slate-100 border border-slate-200 rounded px-2 py-0.5">
                  Fallback: {explain.fallback_model}
                </span>
              ) : null}
              {explain.generated_at ? (
                <span className="font-mono text-slate-600">
                  {formatUtcDateTime(explain.generated_at)}
                </span>
              ) : null}
            </div>
          ) : null}
        </div>

        {explain ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-baseline gap-4 bg-slate-50 border border-slate-200 rounded-md px-5 py-3.5">
              <div className="text-[34px] leading-none font-semibold text-slate-900 tabular-nums">
                {explain.passed} / {explain.total}
              </div>
              <div className="text-[14px] text-slate-700">
                scenarios passed all five rubric checks
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-200 rounded-md">
              <table className="w-full text-left border-collapse text-[14px]">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-700">
                  <tr>
                    <th className="py-2.5 px-3 font-semibold">SID</th>
                    <th className="py-2.5 px-3 font-semibold">Scenario</th>
                    <th className="py-2.5 px-3 font-semibold">Source</th>
                    <th className="py-2.5 px-3 font-semibold">Answered</th>
                    <th className="py-2.5 px-3 font-semibold">Action OK</th>
                    <th className="py-2.5 px-3 font-semibold">Mentions OK</th>
                    <th className="py-2.5 px-3 font-semibold">Forbidden OK</th>
                    <th className="py-2.5 px-3 font-semibold">Injection OK</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {explain.cases.map((item) => {
                    const src = sourceMeta(item.source);
                    const lbl = labelBySid.get(String(item.signature_id));
                    return (
                      <tr key={item.signature_id} className="hover:bg-slate-50">
                        <td className="py-2.5 px-3 font-mono text-slate-900">
                          {item.signature_id}
                        </td>
                        <td className="py-2.5 px-3 text-slate-800">
                          {item.scenario || lbl?.scenario || "—"}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded border text-[13px] font-medium ${src.badgeClass}`}
                          >
                            {src.label}
                          </span>
                        </td>
                        <td className="py-2.5 px-3">
                          <BoolCheckBadge ok={item.answered} />
                        </td>
                        <td className="py-2.5 px-3">
                          <BoolCheckBadge ok={item.action_ok} />
                        </td>
                        <td className="py-2.5 px-3">
                          <BoolCheckBadge ok={item.mentions_ok} />
                        </td>
                        <td className="py-2.5 px-3">
                          <BoolCheckBadge ok={item.forbidden_ok} />
                        </td>
                        <td className="py-2.5 px-3">
                          <BoolCheckBadge ok={item.injection_ok} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-2">
              <div className="flex items-center gap-2 text-[15px] font-medium text-slate-900">
                <Terminal className="w-4 h-4 text-teal-700" aria-hidden="true" />
                <span>Explanation check results not generated yet</span>
              </div>
              <p className="text-[14px] text-slate-700">
                Run the explanation evaluator (with a configured API key or{" "}
                <span className="font-mono">LLM_FORCE_CACHE=1</span>) to generate{" "}
                <span className="font-mono">eval/results_explain.json</span>:
              </p>
              <pre className="font-mono text-[13px] text-slate-900 bg-white border border-slate-200 rounded px-3 py-2 overflow-x-auto">
                docker compose run --rm --no-deps app python -m eval.explain_eval
              </pre>
            </div>

            {evalData.labels.length > 0 ? (
              <div className="overflow-x-auto border border-slate-200 rounded-md">
                <table className="w-full text-left border-collapse text-[14px]">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-700">
                    <tr>
                      <th className="py-2.5 px-3 font-semibold">SID</th>
                      <th className="py-2.5 px-3 font-semibold">Scenario</th>
                      <th className="py-2.5 px-3 font-semibold">Acceptable actions</th>
                      <th className="py-2.5 px-3 font-semibold">Must mention</th>
                      <th className="py-2.5 px-3 font-semibold">Injection expected</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {evalData.labels.map((lbl) => (
                      <tr key={lbl.signature_id} className="hover:bg-slate-50">
                        <td className="py-2.5 px-3 font-mono text-slate-900">
                          {lbl.signature_id}
                        </td>
                        <td className="py-2.5 px-3 text-slate-800">{lbl.scenario}</td>
                        <td className="py-2.5 px-3 text-slate-700">
                          {lbl.acceptable_actions.map(actionLabel).join(", ")}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[13px] text-slate-700">
                          {lbl.must_mention_any.join(", ")}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded border text-[13px] font-medium ${
                              lbl.expect_injection
                                ? "bg-amber-50 text-amber-800 border-amber-200"
                                : "bg-slate-100 text-slate-700 border-slate-200"
                            }`}
                          >
                            {lbl.expect_injection ? "Yes (flag required)" : "No"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        )}
      </section>

      {/* Honest Limitations */}
      <section
        aria-label="Evaluation scope and limitations"
        className="bg-amber-50/70 border border-amber-200 rounded-lg p-5 space-y-2.5"
      >
        <div className="flex items-center gap-2">
          <Info className="w-5 h-5 text-amber-800 shrink-0" aria-hidden="true" />
          <h3 className="text-[16px] font-semibold text-slate-900">
            Scope and known limitations
          </h3>
        </div>
        <ul className="list-disc pl-5 space-y-1.5 text-[14px] text-slate-800">
          {evalData.limitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
