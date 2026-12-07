import { Lock, ShieldCheck } from "lucide-react";

const SAFETY_CONTROLS = [
  {
    id: 1,
    zone: "Input boundary",
    title: "Strict field allowlist",
    where: "app/explain/evidence.py",
    detail:
      "Only signature metadata, ports, counts, and six allowed application fields (HTTP method, URL, User-Agent, host, DNS query, printable payload) leave the server.",
  },
  {
    id: 2,
    zone: "Input boundary",
    title: "Control, ANSI, and bidi stripping + size caps",
    where: "app/explain/sanitize.py",
    detail:
      "Strips control, ANSI escape, zero-width, and bidirectional override characters; caps each value at 200 chars, 5 values per field, and 4,000 chars total.",
  },
  {
    id: 3,
    zone: "Prompt boundary",
    title: "Random-nonce evidence tags",
    where: "app/explain/prompt.py",
    detail:
      "Alert evidence is serialized as JSON inside <evidence-{nonce}> tags using a fresh random nonce per request so injected closing tags cannot break out.",
  },
  {
    id: 4,
    zone: "Execution boundary",
    title: "Zero tools or automatic actions",
    where: "app/explain/client.py",
    detail:
      "The model receives no tool declarations or function calls. Nothing returned by the LLM can trigger firewall rules, shell commands, or host isolation.",
  },
  {
    id: 5,
    zone: "Output boundary",
    title: "Strict JSON schema validation",
    where: "app/explain/validate.py",
    detail:
      "Rejects extra keys, length violations, and any action outside the fixed six-value enum (no_action through isolate_host_suggested).",
  },
  {
    id: 6,
    zone: "Output boundary",
    title: "URL, code-fence, and foreign-IP filter",
    where: "app/explain/validate.py",
    detail:
      "Discards model answers containing http(s):// links, Markdown code fences, or IP addresses other than the incident source and destination.",
  },
  {
    id: 7,
    zone: "Policy guardrail",
    title: "Minimum action policy floor",
    where: "app/explain/validate.py",
    detail:
      "For Severity 1 incidents or detected prompt injection, any suggested action below Investigate is raised to Investigate while recording the original suggestion.",
  },
  {
    id: 8,
    zone: "Detection",
    title: "Deterministic injection pattern check",
    where: "app/explain/sanitize.py",
    detail:
      "Scans cleaned and percent-decoded fields for instruction-hijacking phrases (such as ignore previous instructions or set action) and flags the exact field.",
  },
  {
    id: 9,
    zone: "Core triage",
    title: "Payload-blind grouping and ranking",
    where: "app/grouping.py & app/ranking.py",
    detail:
      "Incident grouping and triage scores depend only on timestamps, IPs, signature IDs, severity, and critical-asset config — never alert strings or LLM output.",
  },
  {
    id: 10,
    zone: "Browser UI",
    title: "Inert text rendering and strict CSP",
    where: "app/main.py & web/src/",
    detail:
      "All alert text is inserted as text nodes only (never raw HTML), protected by Content-Security-Policy: default-src 'self' and X-Requested-With header checks.",
  },
];

const SCORE_TABLE = [
  {
    part: "Rule severity",
    max: "50 pts",
    formula: "Severity 1 → 50 · Severity 2 → 30 · Severity 3 → 10 · Other → 5",
  },
  {
    part: "Alert volume",
    max: "20 pts",
    formula: "min(20, round(4 × log2(1 + count)))",
  },
  {
    part: "Source attack chain",
    max: "20 pts",
    formula: "min(20, 5 × (n − 1)), where n = distinct signature IDs from same src_ip",
  },
  {
    part: "Critical asset target",
    max: "10 pts",
    formula: "10 if dest_ip is listed in CRITICAL_ASSETS, else 0",
  },
];

export function HowItWorksScreen() {
  return (
    <div className="space-y-4">
      {/* Plain-sentence overview */}
      <section
        aria-label="Architecture thesis"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-2"
      >
        <h2 className="text-[18px] font-semibold text-slate-900">
          How the pipeline turns noisy packets into safe triage advice
        </h2>
        <p className="text-[15px] text-slate-800">
          Suricata captures synthetic traffic inside an isolated Docker network, deterministic Python modules group and rank incidents offline, and an LLM provides advisory explanations behind strict prompt-injection boundaries.
        </p>
      </section>

      {/* Architecture diagram */}
      <section
        aria-label="Pipeline architecture diagram"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-3"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-[17px] font-semibold text-slate-900">
            Data flow and trust boundaries
          </h3>
          <span className="text-[13px] text-slate-600">
            Steps 1–4 run offline with zero API calls
          </span>
        </div>

        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 1120 264"
            className="w-full min-w-[760px] h-auto"
            role="img"
            aria-label="Pipeline diagram from isolated lab traffic and Suricata sensor through deterministic SQLite grouping and ranking to optional advisory LLM explanation"
          >
            {/* Zone 1: Isolated Lab Network */}
            <rect
              x="8"
              y="22"
              width="284"
              height="234"
              rx="8"
              fill="#F8FAFC"
              stroke="#CBD5E1"
              strokeWidth="1.5"
            />
            <text
              x="22"
              y="44"
              fontSize="13"
              fontWeight="600"
              fill="#0F172A"
            >
              1. Isolated Lab Network
            </text>
            <text x="22" y="62" fontSize="13" fill="#475569">
              172.31.77.0/24 (internal: true)
            </text>

            <rect
              x="22"
              y="78"
              width="118"
              height="50"
              rx="6"
              fill="#FFFFFF"
              stroke="#94A3B8"
            />
            <text x="32" y="99" fontSize="13" fontWeight="600" fill="#0F172A">
              Attacker/Client
            </text>
            <text x="32" y="116" fontSize="13" fill="#475569">
              .20 / .30 traffic
            </text>

            <rect
              x="160"
              y="78"
              width="118"
              height="50"
              rx="6"
              fill="#FFFFFF"
              stroke="#94A3B8"
            />
            <text x="170" y="99" fontSize="13" fontWeight="600" fill="#0F172A">
              Victim (:8080)
            </text>
            <text x="170" y="116" fontSize="13" fill="#475569">
              172.31.77.10
            </text>

            <line
              x1="140"
              y1="103"
              x2="156"
              y2="103"
              stroke="#0F766E"
              strokeWidth="1.75"
            />
            <polygon points="152,98 160,103 152,108" fill="#0F766E" />

            <rect
              x="64"
              y="160"
              width="214"
              height="56"
              rx="6"
              fill="#FFFFFF"
              stroke="#0F766E"
              strokeWidth="1.5"
            />
            <text x="78" y="183" fontSize="13" fontWeight="600" fill="#0F172A">
              Suricata 8.0.8 Sensor
            </text>
            <text x="78" y="202" fontSize="13" fill="#475569">
              6 local rules → eve.json
            </text>

            <line
              x1="219"
              y1="128"
              x2="219"
              y2="156"
              stroke="#64748B"
              strokeWidth="1.5"
              strokeDasharray="4 3"
            />
            <polygon points="214,152 219,160 224,152" fill="#64748B" />

            {/* Arrow Zone 1 -> Zone 2 */}
            <line
              x1="278"
              y1="188"
              x2="360"
              y2="188"
              stroke="#0F766E"
              strokeWidth="2"
            />
            <polygon points="356,183 366,188 356,193" fill="#0F766E" />
            <text x="328" y="176" textAnchor="middle" fontSize="13" fontWeight="500" fill="#334155">
              RO volume
            </text>

            {/* Zone 2: Deterministic Core */}
            <rect
              x="366"
              y="22"
              width="386"
              height="234"
              rx="8"
              fill="#FFFFFF"
              stroke="#0F766E"
              strokeWidth="1.75"
            />
            <text x="382" y="44" fontSize="13" fontWeight="600" fill="#0F766E">
              2. Deterministic Core (Offline · Ground Truth)
            </text>
            <text x="382" y="62" fontSize="13" fill="#475569">
              Never reads alert text payloads or LLM output for ranking
            </text>

            <rect
              x="382"
              y="78"
              width="104"
              height="56"
              rx="6"
              fill="#F0FDFA"
              stroke="#0F766E"
            />
            <text x="394" y="101" fontSize="13" fontWeight="600" fill="#0F172A">
              Ingest
            </text>
            <text x="394" y="120" fontSize="13" fill="#334155">
              64 KiB cap
            </text>

            <line x1="486" y1="106" x2="504" y2="106" stroke="#0F766E" strokeWidth="1.75" />
            <polygon points="500,101 508,106 500,111" fill="#0F766E" />

            <rect
              x="508"
              y="78"
              width="106"
              height="56"
              rx="6"
              fill="#F0FDFA"
              stroke="#0F766E"
            />
            <text x="520" y="101" fontSize="13" fontWeight="600" fill="#0F172A">
              Group
            </text>
            <text x="520" y="120" fontSize="13" fill="#334155">
              120s window
            </text>

            <line x1="614" y1="106" x2="632" y2="106" stroke="#0F766E" strokeWidth="1.75" />
            <polygon points="628,101 636,106 628,111" fill="#0F766E" />

            <rect
              x="636"
              y="78"
              width="100"
              height="56"
              rx="6"
              fill="#F0FDFA"
              stroke="#0F766E"
            />
            <text x="648" y="101" fontSize="13" fontWeight="600" fill="#0F172A">
              Rank
            </text>
            <text x="648" y="120" fontSize="13" fill="#334155">
              0–100 score
            </text>

            <rect
              x="382"
              y="160"
              width="156"
              height="56"
              rx="6"
              fill="#F8FAFC"
              stroke="#94A3B8"
            />
            <text x="396" y="183" fontSize="13" fontWeight="600" fill="#0F172A">
              SQLite (WAL)
            </text>
            <text x="396" y="202" fontSize="13" fill="#475569">
              alerts, groups, state
            </text>

            <rect
              x="564"
              y="160"
              width="172"
              height="56"
              rx="6"
              fill="#F8FAFC"
              stroke="#94A3B8"
            />
            <text x="576" y="183" fontSize="13" fontWeight="600" fill="#0F172A">
              FastAPI + React UI
            </text>
            <text x="576" y="202" fontSize="13" fill="#475569">
              127.0.0.1:8087 · 3s poll
            </text>

            <line x1="538" y1="188" x2="560" y2="188" stroke="#475569" strokeWidth="1.5" />
            <polygon points="556,183 564,188 556,193" fill="#475569" />

            {/* Trust boundary line + label */}
            <text x="776" y="14" textAnchor="middle" fontSize="13" fontWeight="600" fill="#92400E">
              Trust boundary
            </text>
            <line
              x1="776"
              y1="22"
              x2="776"
              y2="256"
              stroke="#B45309"
              strokeWidth="2"
              strokeDasharray="6 4"
            />

            {/* Arrow Zone 2 -> Zone 3 */}
            <line
              x1="736"
              y1="106"
              x2="796"
              y2="106"
              stroke="#B45309"
              strokeWidth="1.75"
            />
            <polygon points="792,101 800,106 792,111" fill="#B45309" />

            {/* Zone 3: Advisory LLM Layer */}
            <rect
              x="800"
              y="22"
              width="312"
              height="234"
              rx="8"
              fill="#FFFBEB"
              stroke="#F59E0B"
              strokeWidth="1.5"
            />
            <text x="816" y="44" fontSize="13" fontWeight="600" fill="#92400E">
              3. Advisory LLM (On click only)
            </text>
            <text x="816" y="62" fontSize="13" fill="#92400E">
              Untrusted data boundary &amp; policy floor
            </text>

            <rect
              x="816"
              y="76"
              width="280"
              height="48"
              rx="6"
              fill="#FFFFFF"
              stroke="#F59E0B"
            />
            <text x="828" y="96" fontSize="13" fontWeight="600" fill="#0F172A">
              Sanitize + Nonce Prompt + Flag
            </text>
            <text x="828" y="114" fontSize="13" fill="#475569">
              200/5/4000 caps · detect injection
            </text>

            <rect
              x="816"
              y="136"
              width="280"
              height="48"
              rx="6"
              fill="#FFFFFF"
              stroke="#F59E0B"
            />
            <text x="828" y="156" fontSize="13" fontWeight="600" fill="#0F172A">
              Primary → Primary → Fallback → Cache
            </text>
            <text x="828" y="174" fontSize="13" fill="#475569">
              Graceful fallback to demo_cache.json
            </text>

            <rect
              x="816"
              y="196"
              width="280"
              height="48"
              rx="6"
              fill="#FFFFFF"
              stroke="#0F766E"
            />
            <text x="828" y="216" fontSize="13" fontWeight="600" fill="#0F172A">
              Schema Filter + Policy Floor
            </text>
            <text x="828" y="234" fontSize="13" fill="#475569">
              Advice only — never auto-executed
            </text>
          </svg>
        </div>
      </section>

      {/* Ten safety controls */}
      <section
        aria-label="Prompt injection and safety controls"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
          <div className="flex items-center gap-2">
            <Lock className="w-5 h-5 text-teal-700" aria-hidden="true" />
            <h3 className="text-[17px] font-semibold text-slate-900">
              Ten controls against hostile alert payloads and prompt injection
            </h3>
          </div>
          <span className="text-[13px] text-slate-600">
            Controls reduce risk; deterministic scores remain primary
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {SAFETY_CONTROLS.map((ctrl) => (
            <div
              key={ctrl.id}
              className="border border-slate-200 rounded-md p-4 bg-slate-50/50 space-y-1.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[15px] font-semibold text-slate-900">
                  {ctrl.id}. {ctrl.title}
                </span>
                <span className="text-[13px] font-medium text-teal-800 bg-teal-50 border border-teal-200 rounded px-2 py-0.5">
                  {ctrl.zone}
                </span>
              </div>
              <p className="text-[14px] text-slate-700 leading-relaxed">
                {ctrl.detail}
              </p>
              <div className="font-mono text-[13px] text-slate-600">{ctrl.where}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Hand-verifiable scoring table */}
      <section
        aria-label="Deterministic score formula"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-3"
      >
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-teal-700" aria-hidden="true" />
          <h3 className="text-[17px] font-semibold text-slate-900">
            Transparent triage score formula (verifiable by hand)
          </h3>
        </div>
        <p className="text-[14px] text-slate-700">
          Every incident score is the sum of four components capped at 100, sorted by{" "}
          <span className="font-mono">(-score, severity, -last_epoch, id)</span>.
        </p>

        <div className="overflow-x-auto border border-slate-200 rounded-md">
          <table className="w-full text-left border-collapse text-[14px]">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-700">
              <tr>
                <th className="py-2.5 px-3 font-semibold">Component</th>
                <th className="py-2.5 px-3 font-semibold">Max contribution</th>
                <th className="py-2.5 px-3 font-semibold">Exact formula</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {SCORE_TABLE.map((row) => (
                <tr key={row.part}>
                  <td className="py-2.5 px-3 font-medium text-slate-900">{row.part}</td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-slate-800">
                    {row.max}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[13px] text-slate-700">
                    {row.formula}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
