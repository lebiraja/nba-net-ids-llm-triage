import { ShieldAlert } from "lucide-react";

export function App() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 p-8">
      <div className="max-w-4xl mx-auto bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex items-center gap-3 mb-2">
          <ShieldAlert className="w-6 h-6 text-teal-700" aria-hidden="true" />
          <h1 className="text-2xl font-semibold">IDS Alert Triage</h1>
        </div>
        <p className="text-slate-600">
          Phase 0 scaffold ready. UI screens are built by the UI worker.
        </p>
      </div>
    </div>
  );
}

export default App;
