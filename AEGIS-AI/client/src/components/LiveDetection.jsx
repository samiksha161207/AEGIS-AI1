import React, { useState } from 'react';
import { api } from '../services/api';

export default function LiveDetection() {
  const [scenario, setScenario] = useState('Legitimate Flash Crowd');
  const [rows, setRows] = useState(40);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);

  const scenarios = [
    'Normal Banking Activity',
    'Legitimate Flash Crowd',
    'SYN-Labelled Demonstration Pattern',
    'UDP-Labelled Demonstration Pattern',
    'DNS-Labelled Demonstration Pattern',
    'Unfamiliar Synthetic Pattern',
  ];

  const handleRun = async () => {
    setLoading(true);
    try {
      const data = await api.runDetection(scenario, rows);
      setResult(data);
    } catch (err) {
      alert('Error running detection: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-l-4 border-l-[#00A8FF]">
        <h2 className="text-xl font-bold text-white">⚡ Live Traffic Triage & Replay Engine</h2>
        <p className="text-[#00A8FF] text-sm mt-1">
          Select and simulate feature-level network traffic flows to inspect real-time classification, anomaly scoring, and defensive playbooks.
        </p>
      </div>

      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] grid grid-cols-1 md:grid-cols-3 gap-6 items-end">
        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-2">
            Demonstration Scenario
          </label>
          <select
            value={scenario}
            onChange={(e) => setScenario(e.target.value)}
            className="w-full bg-[#111D3C] border border-[#1E3A5F] rounded-lg px-3 py-2 text-white text-sm focus:border-[#00F5D4] outline-none"
          >
            {scenarios.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-2">
            Simulated Flows ({rows} records)
          </label>
          <input
            type="range"
            min="10"
            max="150"
            step="10"
            value={rows}
            onChange={(e) => setRows(Number(e.target.value))}
            className="w-full accent-[#00F5D4]"
          />
        </div>

        <div>
          <button
            onClick={handleRun}
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-lg bg-gradient-to-r from-[#00A8FF] to-[#00F5D4] text-[#050A18] font-bold hover:brightness-110 shadow-lg shadow-[#00A8FF]/20 transition disabled:opacity-50"
          >
            {loading ? 'Analyzing Flow Stream...' : '🚀 Execute Live Detection'}
          </button>
        </div>
      </div>

      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-[#00A8FF]">
              <span className="text-xs font-mono uppercase text-slate-400">Predicted Class</span>
              <div className="text-2xl font-bold text-white mt-1">{result.dominant_class}</div>
              <span className="text-xs text-[#00A8FF]">Confidence: {(result.confidence * 100).toFixed(1)}%</span>
            </div>

            <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-[#00F5D4]">
              <span className="text-xs font-mono uppercase text-slate-400">FlashCrowd State</span>
              <div className="text-xl font-bold text-[#00F5D4] mt-1">{result.flashcrowd_state}</div>
              <span className="text-xs text-slate-400">Behavioral Discriminator</span>
            </div>

            <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-amber-400">
              <span className="text-xs font-mono uppercase text-slate-400">Anomaly Rate</span>
              <div className="text-2xl font-bold text-amber-300 mt-1">{result.anomaly_percentage}%</div>
              <span className="text-xs text-amber-500">Isolation Forest Flagged</span>
            </div>

            <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-rose-500">
              <span className="text-xs font-mono uppercase text-slate-400">Advisory Risk</span>
              <div className="text-2xl font-bold text-rose-400 mt-1">{result.mitigation?.risk_level}</div>
              <span className="text-xs text-rose-500">{result.mitigation?.category}</span>
            </div>
          </div>

          <div className="p-5 rounded-xl bg-gradient-to-r from-[#0B132B] to-[#111D3C] border border-[#1E3A5F] space-y-3">
            <h3 className="text-lg font-bold text-emerald-400 flex items-center gap-2">
              🛡️ Recommended Defensive Action
            </h3>
            <p className="text-white text-base font-medium bg-[#050A18]/60 p-3 rounded-lg border border-[#1E3A5F]">
              {result.mitigation?.recommended_action}
            </p>
            <p className="text-sm text-slate-300">
              <strong className="text-cyan-400">Reasoning:</strong> {result.mitigation?.reason}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
