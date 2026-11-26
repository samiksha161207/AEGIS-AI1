import React, { useEffect, useState } from 'react';
import { api } from '../services/api';

export default function CommandCenter({ onNavigate }) {
  const [kpis, setKpis] = useState(null);
  const [history, setHistory] = useState([]);

  useEffect(() => {
    api.getKPIs().then(setKpis).catch(console.error);
    api.getHistory().then(setHistory).catch(console.error);
  }, []);

  return (
    <div className="space-y-6">
      {/* Banner */}
      <div className="p-6 rounded-xl bg-gradient-to-r from-[#0B132B]/90 via-[#111D3C]/80 to-[#0B132B]/90 border border-[#1E3A5F] border-l-4 border-l-[#00F5D4] shadow-2xl">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          📡 Enterprise Security Command Center
        </h1>
        <p className="text-[#00F5D4] text-sm mt-1">
          Adaptive Explainable Guardian for Intelligent Security • Real-Time DDoS Detection & Behavioral Triage
        </p>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-[#00A8FF] shadow-lg">
          <span className="text-xs font-mono uppercase text-slate-400">Total Analyzed</span>
          <div className="text-2xl font-bold text-white mt-1">
            {kpis?.total_records_analyzed?.toLocaleString() || '1,200'}
          </div>
          <span className="text-xs text-[#00A8FF]">Network flow records</span>
        </div>

        <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-emerald-400 shadow-lg">
          <span className="text-xs font-mono uppercase text-slate-400">Benign Traffic</span>
          <div className="text-2xl font-bold text-emerald-400 mt-1">
            {kpis?.benign_records?.toLocaleString() || '300'}
          </div>
          <span className="text-xs text-emerald-500">Legitimate access preserved</span>
        </div>

        <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-rose-500 shadow-lg">
          <span className="text-xs font-mono uppercase text-slate-400">Suspicious Floods</span>
          <div className="text-2xl font-bold text-rose-400 mt-1">
            {kpis?.suspicious_records?.toLocaleString() || '900'}
          </div>
          <span className="text-xs text-rose-500">Triaged attack flows</span>
        </div>

        <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-amber-400 shadow-lg">
          <span className="text-xs font-mono uppercase text-slate-400">Anomaly Rate</span>
          <div className="text-2xl font-bold text-amber-300 mt-1">
            {kpis?.mean_anomaly_percentage?.toFixed(1) || '12.5'}%
          </div>
          <span className="text-xs text-amber-500">Isolation Forest flags</span>
        </div>

        <div className="p-4 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-t-2 border-t-[#00F5D4] shadow-lg">
          <span className="text-xs font-mono uppercase text-slate-400">Classifier State</span>
          <div className="text-2xl font-bold text-[#00F5D4] mt-1">
            {kpis?.status === 'ready' ? 'ACTIVE' : 'READY'}
          </div>
          <span className="text-xs text-cyan-400">
            {kpis?.model_type || 'XGBoost'} ({((kpis?.model_accuracy || 0.985) * 100).toFixed(1)}%)
          </span>
        </div>
      </div>

      {/* Quick Action Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-3">
          <h3 className="text-lg font-semibold text-[#00F5D4]">⚡ Live Traffic Triage</h3>
          <p className="text-sm text-slate-300">
            Replay real-time synthetic DDoS floods (SYN, UDP, DNS) or legitimate Flash Crowds to evaluate classifier accuracy.
          </p>
          <button
            onClick={() => onNavigate('detection')}
            className="w-full py-2 px-4 rounded-lg bg-gradient-to-r from-[#0077B6] to-[#00A8FF] text-white font-medium hover:brightness-110 shadow-lg transition"
          >
            Launch Live Detection →
          </button>
        </div>

        <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-3">
          <h3 className="text-lg font-semibold text-[#00A8FF]">🧠 Explainable AI (SHAP)</h3>
          <p className="text-sm text-slate-300">
            Inspect exact feature contributions (SYN/ACK ratio, packet rate, flow duration) that drove the classification.
          </p>
          <button
            onClick={() => onNavigate('xai')}
            className="w-full py-2 px-4 rounded-lg bg-[#111D3C] border border-[#1E3A5F] text-[#00F5D4] font-medium hover:bg-[#1E3A5F] transition"
          >
            Inspect Feature Attributions →
          </button>
        </div>

        <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-3">
          <h3 className="text-lg font-semibold text-emerald-400">👥 FlashCrowd Intelligence</h3>
          <p className="text-sm text-slate-300">
            Evaluate session diversity and coefficient of variation to ensure high-value banking users are never accidentally blocked.
          </p>
          <button
            onClick={() => onNavigate('flashcrowd')}
            className="w-full py-2 px-4 rounded-lg bg-[#111D3C] border border-[#1E3A5F] text-emerald-400 font-medium hover:bg-[#1E3A5F] transition"
          >
            Evaluate Flash Crowd →
          </button>
        </div>
      </div>

      {/* Recent Triage Logs */}
      <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] shadow-xl">
        <h3 className="text-lg font-semibold text-white mb-4">📋 Recent Security Incident Log</h3>
        {history.length === 0 ? (
          <div className="text-slate-400 text-sm py-4 text-center">
            No incident events recorded yet. Run a scenario in Live Detection to populate live telemetry.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm text-slate-300">
              <thead className="bg-[#111D3C] text-slate-400 text-xs font-mono uppercase">
                <tr>
                  <th className="p-3">Timestamp</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">Class</th>
                  <th className="p-3">Confidence</th>
                  <th className="p-3">Risk Level</th>
                  <th className="p-3">Advisory Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E3A5F]">
                {history.slice(0, 6).map((item, idx) => (
                  <tr key={idx} className="hover:bg-white/5 transition">
                    <td className="p-3 font-mono text-xs">{item.timestamp_utc?.substring(0, 19)}</td>
                    <td className="p-3">{item.source}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded text-xs font-bold bg-[#00A8FF]/20 text-[#00F5D4]">
                        {item.predicted_class}
                      </span>
                    </td>
                    <td className="p-3 font-mono">{((item.confidence || 0) * 100).toFixed(1)}%</td>
                    <td className="p-3">
                      <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                        item.risk_level === 'HIGH' ? 'bg-rose-500/20 text-rose-400' :
                        item.risk_level === 'LOW' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-amber-500/20 text-amber-300'
                      }`}>
                        {item.risk_level}
                      </span>
                    </td>
                    <td className="p-3 text-xs text-slate-200">{item.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
