import React, { useEffect, useState } from 'react';
import { api } from '../services/api';

export default function Reports() {
  const [history, setHistory] = useState([]);

  useEffect(() => {
    api.getHistory().then(setHistory).catch(console.error);
  }, []);

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-l-4 border-l-[#38BDF8]">
        <h2 className="text-xl font-bold text-white">📑 Incident Reports & SQLite Audit Trail</h2>
        <p className="text-[#38BDF8] text-sm mt-1">
          Historical records of detection events, anomaly rates, triage states, and mitigation advisories.
        </p>
      </div>

      <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F]">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-lg font-bold text-white">Security Audit Log ({history.length} events)</h3>
        </div>

        {history.length === 0 ? (
          <div className="text-slate-400 text-sm py-4 text-center">
            No audit records found in SQLite database.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-[#111D3C] text-slate-400 uppercase font-mono">
                <tr>
                  <th className="p-2.5">ID</th>
                  <th className="p-2.5">Timestamp (UTC)</th>
                  <th className="p-2.5">Source</th>
                  <th className="p-2.5">Class</th>
                  <th className="p-2.5">Confidence</th>
                  <th className="p-2.5">FlashCrowd</th>
                  <th className="p-2.5">Risk</th>
                  <th className="p-2.5">Recommendation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E3A5F]">
                {history.map((row) => (
                  <tr key={row.id} className="hover:bg-white/5 transition">
                    <td className="p-2.5 font-mono">{row.id}</td>
                    <td className="p-2.5 font-mono">{row.timestamp_utc?.substring(0, 19)}</td>
                    <td className="p-2.5">{row.source}</td>
                    <td className="p-2.5">
                      <span className="px-2 py-0.5 rounded font-bold bg-[#00A8FF]/20 text-[#00F5D4]">
                        {row.predicted_class}
                      </span>
                    </td>
                    <td className="p-2.5 font-mono">{((row.confidence || 0) * 100).toFixed(1)}%</td>
                    <td className="p-2.5">{row.flashcrowd_assessment}</td>
                    <td className="p-2.5 font-bold">{row.risk_level}</td>
                    <td className="p-2.5 text-slate-400">{row.recommendation}</td>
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
