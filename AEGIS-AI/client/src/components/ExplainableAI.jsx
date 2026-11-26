import React, { useState } from 'react';
import { api } from '../services/api';

export default function ExplainableAI() {
  const [scenario, setScenario] = useState('SYN-Labelled Demonstration Pattern');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleExplain = async () => {
    setLoading(true);
    try {
      const res = await api.getExplanation(scenario);
      setData(res);
    } catch (err) {
      alert('Error fetching XAI: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-l-4 border-l-[#8B5CF6]">
        <h2 className="text-xl font-bold text-white">🧠 Explainable AI (XAI) Attribution Engine</h2>
        <p className="text-[#8B5CF6] text-sm mt-1">
          Unpacking black-box neural & gradient boosting predictions using SHAP (SHapley Additive exPlanations) TreeExplainer.
        </p>
      </div>

      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] flex flex-wrap gap-4 items-end">
        <div className="flex-1 min-w-[280px]">
          <label className="block text-xs font-mono uppercase text-slate-400 mb-2">
            Target Scenario to Explain
          </label>
          <select
            value={scenario}
            onChange={(e) => setScenario(e.target.value)}
            className="w-full bg-[#111D3C] border border-[#1E3A5F] rounded-lg px-3 py-2 text-white text-sm focus:border-[#00F5D4] outline-none"
          >
            <option>SYN-Labelled Demonstration Pattern</option>
            <option>UDP-Labelled Demonstration Pattern</option>
            <option>DNS-Labelled Demonstration Pattern</option>
            <option>Legitimate Flash Crowd</option>
          </select>
        </div>

        <button
          onClick={handleExplain}
          disabled={loading}
          className="py-2 px-6 rounded-lg bg-[#8B5CF6] hover:bg-[#7C3AED] text-white font-bold transition shadow-lg shadow-[#8B5CF6]/20"
        >
          {loading ? 'Calculating SHAP Values...' : '🔍 Compute Attributions'}
        </button>
      </div>

      {data && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-4">
            <h3 className="text-lg font-bold text-white">🌐 Global Feature Importance</h3>
            <div className="space-y-3">
              {data.global_importance?.map((item, idx) => (
                <div key={idx} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono">
                    <span className="text-slate-300">{item.feature}</span>
                    <span className="text-[#00F5D4]">{item.importance?.toFixed(4)}</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-[#111D3C] overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-[#00A8FF] to-[#00F5D4]"
                      style={{ width: `${Math.min(100, (item.importance || 0.1) * 200)}%` }}
                    ></div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-4">
            <h3 className="text-lg font-bold text-white">🔬 Local Flow Prediction Narrative</h3>
            <div className="p-4 bg-[#111D3C] rounded-lg border border-[#1E3A5F] space-y-2">
              <span className="px-2 py-0.5 rounded text-xs font-bold bg-[#8B5CF6]/20 text-[#A78BFA]">
                {data.local_explanation?.predicted_class}
              </span>
              <p className="text-sm text-slate-200">{data.local_explanation?.narrative}</p>
            </div>

            <h4 className="text-sm font-semibold text-slate-300">Top Local Contributing Features:</h4>
            <div className="space-y-2">
              {data.local_explanation?.top_features?.map((f, i) => (
                <div key={i} className="flex justify-between text-xs p-2 rounded bg-[#111D3C]/60">
                  <span className="text-slate-300 font-mono">{f.feature}</span>
                  <span className={`font-mono font-bold ${f.contribution >= 0 ? 'text-emerald-400' : 'text-rose-400'}`}>
                    {f.contribution >= 0 ? '+' : ''}{f.contribution?.toFixed(4)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
