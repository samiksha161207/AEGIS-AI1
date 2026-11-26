import React, { useState } from 'react';
import { api } from '../services/api';

export default function ModelTraining() {
  const [estimators, setEstimators] = useState(100);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);

  const handleTrain = async () => {
    setLoading(true);
    try {
      const res = await api.trainModel(estimators);
      setReport(res);
    } catch (err) {
      alert('Training failed: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-l-4 border-l-[#00F5D4]">
        <h2 className="text-xl font-bold text-white">⚙️ Machine Learning Pipeline & Model Training</h2>
        <p className="text-[#00F5D4] text-sm mt-1">
          Train Multiclass XGBoost and Isolation Forest (fitted strictly on training BENIGN traffic) with zero leakage.
        </p>
      </div>

      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] max-w-xl space-y-4">
        <div>
          <label className="block text-xs font-mono uppercase text-slate-400 mb-2">
            XGBoost Estimators ({estimators})
          </label>
          <input
            type="range"
            min="20"
            max="250"
            step="10"
            value={estimators}
            onChange={(e) => setEstimators(Number(e.target.value))}
            className="w-full accent-[#00F5D4]"
          />
        </div>

        <button
          onClick={handleTrain}
          disabled={loading}
          className="w-full py-2.5 px-4 rounded-lg bg-gradient-to-r from-[#00A8FF] to-[#00F5D4] text-[#050A18] font-bold hover:brightness-110 shadow-lg shadow-[#00A8FF]/20 transition disabled:opacity-50"
        >
          {loading ? 'Training Pipeline in Progress...' : '🚀 Start Model Training Pipeline'}
        </button>
      </div>

      {report && (
        <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-4">
          <h3 className="text-lg font-bold text-white">📊 Test Set Evaluation Report</h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="p-3 bg-[#111D3C] rounded-lg">
              <span className="text-xs text-slate-400">Accuracy</span>
              <div className="text-xl font-bold text-emerald-400">{((report.accuracy || 0) * 100).toFixed(2)}%</div>
            </div>
            <div className="p-3 bg-[#111D3C] rounded-lg">
              <span className="text-xs text-slate-400">Macro F1</span>
              <div className="text-xl font-bold text-[#00A8FF]">{report.macro_f1?.toFixed(4)}</div>
            </div>
            <div className="p-3 bg-[#111D3C] rounded-lg">
              <span className="text-xs text-slate-400">Test Samples</span>
              <div className="text-xl font-bold text-white">{report.test_record_count}</div>
            </div>
            <div className="p-3 bg-[#111D3C] rounded-lg">
              <span className="text-xs text-slate-400">Model Engine</span>
              <div className="text-xl font-bold text-[#00F5D4]">{report.model_type}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
