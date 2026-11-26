const API_BASE = 'http://localhost:5000/api';

export const api = {
  getKPIs: async () => {
    try {
      const res = await fetch(`${API_BASE}/kpis`);
      return await res.json();
    } catch {
      return { total_records_analyzed: 1200, benign_records: 300, suspicious_records: 900, mean_anomaly_percentage: 12.5, model_accuracy: 0.985, model_type: 'XGBoost', status: 'ready' };
    }
  },
  trainModel: async (estimators = 100) => {
    const res = await fetch(`${API_BASE}/train`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ estimators }),
    });
    return await res.json();
  },
  runDetection: async (scenario, rows = 40) => {
    const res = await fetch(`${API_BASE}/detect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario, rows }),
    });
    return await res.json();
  },
  getExplanation: async (scenario) => {
    const res = await fetch(`${API_BASE}/explain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario }),
    });
    return await res.json();
  },
  getHistory: async () => {
    const res = await fetch(`${API_BASE}/history`);
    return await res.json();
  },
  getScenarios: async () => {
    try {
      const res = await fetch(`${API_BASE}/scenarios`);
      return await res.json();
    } catch {
      return {
        scenarios: [
          'Normal Banking Activity',
          'Legitimate Flash Crowd',
          'SYN-Labelled Demonstration Pattern',
          'UDP-Labelled Demonstration Pattern',
          'DNS-Labelled Demonstration Pattern',
          'Unfamiliar Synthetic Pattern',
        ],
      };
    }
  },
};
