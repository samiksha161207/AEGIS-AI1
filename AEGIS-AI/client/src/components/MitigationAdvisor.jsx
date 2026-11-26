import React from 'react';

export default function MitigationAdvisor() {
  const playbooks = [
    {
      title: 'SYN Flood Mitigation Playbook',
      risk: 'HIGH',
      vector: 'SYN',
      actions: [
        'Enable SYN Cookies on edge ingress load balancers.',
        'Reduce half-open TCP backlog timeout to 15 seconds.',
        'Apply per-IP SYN rate controls at the upstream firewall.',
        'Verify customer banking session tokens before allocating stateful resources.',
      ],
    },
    {
      title: 'UDP Volumetric Flood Playbook',
      risk: 'HIGH',
      vector: 'UDP',
      actions: [
        'Drop unauthenticated / non-essential UDP packets at the border router.',
        'Activate upstream scrubbers for volumetric bursts exceeding 50,000 pkt/s.',
        'Inspect packet payload size uniformity to identify botnet scripts.',
      ],
    },
    {
      title: 'DNS Amplification Defense Playbook',
      risk: 'HIGH',
      vector: 'DNS',
      actions: [
        'Enforce Response Rate Limiting (RRL) on internal DNS resolvers.',
        'Audit open recursive resolvers and restrict external recursion.',
        'Drop oversized UDP/53 response packets exceeding normal query thresholds.',
      ],
    },
    {
      title: 'Legitimate Flash Crowd Preservation',
      risk: 'MODERATE',
      vector: 'FLASH_CROWD',
      actions: [
        'PRESERVE ACCESS: Do NOT engage destructive IP blocking.',
        'Trigger horizontal auto-scaling on payment gateway microservices.',
        'Activate virtual waiting room queuing for non-critical banking browsing.',
      ],
    },
  ];

  return (
    <div className="space-y-6">
      <div className="p-6 rounded-xl bg-[#0B132B] border border-[#1E3A5F] border-l-4 border-l-[#F59E0B]">
        <h2 className="text-xl font-bold text-white">🛡️ Mitigation Advisor & Defensive Playbooks</h2>
        <p className="text-[#F59E0B] text-sm mt-1">
          Recommendation-only defensive guidance tailored for fintech services. Never performs disruptive automated blocking.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {playbooks.map((p, idx) => (
          <div key={idx} className="p-5 rounded-xl bg-[#0B132B] border border-[#1E3A5F] space-y-3">
            <div className="flex justify-between items-center">
              <h3 className="text-base font-bold text-white">{p.title}</h3>
              <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                p.risk === 'HIGH' ? 'bg-rose-500/20 text-rose-400' : 'bg-amber-500/20 text-amber-300'
              }`}>
                {p.risk} RISK
              </span>
            </div>
            <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside bg-[#111D3C] p-3 rounded-lg">
              {p.actions.map((act, i) => (
                <li key={i}>{act}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  );
}
