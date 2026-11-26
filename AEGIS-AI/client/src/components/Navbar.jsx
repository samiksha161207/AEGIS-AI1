import React from 'react';

export default function Navbar({ activeTab, setActiveTab }) {
  const tabs = [
    { id: 'dashboard', label: 'Command Center', icon: '📡' },
    { id: 'training', label: 'Model Training', icon: '⚙️' },
    { id: 'detection', label: 'Live Detection', icon: '⚡' },
    { id: 'flashcrowd', label: 'FlashCrowd Intel', icon: '👥' },
    { id: 'xai', label: 'Explainable AI', icon: '🧠' },
    { id: 'mitigation', label: 'Mitigation Advisor', icon: '🛡️' },
    { id: 'reports', label: 'Audit Reports', icon: '📑' },
  ];

  return (
    <nav className="bg-[#070E22]/90 backdrop-blur border-b border-[#1E3A5F] sticky top-0 z-50 px-6 py-3.5 flex items-center justify-between shadow-xl">
      <div className="flex items-center space-x-3">
        <div className="w-9 h-9 rounded-lg bg-gradient-to-tr from-[#00A8FF] to-[#00F5D4] flex items-center justify-center text-xl shadow-lg shadow-[#00A8FF]/20">
          🛡️
        </div>
        <div>
          <span className="text-xl font-bold tracking-wider text-transparent bg-clip-text bg-gradient-to-r from-[#00F5D4] to-[#00A8FF]">
            AEGIS AI
          </span>
          <span className="ml-2 text-xs text-slate-400 font-mono hidden md:inline">
            v1.0 • ADAPTIVE DEFENSE
          </span>
        </div>
      </div>

      <div className="flex space-x-1 overflow-x-auto py-1">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-1.5 rounded-lg text-sm font-medium transition-all flex items-center space-x-1.5 whitespace-nowrap ${
              activeTab === tab.id
                ? 'bg-[#00A8FF]/20 text-[#00F5D4] border border-[#00F5D4]/40 shadow-md shadow-[#00A8FF]/10'
                : 'text-slate-300 hover:text-white hover:bg-white/5'
            }`}
          >
            <span>{tab.icon}</span>
            <span>{tab.label}</span>
          </button>
        ))}
      </div>

      <div className="hidden lg:flex items-center space-x-2">
        <span className="inline-block w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse"></span>
        <span className="text-xs text-emerald-400 font-mono uppercase tracking-wider">
          Isolated Advisory Mode
        </span>
      </div>
    </nav>
  );
}
