import React, { useState } from 'react';
import Navbar from './components/Navbar';
import CommandCenter from './components/CommandCenter';
import ModelTraining from './components/ModelTraining';
import LiveDetection from './components/LiveDetection';
import FlashCrowd from './components/FlashCrowd';
import ExplainableAI from './components/ExplainableAI';
import MitigationAdvisor from './components/MitigationAdvisor';
import Reports from './components/Reports';

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');

  return (
    <div className="min-h-screen flex flex-col bg-[#050A18] text-slate-100">
      <Navbar activeTab={activeTab} setActiveTab={setActiveTab} />
      
      <main className="flex-1 max-w-7xl w-full mx-auto p-4 sm:p-6 lg:p-8">
        {activeTab === 'dashboard' && <CommandCenter onNavigate={setActiveTab} />}
        {activeTab === 'training' && <ModelTraining />}
        {activeTab === 'detection' && <LiveDetection />}
        {activeTab === 'flashcrowd' && <FlashCrowd />}
        {activeTab === 'xai' && <ExplainableAI />}
        {activeTab === 'mitigation' && <MitigationAdvisor />}
        {activeTab === 'reports' && <Reports />}
      </main>

      <footer className="border-t border-[#1E3A5F] py-4 text-center text-xs text-slate-500 font-mono bg-[#070E22]/50">
        AEGIS AI — Adaptive Explainable Guardian for Intelligent Security • Safe Isolated Demonstration Environment
      </footer>
    </div>
  );
}
