import React from 'react'
import Navbar from './components/Navbar'
import Hero from './components/Hero'
import ProblemSolverSection from './components/ProblemSolverSection'
import ArchitectureOverview from './components/ArchitectureOverview'
import PillarHermesID from './components/PillarHermesID'
import PillarWireFraming from './components/PillarWireFraming'
import PillarCTPFountain from './components/PillarCTPFountain'
import PillarVaultMemory from './components/PillarVaultMemory'
import ThreatModelMatrix from './components/ThreatModelMatrix'
import DeveloperSdk from './components/DeveloperSdk'
import Footer from './components/Footer'

export default function App() {
  return (
    <div className="min-h-screen bg-[#07090e] text-slate-200 overflow-x-hidden selection:bg-emerald-500/20 selection:text-emerald-300">
      <Navbar />
      <main>
        <Hero />
        <ProblemSolverSection />
        <ArchitectureOverview />
        <PillarHermesID />
        <PillarWireFraming />
        <PillarCTPFountain />
        <PillarVaultMemory />
        <ThreatModelMatrix />
        <DeveloperSdk />
      </main>
      <Footer />
    </div>
  )
}
