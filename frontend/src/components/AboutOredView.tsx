import React from 'react'
import {
  Brain,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FileCode2,
  Layers,
  Lock,
  Radio,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import type { SystemStatus } from '../types'

interface Props {
  status: SystemStatus | null
}

export const AboutOredView: React.FC<Props> = ({ status }) => {
  const engines = [
    {
      name: 'VirusTotal YARA-X (Rust)',
      active: (status?.rule_count ?? 0) > 0,
      desc: `${status?.rule_count?.toLocaleString() ?? 0} active rules + YARA-Forge Core community sync`,
      icon: FileCode2,
    },
    {
      name: 'Unicorn CPU Emulator & Static Unpacker (Optional)',
      active: Boolean(status?.unicorn_available),
      desc: 'Synthetic x86/x64 RAM stub emulation, IAT tracing, OEP detection, PyInstaller TOC, PE carving & XOR sweep',
      icon: Cpu,
    },
    {
      name: 'Logistic PE Anomaly Scorer',
      active: Boolean(status?.ml_classifier_available ?? true),
      desc: 'Deterministic logistic model over 18 EMBER-inspired PE features with exact per-feature log-odds attributions (<1 ms/binary)',
      icon: Brain,
    },
    {
      name: 'Mandiant FLARE capa + Capstone',
      active: Boolean(status?.capa_available && status?.capstone_available),
      desc: `${status?.capa_rules_count?.toLocaleString() ?? 0} capability rules + x86/x64/ARM64 entry-point disassembly`,
      icon: Terminal,
    },
    {
      name: '.NET CLR Metadata & Python/JS AST',
      active: Boolean(status?.dotnet_available),
      desc: 'ECMA-335 P/Invoke & #US inspection + constant-folding Python AST & npm/MSBuild supply-chain auditing',
      icon: Layers,
    },
    {
      name: 'ORED Live Guard + WinVerifyTrust',
      active: Boolean(status?.authenticode_available),
      desc: 'Real-time Rust folder watchdog, read-only Startup/Process audit, OS Authenticode & Catalog trust + Defender bridge',
      icon: Radio,
    },
  ]

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* ORED Security Brand Showcase Hero */}
      <div className="relative overflow-hidden rounded-3xl surface-card p-8 md:p-10">
        <div
          className="pointer-events-none absolute -top-24 left-1/2 -translate-x-1/2 w-[560px] h-[260px] rounded-full opacity-25 blur-3xl"
          style={{ background: 'linear-gradient(95deg, #00E5FF 0%, #2DD48F 100%)' }}
        />

        <div className="relative flex flex-col items-center text-center space-y-5">
          <div className="flex flex-wrap items-center justify-center gap-5 px-8 py-6 rounded-2xl bg-[#070B14]/85 border border-slate-800/90 shadow-2xl">
            <img
              src="/aegiscan-icon.png"
              alt="AegiScan Icon"
              className="h-20 w-20 rounded-2xl border border-[#00E5FF]/30 shadow-lg shadow-[#00E5FF]/15 object-cover select-none"
            />
            <div className="hidden sm:block h-14 w-px bg-slate-800" />
            <img
              src="/ored-logo.png"
              alt="ORED Security"
              className="h-16 md:h-20 w-auto object-contain select-none"
            />
          </div>

          <div className="space-y-2 max-w-2xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[#00E5FF]/30 bg-[#00E5FF]/10 text-[11px] font-mono text-[#00E5FF]">
              <ShieldCheck className="w-3.5 h-3.5" />
              v{status?.version || '2.0.0'} &bull; LOCAL-FIRST STATIC TRIAGE SUITE
            </div>
            <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-white">
              AegiScan <span className="font-normal text-slate-400">by</span>{' '}
              <span className="ored-gradient-text">ORED Security</span>
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              An auditable, zero-execution static malware triage, logistic PE scoring,
              optional CPU emulation, and read-only folder monitoring workbench engineered for
              large directory audits (200 GB+) and incident response.
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
            <a
              href={status?.website || 'https://oredsecurity.com'}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-xl ored-gradient-bg px-5 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-[#00E5FF]/20 hover:opacity-95 transition"
            >
              Visit oredsecurity.com
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
            <a
              href="https://github.com/oredsecurity/aegiscan"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700/90 bg-slate-900/80 px-4 py-2.5 text-xs font-semibold text-slate-200 hover:border-[#00E5FF]/50 hover:text-white transition"
            >
              GitHub (oredsecurity/aegiscan)
              <ExternalLink className="w-3.5 h-3.5 text-[#00E5FF]" />
            </a>
            <span className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-[11px] font-mono text-slate-400">
              Apache-2.0 &bull; &copy; 2026 ORED Labs O&Uuml;
            </span>
          </div>
        </div>
      </div>

      {/* Detection Engine Architecture Matrix */}
      <div className="rounded-2xl surface-card p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Active Analysis Engines</h2>
            <p className="text-xs text-slate-400">
              Multi-layered static, emulated, and statistical engines running strictly locally
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400">
            {status?.cpu_count ?? 4} CPU threads available
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {engines.map((eng) => {
            const Icon = eng.icon
            return (
              <div
                key={eng.name}
                className="rounded-xl border border-slate-800/90 bg-[#080d18]/80 p-4 flex items-start gap-3.5"
              >
                <div className="w-9 h-9 rounded-lg bg-[#00E5FF]/10 border border-[#00E5FF]/25 flex items-center justify-center shrink-0">
                  <Icon className="w-4 h-4 text-[#00E5FF]" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-semibold text-white">{eng.name}</div>
                    {eng.active ? (
                      <span className="inline-flex items-center gap-1 text-[10px] font-mono text-[#2DD48F]">
                        <CheckCircle2 className="w-3 h-3" /> READY
                      </span>
                    ) : (
                      <span className="text-[10px] font-mono text-slate-500">N/A</span>
                    )}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400 leading-relaxed">{eng.desc}</p>
                </div>
              </div>
            )
          })}
        </div>
      </div>

      {/* Security & Trust Guarantees */}
      <div className="rounded-2xl surface-card p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-[#2DD48F]" />
          <h2 className="text-sm font-semibold text-white">Security, Privacy &amp; Trust Invariants</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs text-slate-300">
          {(status?.trust_invariants || []).map((inv, idx) => (
            <div
              key={idx}
              className="flex items-start gap-2.5 rounded-xl border border-slate-800/80 bg-[#080d18]/70 p-3"
            >
              <Lock className="w-3.5 h-3.5 text-[#2DD48F] shrink-0 mt-0.5" />
              <span>{inv}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
