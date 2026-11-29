import React, { useEffect, useRef, useState } from 'react'
import {
  Brain,
  Cpu,
  FlaskConical,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  Zap,
} from 'lucide-react'
import { api, formatBytes } from '../api'
import type { FileResultRow, MLReport, RiskLevel } from '../types'

interface Props {
  initialPath?: string
  defenderAvailable: boolean
}

const SEV_BADGE: Record<RiskLevel, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-700/60 text-slate-300 border-slate-600/50',
  clean: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
}

export const DeepLabView: React.FC<Props> = ({ initialPath = '', defenderAvailable }) => {
  const [filePath, setFilePath] = useState(initialPath)
  const [runEmu, setRunEmu] = useState(true)
  const [runDisasm, setRunDisasm] = useState(true)
  const [runDef, setRunDef] = useState(false)
  const [busy, setBusy] = useState(false)
  const [dragActive, setDragActive] = useState(false)
  const [droppedFileName, setDroppedFileName] = useState<string | null>(null)
  const [installingPlugin, setInstallingPlugin] = useState(false)
  const [pluginMsg, setPluginMsg] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<FileResultRow | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const handleInstallUnicornPlugin = async () => {
    setInstallingPlugin(true)
    setPluginMsg(null)
    try {
      await api.installUnicornPlugin()
      setPluginMsg('Optional GPLv2 Unicorn plugin verified (SHA-256) and installed. Re-run analysis to emulate!')
    } catch (err) {
      setPluginMsg(`Plugin install failed: ${err instanceof Error ? err.message : 'error'}`)
    } finally {
      setInstallingPlugin(false)
    }
  }

  useEffect(() => {
    if (initialPath) setFilePath(initialPath)
  }, [initialPath])

  const handleUploadFile = async (file: File) => {
    setBusy(true)
    setError(null)
    setDroppedFileName(file.name)
    try {
      const res = await api.uploadDeepLab(file, {
        run_emulation: runEmu,
        run_disasm_capa: runDisasm,
        run_defender: runDef,
      })
      setResult(res)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deep Lab upload analysis failed')
    } finally {
      setBusy(false)
    }
  }

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    e.stopPropagation()
    setDragActive(false)
    if (busy) return
    const file = e.dataTransfer?.files?.[0]
    if (file) {
      void handleUploadFile(file)
    }
  }

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!filePath.trim()) return
    setBusy(true)
    setError(null)
    setDroppedFileName(null)
    try {
      const res = await api.runDeepLab({
        file_path: filePath.trim(),
        run_emulation: runEmu,
        run_disasm_capa: runDisasm,
        run_defender: runDef,
      })
      setResult(res)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deep Lab analysis failed')
    } finally {
      setBusy(false)
    }
  }

  const ml = (result?.metadata?.ml as MLReport | undefined) || undefined
  const emuWrap = (result?.metadata?.emulation_unpacker as Record<string, unknown> | undefined) || undefined
  const emu = (emuWrap?.emulation as Record<string, unknown> | undefined) || undefined
  const deep = (result?.metadata?.deep_analysis as Record<string, unknown> | undefined) || undefined
  const disasm = (deep?.disassembly as Record<string, unknown> | undefined) || undefined
  const capa = (deep?.capa as Record<string, unknown> | undefined) || undefined
  const disasmLines = (disasm?.entry_disassembly as Array<Record<string, string>> | undefined) || []
  const capaCaps = (capa?.capabilities as Array<Record<string, unknown>> | undefined) || []

  return (
    <div className="space-y-6">
      <div className="rounded-2xl surface-card p-6 space-y-4">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-[#00E5FF]" />
            Deep Lab — Single-File Reverse-Engineering Workbench
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Run every AegiScan engine simultaneously on one target file (YARA-X, Logistic PE Scorer,
            .NET CLR, Python/JS AST, optional Unicorn CPU Emulation &amp; Static Unpacker, Capstone Disassembly,
            and Mandiant FLARE capa) — strictly read-only.
          </p>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-3">
          {/* Local Drag-and-Drop / Click-to-Select Dropzone */}
          <div
            onDragOver={(e) => {
              e.preventDefault()
              if (!busy) setDragActive(true)
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            onClick={() => !busy && fileInputRef.current?.click()}
            className={`cursor-pointer rounded-xl border border-dashed px-5 py-4 transition-all flex flex-col sm:flex-row items-center justify-between gap-3 ${
              dragActive
                ? 'border-[#00E5FF] bg-[#00E5FF]/10 shadow-inner shadow-[#00E5FF]/10'
                : 'border-slate-700/90 bg-[#070b14]/80 hover:border-[#00E5FF]/60 hover:bg-[#0a1120]'
            }`}
          >
            <div className="flex items-center gap-3 text-left">
              <div className="w-9 h-9 rounded-lg bg-[#00E5FF]/10 border border-[#00E5FF]/25 flex items-center justify-center shrink-0">
                <Upload className="w-4 h-4 text-[#00E5FF]" />
              </div>
              <div>
                <div className="text-xs font-semibold text-white">
                  {busy && droppedFileName
                    ? `Analyzing ${droppedFileName} in Deep Lab...`
                    : 'Drag & drop any suspicious file here — or click to browse'}
                </div>
                <div className="text-[11px] text-slate-400">
                  PE, DLL, MSI, LNK, PDF, Office, BAT/PS1/HTA/SVG, ELF, ZIP &bull; Up to 100 MB &bull; Strictly localhost &amp; auto-wiped after triage
                </div>
              </div>
            </div>
            <span className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-[11px] font-semibold text-slate-200 shrink-0">
              Choose File
            </span>
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0]
                if (file) {
                  void handleUploadFile(file)
                }
                e.target.value = ''
              }}
            />
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              value={filePath}
              onChange={(e) => setFilePath(e.target.value)}
              placeholder="Paste full local file path (e.g. C:\Windows\System32\notepad.exe or D:\suspicious.exe)"
              className="flex-1 rounded-xl border border-slate-700/80 bg-[#070b14] px-4 py-2.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:border-[#00E5FF] focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy}
              className="flex items-center justify-center gap-2 rounded-xl ored-gradient-bg px-6 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-[#00E5FF]/15 hover:opacity-95 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              {busy ? 'Analyzing...' : 'Run Full Lab Analysis'}
            </button>
          </div>

          <div className="flex flex-wrap gap-5 text-xs text-slate-300">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={runEmu}
                onChange={(e) => setRunEmu(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-[#00E5FF]"
              />
              Unicorn CPU Emulation &amp; Static Unpacker (PyInstaller / PE Carver / XOR)
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={runDisasm}
                onChange={(e) => setRunDisasm(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 text-[#00E5FF]"
              />
              Capstone Disassembly + Mandiant capa
            </label>
            {defenderAvailable && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={runDef}
                  onChange={(e) => setRunDef(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-[#00E5FF]"
                />
                Windows Defender Cross-Check (Read-Only)
              </label>
            )}
          </div>
        </form>

        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-2.5 text-xs text-red-200">
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="space-y-5">
          {/* Verdict Summary */}
          <div className="rounded-2xl surface-card p-6 grid grid-cols-1 md:grid-cols-12 gap-5 items-center">
            <div className="md:col-span-8 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`px-2.5 py-1 rounded-lg text-xs font-bold border ${SEV_BADGE[result.risk_level]}`}>
                  RISK {result.risk_score}/100 &bull; {result.risk_level.toUpperCase()}
                </span>
                <span className="text-xs font-mono text-slate-400">{result.magic_type}</span>
                {result.signature?.is_valid && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#2DD48F]/15 text-[#2DD48F] text-[11px] font-semibold">
                    <ShieldCheck className="w-3.5 h-3.5" /> Signed Valid
                  </span>
                )}
              </div>
              <h2 className="text-base font-bold text-white break-all">{result.file_path}</h2>
              <div className="text-xs font-mono text-slate-400 break-all">
                SHA-256: <span className="text-[#00E5FF]">{result.sha256}</span> &bull; {formatBytes(result.file_size)} &bull; Entropy {result.entropy.toFixed(3)}
              </div>
            </div>
            <div className="md:col-span-4 grid grid-cols-2 gap-2.5 text-center">
              <div className="rounded-xl border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[10px] uppercase text-slate-400">PE Anomaly Score</div>
                <div className="text-xl font-bold font-mono text-[#00E5FF] mt-0.5">
                  {ml ? `${ml.malicious_percent.toFixed(1)}%` : 'N/A'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#070b14] p-3">
                <div className="text-[10px] uppercase text-slate-400">Emu Instructions</div>
                <div className="text-xl font-bold font-mono text-[#2DD48F] mt-0.5">
                  {emu ? Number(emu.instructions_executed ?? 0).toLocaleString() : '—'}
                </div>
              </div>
            </div>
          </div>

          {/* Two-Column ML + Emulation */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {ml && (
              <div className="rounded-2xl surface-card p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-white flex items-center gap-2">
                    <Brain className="w-4 h-4 text-[#00E5FF]" /> Logistic PE Feature Attribution
                  </h3>
                  <span className="text-xs font-mono text-[#00E5FF]">{ml.risk_band}</span>
                </div>
                <div className="space-y-2">
                  {ml.top_contributions.map((c, idx) => (
                    <div key={idx} className="text-xs space-y-1">
                      <div className="flex justify-between gap-2">
                        <span className="font-mono text-slate-200">{c.feature}</span>
                        <span className={`font-mono font-semibold ${c.direction === 'risk' ? 'text-orange-300' : 'text-[#2DD48F]'}`}>
                          {c.weight > 0 ? `+${c.weight.toFixed(2)}` : c.weight.toFixed(2)}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400">{c.reason}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {emu && (
              <div className="rounded-2xl surface-card p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-white flex items-center gap-2">
                    <Zap className="w-4 h-4 text-[#2DD48F]" /> Unicorn CPU Emulation &amp; Unpacker
                  </h3>
                  <span className="text-[11px] font-mono text-slate-400">
                    {String(emuWrap?.duration_ms ?? 0)} ms
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                    <div className="text-[10px] text-slate-500">Stop Reason</div>
                    <div className="font-mono text-slate-200 truncate">{String(emu.stop_reason || emu.skipped || 'completed')}</div>
                  </div>
                  <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                    <div className="text-[10px] text-slate-500">Self-Modifying / OEP Jump</div>
                    <div className={`font-mono font-semibold ${emu.oep_jump_detected ? 'text-red-400' : 'text-[#2DD48F]'}`}>
                      {emu.oep_jump_detected ? 'DETECTED' : 'None'}
                    </div>
                  </div>
                </div>
                {!emu.available && (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 space-y-2 text-xs">
                    <div className="text-amber-200">
                      Optional GPLv2 Unicorn CPU Emulation plugin is not installed (PyInstaller/PE/XOR static unpackers still ran).
                    </div>
                    <button
                      type="button"
                      onClick={handleInstallUnicornPlugin}
                      disabled={installingPlugin}
                      className="rounded-lg bg-[#2DD48F]/20 border border-[#2DD48F]/40 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-[#2DD48F]/30 disabled:opacity-50"
                    >
                      {installingPlugin ? 'Downloading & Verifying SHA-256...' : 'Install Optional Unicorn Plugin (GPLv2)'}
                    </button>
                    {pluginMsg && <div className="text-[11px] font-mono text-cyan-200">{pluginMsg}</div>}
                  </div>
                )}
                {Array.isArray(emu.api_trace) && emu.api_trace.length > 0 && (
                  <div>
                    <div className="text-[11px] text-slate-400 mb-1.5">Emulated Win32 API Trace:</div>
                    <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                      {(emu.api_trace as string[]).map((a, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-[#00E5FF]">
                          {a}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Findings */}
          <div className="rounded-2xl surface-card p-5 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              All Findings ({result.findings?.length ?? 0})
            </h3>
            {(!result.findings || result.findings.length === 0) ? (
              <div className="text-xs text-slate-400">No suspicious indicators detected across all engines.</div>
            ) : (
              <div className="space-y-2.5">
                {result.findings.map((f, i) => (
                  <div key={i} className="rounded-xl border border-slate-800 bg-[#080d18] p-3.5 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${SEV_BADGE[f.severity]}`}>
                          {f.severity.toUpperCase()} +{f.score_delta}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-300">
                          {f.engine}
                        </span>
                        <span className="text-xs font-semibold text-white">{f.title}</span>
                      </div>
                      <div className="flex gap-1">
                        {f.mitre_attack.map((m) => (
                          <span key={m} className="px-1.5 py-0.5 rounded bg-indigo-950 border border-indigo-500/40 font-mono text-[10px] text-indigo-200">
                            {m}
                          </span>
                        ))}
                      </div>
                    </div>
                    <p className="text-xs text-slate-400">{f.description}</p>
                    {f.evidence && Object.keys(f.evidence).length > 0 && (
                      <pre className="rounded-lg bg-[#050810] border border-slate-800/80 p-2 text-[10px] font-mono text-cyan-200/90 overflow-x-auto">
                        {JSON.stringify(f.evidence, null, 2)}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Disassembly & capa */}
          {(disasmLines.length > 0 || capaCaps.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {disasmLines.length > 0 && (
                <div className="rounded-2xl surface-card overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-white flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-[#00E5FF]" />
                    Entry-Point Disassembly ({String(disasm?.architecture || '')})
                  </div>
                  <pre className="p-4 text-[11px] font-mono text-[#2DD48F]/90 overflow-x-auto max-h-72 bg-[#060911]">
                    {disasmLines
                      .map((ln) => `${ln.address.padEnd(14)} ${ln.bytes.padEnd(24)} ${ln.mnemonic.padEnd(8)} ${ln.op_str}`)
                      .join('\n')}
                  </pre>
                </div>
              )}

              {capaCaps.length > 0 && (
                <div className="rounded-2xl surface-card overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-white flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-indigo-400" />
                    Mandiant FLARE capa ({capaCaps.length} capabilities)
                  </div>
                  <div className="divide-y divide-slate-800/70 max-h-72 overflow-y-auto">
                    {capaCaps.map((c, idx) => (
                      <div key={idx} className="px-4 py-2.5 text-xs flex justify-between gap-2">
                        <div>
                          <div className="font-medium text-slate-100">{String(c.name)}</div>
                          <div className="font-mono text-[10px] text-slate-500">{String(c.namespace || '')}</div>
                        </div>
                        <span className="font-mono text-[11px] text-indigo-300">&times;{String(c.match_count ?? 1)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
