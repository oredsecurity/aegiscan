import React, { useEffect, useState } from 'react'
import {
  AlertTriangle,
  Binary,
  Brain,
  CheckCircle2,
  Copy,
  Cpu,
  FileCode2,
  Globe,
  Layers,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
  Zap,
} from 'lucide-react'
import { api, formatBytes } from '../api'
import type { FileResultRow, MLReport, RiskLevel } from '../types'

interface Props {
  fileId: number | null
  defenderAvailable: boolean
  onClose: () => void
  onUpdated: () => void
}

const SEV_BADGE: Record<RiskLevel, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-700/60 text-slate-300 border-slate-600/50',
  clean: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
}

const RING_COLOR: Record<RiskLevel, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
  info: '#94a3b8',
  clean: '#2dd48f',
}

const RiskGauge: React.FC<{ score: number; level: RiskLevel }> = ({ score, level }) => {
  const radius = 22
  const circumference = 2 * Math.PI * radius
  const dash = circumference * (1 - Math.min(100, Math.max(0, score)) / 100)
  return (
    <div className="relative w-14 h-14 flex items-center justify-center shrink-0">
      <svg className="w-14 h-14 -rotate-90" viewBox="0 0 56 56">
        <circle cx="28" cy="28" r={radius} stroke="#1e293b" strokeWidth="4.5" fill="none" />
        <circle
          cx="28"
          cy="28"
          r={radius}
          stroke={RING_COLOR[level]}
          strokeWidth="4.5"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dash}
          fill="none"
        />
      </svg>
      <span className="absolute text-sm font-bold font-mono text-white tabular-nums">{score}</span>
    </div>
  )
}

export const FileInspectorDrawer: React.FC<Props> = ({
  fileId,
  defenderAvailable,
  onClose,
  onUpdated,
}) => {
  const [detail, setDetail] = useState<FileResultRow | null>(null)
  const [loading, setLoading] = useState(false)
  const [actionMsg, setActionMsg] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const load = async (id: number) => {
    setLoading(true)
    try {
      const data = await api.getFileDetail(id)
      setDetail(data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (fileId !== null) {
      setActionMsg(null)
      load(fileId)
    } else {
      setDetail(null)
    }
  }, [fileId])

  if (fileId === null) return null

  const copyHash = () => {
    if (!detail?.sha256) return
    navigator.clipboard?.writeText(detail.sha256)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  const handleAllowlist = async () => {
    if (!detail?.sha256) return
    setBusyAction('allow')
    try {
      await api.addAllowlist('sha256', detail.sha256, `Allowlisted from triage: ${detail.file_name}`)
      setActionMsg('Added SHA-256 to local Allowlist.')
      onUpdated()
    } catch (e) {
      setActionMsg(`Error: ${e instanceof Error ? e.message : 'failed'}`)
    } finally {
      setBusyAction(null)
    }
  }

  const handleDefender = async () => {
    if (!detail) return
    setBusyAction('defender')
    setActionMsg(null)
    try {
      const res = await api.runDefenderCheck(detail.id)
      setActionMsg(
        res.status === 'threat_found'
          ? `Windows Defender (read-only) flagged: ${String(res.threat_name)}`
          : `Windows Defender (read-only) verdict: ${String(res.status)}`,
      )
      await load(detail.id)
      onUpdated()
    } catch (e) {
      setActionMsg(`Defender check error: ${e instanceof Error ? e.message : 'failed'}`)
    } finally {
      setBusyAction(null)
    }
  }

  const handleEmulate = async () => {
    if (!detail) return
    setBusyAction('emulate')
    setActionMsg(null)
    try {
      const res = await api.runEmulate(detail.id)
      const emu = (res.emulation as Record<string, unknown> | undefined) || {}
      setActionMsg(
        `Unicorn isolated emulation + unpacker complete (${String(res.duration_ms)} ms) — ` +
          `${Number(emu.instructions_executed ?? 0).toLocaleString()} insns, ` +
          `${String(res.new_findings_added ?? 0)} new finding(s).`,
      )
      await load(detail.id)
      onUpdated()
    } catch (e) {
      setActionMsg(`Emulation error: ${e instanceof Error ? e.message : 'failed'}`)
    } finally {
      setBusyAction(null)
    }
  }

  const handleDeepAnalyze = async () => {
    if (!detail) return
    setBusyAction('deep')
    setActionMsg(null)
    try {
      const res = await api.runDeepAnalyze(detail.id)
      const cap = (res.capa as Record<string, unknown> | undefined) || {}
      setActionMsg(
        `Capstone disassembly + Mandiant capa complete (${String(res.duration_ms)} ms) — ` +
          `${String(cap.capability_count ?? 0)} capability match(es), ${String(res.new_findings_added ?? 0)} new finding(s).`,
      )
      await load(detail.id)
      onUpdated()
    } catch (e) {
      setActionMsg(`Deep analysis error: ${e instanceof Error ? e.message : 'failed'}`)
    } finally {
      setBusyAction(null)
    }
  }

  const handleMalwareBazaar = async () => {
    if (!detail) return
    setBusyAction('mb')
    setActionMsg(null)
    try {
      const res = await api.runThreatIntel(detail.id, 'malwarebazaar')
      setActionMsg(
        res.status === 'malicious'
          ? `MalwareBazaar MATCH: ${String(res.signature)}`
          : `MalwareBazaar hash-only lookup: ${String(res.status)}${res.error ? ` (${String(res.error)})` : ''}`,
      )
      await load(detail.id)
      onUpdated()
    } catch (e) {
      setActionMsg(`MalwareBazaar error: ${e instanceof Error ? e.message : 'failed'}`)
    } finally {
      setBusyAction(null)
    }
  }

  const isBinaryExecutable =
    detail?.magic_type === 'application/x-dosexec' || detail?.magic_type === 'application/x-elf'

  const ml = (detail?.metadata?.ml as MLReport | undefined) || undefined
  const emuWrap = (detail?.metadata?.emulation_unpacker as Record<string, unknown> | undefined) || undefined
  const emu = (emuWrap?.emulation as Record<string, unknown> | undefined) || undefined
  const pyinst = (emuWrap?.pyinstaller as Record<string, unknown> | undefined) || undefined
  const xorHits = (emuWrap?.xor_hits as Array<Record<string, string>> | undefined) || []
  const peMeta = (detail?.metadata?.pe as Record<string, unknown> | undefined) || undefined
  const peSections = (peMeta?.sections as Array<Record<string, unknown>> | undefined) || []
  const evasionMeta = (detail?.metadata?.evasion as Record<string, unknown> | undefined) || undefined
  const apiHashing = (evasionMeta?.api_hashing as Record<string, unknown> | undefined) || undefined
  const syscallEv = (evasionMeta?.syscall_evasion as Record<string, unknown> | undefined) || undefined
  const stackStrs = (evasionMeta?.stack_strings as string[] | undefined) || []
  const xorDec = (evasionMeta?.xor_decoded as Array<Record<string, unknown>> | undefined) || []
  const mbXorDec = (evasionMeta?.multibyte_xor_decoded as Array<Record<string, unknown>> | undefined) || []
  const b64Payloads = (evasionMeta?.base64_decoded_payloads as Array<Record<string, unknown>> | undefined) || []
  const csConfig = (evasionMeta?.cobalt_strike_config as Record<string, unknown> | undefined) || undefined
  const toolchain = (evasionMeta?.binary_toolchain as Record<string, unknown> | undefined) || undefined
  const dotnetMeta = (detail?.metadata?.dotnet as Record<string, unknown> | undefined) || undefined
  const deepMeta = (detail?.metadata?.deep_analysis as Record<string, unknown> | undefined) || undefined
  const deepDisasm = (deepMeta?.disassembly as Record<string, unknown> | undefined) || undefined
  const deepCapa = (deepMeta?.capa as Record<string, unknown> | undefined) || undefined
  const disasmLines = (deepDisasm?.entry_disassembly as Array<Record<string, string>> | undefined) || []
  const capaCaps = (deepCapa?.capabilities as Array<Record<string, unknown>> | undefined) || []
  const opcodeSignals = (deepDisasm?.opcode_signals as Record<string, number> | undefined) || undefined
  const scoringMeta = (detail?.metadata?.scoring as Record<string, unknown> | undefined) || undefined
  const lnkMeta = (detail?.metadata?.lnk as Record<string, unknown> | undefined) || undefined
  const scriptMeta = (detail?.metadata?.script as Record<string, unknown> | undefined) || undefined
  const astMeta = (detail?.metadata?.ast as Record<string, unknown> | undefined) || undefined
  const supplyMeta = (detail?.metadata?.supply_chain as Record<string, unknown> | undefined) || undefined

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-[3px]">
      <div className="w-full max-w-3xl bg-[#090e1a] border-l border-slate-800/90 h-full flex flex-col shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-slate-800/90 bg-[#0c1222]">
          <div className="flex items-center gap-4 min-w-0">
            {detail && <RiskGauge score={detail.risk_score} level={detail.risk_level} />}
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                {detail && (
                  <span
                    className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-bold border ${SEV_BADGE[detail.risk_level]}`}
                  >
                    {detail.risk_level.toUpperCase()} &bull; {detail.verdict}
                  </span>
                )}
                {Boolean(dotnetMeta?.is_dotnet) && (
                  <span className="px-2 py-0.5 rounded bg-purple-500/20 border border-purple-500/40 text-[10px] font-mono text-purple-200">
                    .NET CLR
                  </span>
                )}
              </div>
              <h3 className="mt-1 text-base font-bold text-white truncate" title={detail?.file_path}>
                {detail?.file_name || 'Loading...'}
              </h3>
              <p className="text-[11px] font-mono text-slate-400 break-all">{detail?.file_path}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {loading || !detail ? (
            <div className="text-sm text-slate-400 py-12 text-center">Loading forensic breakdown...</div>
          ) : (
            <>
              {/* Quick Forensic Actions */}
              <div className="flex flex-wrap items-center gap-2">
                {isBinaryExecutable && (
                  <>
                    <button
                      onClick={handleEmulate}
                      disabled={busyAction !== null}
                      className="flex items-center gap-1.5 rounded-lg border border-[#00E5FF]/45 bg-[#00E5FF]/12 px-3 py-1.5 text-xs font-semibold text-[#00E5FF] hover:bg-[#00E5FF]/20 disabled:opacity-50"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      {busyAction === 'emulate' ? 'Emulating in Unicorn VM...' : 'Emulate & Unpack (Unicorn)'}
                    </button>
                    <button
                      onClick={handleDeepAnalyze}
                      disabled={busyAction !== null}
                      className="flex items-center gap-1.5 rounded-lg border border-indigo-500/45 bg-indigo-950/50 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-900/60 disabled:opacity-50"
                    >
                      <Cpu className="w-3.5 h-3.5 text-indigo-300" />
                      {busyAction === 'deep' ? 'Disassembling + capa...' : 'Disassemble + Mandiant capa'}
                    </button>
                  </>
                )}
                {defenderAvailable && (
                  <button
                    onClick={handleDefender}
                    disabled={busyAction !== null}
                    className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00E5FF]/60 disabled:opacity-50"
                  >
                    <Shield className="w-3.5 h-3.5 text-[#00E5FF]" />
                    {busyAction === 'defender' ? 'Checking...' : 'Defender (Read-Only)'}
                  </button>
                )}
                {detail.sha256 && detail.sha256.length === 64 && (
                  <>
                    <button
                      onClick={handleMalwareBazaar}
                      disabled={busyAction !== null}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#2DD48F]/60 disabled:opacity-50"
                    >
                      <Globe className="w-3.5 h-3.5 text-[#2DD48F]" />
                      {busyAction === 'mb' ? 'Querying...' : 'MalwareBazaar'}
                    </button>
                    <button
                      onClick={handleAllowlist}
                      disabled={busyAction !== null}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/60 disabled:opacity-50"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#2DD48F]" />
                      Allowlist
                    </button>
                  </>
                )}
              </div>

              {actionMsg && (
                <div className="rounded-xl border border-[#00E5FF]/35 bg-[#00E5FF]/10 px-4 py-2.5 text-xs text-cyan-100">
                  {actionMsg}
                </div>
              )}

              {/* Identity & Trust Card */}
              <div className="rounded-xl border border-slate-800/90 bg-[#0d1424] p-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div>
                    <span className="text-slate-500 block">Size</span>
                    <span className="font-mono text-slate-100 tabular-nums">{formatBytes(detail.file_size)}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Shannon Entropy</span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        detail.entropy >= 7.3 ? 'text-amber-400' : 'text-slate-100'
                      }`}
                    >
                      {detail.entropy.toFixed(3)} / 8.0
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Magic Type</span>
                    <span className="font-mono text-slate-200 text-[11px]">{detail.magic_type}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Authenticode</span>
                    {detail.signature?.is_valid ? (
                      <span className="inline-flex items-center gap-1 text-[#2DD48F] font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5" /> Verified Valid
                      </span>
                    ) : (
                      <span className="font-mono text-slate-300">
                        {detail.signature?.status || 'not_checked'}
                      </span>
                    )}
                  </div>
                </div>

                {detail.signature?.signer && (
                  <div className="pt-2 border-t border-slate-800/80 text-slate-300">
                    <span className="text-slate-500">Leaf Signer: </span>
                    <span className="font-mono text-[11px]">{detail.signature.signer}</span>
                  </div>
                )}

                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="text-slate-500 mr-2">SHA-256:</span>
                    <code className="font-mono text-[11px] text-[#00E5FF] break-all">
                      {detail.sha256 || 'N/A'}
                    </code>
                  </div>
                  {detail.sha256 && (
                    <button
                      onClick={copyHash}
                      className="shrink-0 flex items-center gap-1 rounded-md bg-slate-800 px-2 py-1 text-[11px] text-slate-300 hover:text-white"
                    >
                      <Copy className="w-3 h-3" /> {copied ? 'Copied' : 'Copy'}
                    </button>
                  )}
                </div>

                {Boolean(scoringMeta?.signature_dampening) && (
                  <div className="rounded-lg bg-[#2DD48F]/10 border border-[#2DD48F]/30 px-3 py-2 text-[11px] text-emerald-200">
                    OS-verified Authenticode signature: soft heuristic score dampened by 55% (hard YARA/AV/TI/masquerading alerts are never dampened).
                  </div>
                )}
              </div>

              {/* Transparent ML Classifier Panel */}
              {ml && (
                <div className="rounded-xl border border-slate-800/90 bg-[#0d1424] p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-white flex items-center gap-2">
                      <Brain className="w-4 h-4 text-[#00E5FF]" />
                      Logistic PE Anomaly Scorer ({ml.model})
                    </h4>
                    <span
                      className={`text-xs font-mono font-bold ${
                        ml.malicious_percent >= 65
                          ? 'text-red-400'
                          : ml.malicious_percent >= 35
                          ? 'text-amber-300'
                          : 'text-[#2DD48F]'
                      }`}
                    >
                      {ml.malicious_percent.toFixed(1)}% &bull; {ml.risk_band}
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-900 overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${Math.max(2, ml.malicious_percent)}%`,
                        background:
                          ml.malicious_percent >= 65
                            ? '#ef4444'
                            : ml.malicious_percent >= 35
                            ? '#eab308'
                            : 'linear-gradient(90deg, #00E5FF, #2DD48F)',
                      }}
                    />
                  </div>
                  <div className="space-y-1.5 pt-1">
                    {ml.top_contributions.slice(0, 6).map((c, idx) => (
                      <div key={idx} className="grid grid-cols-12 items-center gap-2 text-[11px]">
                        <span className="col-span-4 font-mono text-slate-300 truncate" title={c.reason}>
                          {c.feature}
                        </span>
                        <div className="col-span-6 text-slate-400 truncate" title={c.reason}>
                          {c.reason}
                        </div>
                        <span
                          className={`col-span-2 text-right font-mono font-semibold ${
                            c.direction === 'risk' ? 'text-orange-300' : 'text-[#2DD48F]'
                          }`}
                        >
                          {c.weight > 0 ? `+${c.weight.toFixed(2)}` : c.weight.toFixed(2)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Unicorn CPU Emulation & Static Unpacker Panel */}
              {emuWrap && (
                <div className="rounded-xl border border-[#00E5FF]/30 bg-[#00E5FF]/[0.04] p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-[#00E5FF] flex items-center gap-2">
                      <Zap className="w-4 h-4" />
                      Unicorn CPU Emulation &amp; Static Unpacker
                    </h4>
                    <span className="text-[11px] font-mono text-slate-400">
                      {String(emuWrap.duration_ms ?? 0)} ms
                    </span>
                  </div>
                  {emu && (
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                      <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                        <div className="text-[10px] text-slate-500">Instructions</div>
                        <div className="font-mono font-bold text-white tabular-nums">
                          {Number(emu.instructions_executed ?? 0).toLocaleString()}
                        </div>
                      </div>
                      <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                        <div className="text-[10px] text-slate-500">RAM Written</div>
                        <div className="font-mono font-bold text-slate-200 tabular-nums">
                          {formatBytes(Number(emu.written_bytes_total ?? 0))}
                        </div>
                      </div>
                      <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                        <div className="text-[10px] text-slate-500">OEP / Self-Mod</div>
                        <div className={`font-mono font-bold ${emu.oep_jump_detected ? 'text-red-400' : 'text-[#2DD48F]'}`}>
                          {emu.oep_jump_detected ? 'YES' : 'None'}
                        </div>
                      </div>
                      <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2.5">
                        <div className="text-[10px] text-slate-500">Unpacked PE</div>
                        <div className={`font-mono font-bold ${emu.unpacked_pe_found ? 'text-red-400' : 'text-[#2DD48F]'}`}>
                          {emu.unpacked_pe_found ? 'FOUND' : 'None'}
                        </div>
                      </div>
                    </div>
                  )}
                  {emu && Array.isArray(emu.api_trace) && emu.api_trace.length > 0 && (
                    <div>
                      <div className="text-[11px] text-slate-400 mb-1.5">Intercepted Emulated Win32 APIs:</div>
                      <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto">
                        {(emu.api_trace as string[]).map((a, idx) => (
                          <span key={idx} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-[#00E5FF]">
                            {a}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {pyinst && (
                    <div className="text-xs text-amber-200 bg-amber-950/30 border border-amber-500/30 rounded-lg p-2.5">
                      PyInstaller bundle detected (Python {String(pyinst.python_version || '?')},{' '}
                      {String(pyinst.entry_count ?? 0)} CArchive entries)
                    </div>
                  )}
                  {xorHits.length > 0 && (
                    <div className="text-xs text-orange-200 bg-orange-950/30 border border-orange-500/30 rounded-lg p-2.5 font-mono">
                      XOR Key {xorHits[0].xor_key}: uncovered &quot;{xorHits[0].matched_token}&quot;
                    </div>
                  )}
                </div>
              )}

              {/* Advanced Static Evasion & De-obfuscation Intelligence */}
              {(apiHashing ||
                stackStrs.length > 0 ||
                xorDec.length > 0 ||
                mbXorDec.length > 0 ||
                b64Payloads.length > 0 ||
                Boolean(csConfig) ||
                Boolean(toolchain?.language) ||
                ((syscallEv?.direct_stubs as unknown[] | undefined)?.length || 0) > 0 ||
                ((syscallEv?.indirect_stubs as unknown[] | undefined)?.length || 0) > 0) && (
                <div className="rounded-xl border border-orange-500/35 bg-orange-950/15 p-4 space-y-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-orange-300 flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-orange-400" />
                      Static Evasion &amp; De-obfuscation Decoder
                    </h4>
                    {Boolean(toolchain?.language) && (
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] uppercase text-[#00E5FF]">
                        {String(toolchain?.language)} binary
                      </span>
                    )}
                  </div>
                  {apiHashing && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] text-orange-200 font-semibold">
                        Resolved WinAPI Hashes ({String(apiHashing.algorithm || '').toUpperCase()} &bull; {String(apiHashing.matched_count ?? 0)} APIs):
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {((apiHashing.resolved_apis as Array<Record<string, string>>) || []).map((h, i) => (
                          <span key={i} className="px-2 py-0.5 rounded bg-[#070b14] border border-orange-500/30 font-mono text-[10px] text-orange-200">
                            {h.api} <span className="text-slate-500">({h.hash})</span>
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {stackStrs.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-amber-200 font-semibold">Reconstructed Stack Strings ({stackStrs.length}):</div>
                      <div className="rounded-lg bg-[#070b14] border border-slate-800 p-2 font-mono text-[11px] text-amber-200/95 break-all space-y-0.5 max-h-28 overflow-y-auto">
                        {stackStrs.slice(0, 12).map((s, i) => (
                          <div key={i}>{s}</div>
                        ))}
                      </div>
                    </div>
                  )}
                  {xorDec.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-red-200 font-semibold">Single-Byte XOR Decoded Payloads:</div>
                      {xorDec.map((x, i) => (
                        <div key={i} className="rounded-lg bg-[#070b14] border border-red-500/30 p-2 font-mono text-[11px] text-red-200 break-all">
                          <span className="text-[#00E5FF]">Key {String(x.xor_key)}</span>:{' '}
                          {((x.decoded_strings as string[]) || []).slice(0, 4).join(' | ')}
                        </div>
                      ))}
                    </div>
                  )}
                  {mbXorDec.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-red-200 font-semibold">Multi-Byte Repeating XOR Decoded Payloads:</div>
                      {mbXorDec.map((x, i) => (
                        <div key={i} className="rounded-lg bg-[#070b14] border border-red-500/35 p-2 font-mono text-[11px] text-red-200 break-all">
                          <span className="text-[#00E5FF]">Key 0x{String(x.key_hex)} ({String(x.key_length)}B)</span>:{' '}
                          {((x.decoded_strings as string[]) || []).slice(0, 4).join(' | ')}
                        </div>
                      ))}
                    </div>
                  )}
                  {b64Payloads.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-amber-200 font-semibold">Carved Base64 / Base64+Gzip Payloads ({b64Payloads.length}):</div>
                      {b64Payloads.slice(0, 4).map((b, i) => (
                        <div key={i} className="rounded-lg bg-[#070b14] border border-amber-500/30 p-2 font-mono text-[11px] text-amber-200 break-all">
                          <span className="text-[#00E5FF]">{b.gzip_compressed ? 'Base64+Gzip' : 'Base64'}</span>:{' '}
                          {String(b.preview || '')}
                        </div>
                      ))}
                    </div>
                  )}
                  {csConfig && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-red-300 font-semibold">
                        Carved Cobalt Strike Beacon Config ({String(csConfig.version || 'TLV')}):
                      </div>
                      <pre className="rounded-lg bg-[#070b14] border border-red-500/40 p-2 font-mono text-[11px] text-red-200 overflow-x-auto">
                        {JSON.stringify(csConfig, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Findings List */}
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-orange-400" />
                  Static Analysis Findings ({detail.findings?.length || 0})
                </h4>
                {!detail.findings || detail.findings.length === 0 ? (
                  <div className="rounded-xl border border-slate-800 bg-slate-900/30 p-4 text-xs text-slate-400">
                    No suspicious indicators triggered on this file.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {detail.findings.map((f, idx) => (
                      <div
                        key={`${f.rule_id}-${idx}`}
                        className="rounded-xl border border-slate-800/90 bg-[#0d1424] p-4 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-2 py-0.5 rounded text-[11px] font-bold border ${SEV_BADGE[f.severity]}`}
                            >
                              {f.severity.toUpperCase()} +{f.score_delta}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-[11px] font-mono text-slate-300">
                              {f.engine}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400">{f.rule_id}</span>
                          </div>
                          <div className="flex flex-wrap gap-1">
                            {f.mitre_attack.map((m) => (
                              <span
                                key={m}
                                className="px-2 py-0.5 rounded bg-indigo-950/90 border border-indigo-500/40 text-[11px] font-mono text-indigo-200"
                              >
                                MITRE {m}
                              </span>
                            ))}
                          </div>
                        </div>
                        <div className="text-sm font-semibold text-white">{f.title}</div>
                        <p className="text-xs text-slate-300 leading-relaxed">{f.description}</p>
                        {f.evidence && Object.keys(f.evidence).length > 0 && (
                          <pre className="rounded-lg bg-[#060911] border border-slate-800/80 p-2.5 text-[11px] font-mono text-cyan-200/90 overflow-x-auto">
                            {JSON.stringify(f.evidence, null, 2)}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Capstone Disassembly & Mandiant capa Panel */}
              {deepMeta && (
                <div className="space-y-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-indigo-300 flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-indigo-400" />
                    Deep Code Disassembly (Capstone) &amp; Mandiant capa
                  </h4>

                  {opcodeSignals && (
                    <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-center text-[11px]">
                      {Object.entries(opcodeSignals).map(([k, v]) => (
                        <div key={k} className="rounded-lg border border-slate-800 bg-[#0d1424] p-2">
                          <div className="text-slate-400 truncate">{k.replace(/_/g, ' ')}</div>
                          <div className={`font-mono text-sm font-bold mt-0.5 ${v > 0 ? 'text-amber-300' : 'text-slate-200'}`}>
                            {v}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {capaCaps.length > 0 && (
                    <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/15 overflow-hidden">
                      <div className="px-4 py-2.5 border-b border-indigo-500/20 text-xs font-semibold text-indigo-200 flex items-center justify-between">
                        <span>Mandiant capa Matched Capabilities ({capaCaps.length})</span>
                        <span className="font-mono text-[11px] text-slate-400">
                          {String(deepCapa?.rules_loaded ?? 0)} rules
                        </span>
                      </div>
                      <div className="divide-y divide-slate-800/70 max-h-56 overflow-y-auto">
                        {capaCaps.map((cap, i) => (
                          <div key={i} className="px-4 py-2 flex items-center justify-between gap-3 text-xs">
                            <div className="min-w-0">
                              <div className="font-medium text-slate-100">{String(cap.name)}</div>
                              <div className="text-[11px] font-mono text-slate-400">{String(cap.namespace || '')}</div>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              {((cap.mitre_attack as string[]) || []).map((t) => (
                                <span
                                  key={t}
                                  className="px-1.5 py-0.5 rounded bg-indigo-950 border border-indigo-500/40 font-mono text-[10px] text-indigo-200"
                                >
                                  {t}
                                </span>
                              ))}
                              <span className="text-[11px] text-slate-500 font-mono">
                                &times;{String(cap.match_count ?? 1)}
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {disasmLines.length > 0 && (
                    <div className="rounded-xl border border-slate-800 bg-[#060911] overflow-hidden">
                      <div className="px-3.5 py-2 border-b border-slate-800 text-[11px] font-mono text-slate-400 flex justify-between">
                        <span>Entry Point Disassembly ({String(deepDisasm?.architecture || '')})</span>
                        <span>EP: {String(deepDisasm?.entry_point_va || '')}</span>
                      </div>
                      <pre className="p-3.5 text-[11px] font-mono text-[#2DD48F]/90 overflow-x-auto max-h-64 leading-relaxed">
                        {disasmLines
                          .map(
                            (ln) =>
                              `${ln.address.padEnd(14)}  ${ln.bytes.padEnd(26)}  ${ln.mnemonic.padEnd(8)} ${ln.op_str}`,
                          )
                          .join('\n')}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* .NET CLR Metadata Panel */}
              {Boolean(dotnetMeta?.is_dotnet) && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-purple-300 mb-3 flex items-center gap-2">
                    <Layers className="w-4 h-4 text-purple-400" />
                    .NET CLR Assembly Metadata
                  </h4>
                  <div className="rounded-xl border border-purple-500/30 bg-purple-950/15 p-4 space-y-2.5 text-xs">
                    <div className="flex flex-wrap gap-4 text-slate-200">
                      <span>Assembly: <strong className="font-mono text-white">{String(dotnetMeta?.assembly_name || '-')}</strong></span>
                      <span>Runtime: <code className="text-purple-300">{String(dotnetMeta?.runtime_version || '-')}</code></span>
                      <span>TypeRefs: <strong>{String(dotnetMeta?.type_ref_count ?? 0)}</strong></span>
                      <span>P/Invokes: <strong>{String(dotnetMeta?.pinvoke_count ?? 0)}</strong></span>
                      <span>#US Strings: <strong>{String(dotnetMeta?.user_strings_count ?? 0)}</strong></span>
                    </div>
                    {Array.isArray(dotnetMeta?.obfuscators) && dotnetMeta.obfuscators.length > 0 && (
                      <div className="text-amber-300 font-medium">
                        Obfuscators: {(dotnetMeta.obfuscators as string[]).join(', ')}
                      </div>
                    )}
                    {Array.isArray(dotnetMeta?.pinvokes_sample) && dotnetMeta.pinvokes_sample.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {(dotnetMeta.pinvokes_sample as string[]).map((p) => (
                          <span
                            key={p}
                            className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[11px] text-[#00E5FF]"
                          >
                            {p}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* PE Section Table with Entropy Bars */}
              {peMeta && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-2">
                    <Binary className="w-4 h-4 text-[#00E5FF]" />
                    PE Binary Structure
                  </h4>
                  <div className="rounded-xl border border-slate-800/90 bg-[#0d1424] p-4 space-y-3 text-xs">
                    <div className="flex flex-wrap gap-4 text-slate-300">
                      <span>Arch: <strong className="text-white">{String(peMeta.architecture || '-')}</strong></span>
                      {Boolean(peMeta.subsystem_name) && (
                        <span>Subsystem: <strong className="text-white">{String(peMeta.subsystem_name)}</strong></span>
                      )}
                      <span>Imphash: <code className="text-[#00E5FF]">{String(peMeta.imphash || '-')}</code></span>
                      {Boolean(peMeta.rich_header_hash) && (
                        <span>RichHash: <code className="text-cyan-300">{String(peMeta.rich_header_hash)}</code></span>
                      )}
                      <span>Imports: <strong className="text-white">{String(peMeta.imported_function_count ?? 0)}</strong></span>
                      <span>Compiled: <code className="text-slate-200">{String(peMeta.compile_timestamp || '-')}</code></span>
                    </div>
                    {peSections.length > 0 && (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left font-mono text-[11px]">
                          <thead className="text-slate-400 border-b border-slate-800">
                            <tr>
                              <th className="py-1.5 pr-3">Section</th>
                              <th className="py-1.5 pr-3">Raw Size</th>
                              <th className="py-1.5 pr-3">Entropy</th>
                              <th className="py-1.5">Flags</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {peSections.map((s, i) => {
                              const ent = Number(s.entropy || 0)
                              return (
                                <tr key={i}>
                                  <td className="py-1.5 pr-3 text-slate-100">{String(s.name || '')}</td>
                                  <td className="py-1.5 pr-3 text-slate-300">{formatBytes(Number(s.raw_size || 0))}</td>
                                  <td className="py-1.5 pr-3">
                                    <div className="flex items-center gap-2">
                                      <div className="w-16 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                                        <div
                                          className={`h-full rounded-full ${ent >= 7.2 ? 'bg-amber-400' : 'bg-[#00E5FF]'}`}
                                          style={{ width: `${Math.min(100, (ent / 8) * 100)}%` }}
                                        />
                                      </div>
                                      <span className={ent >= 7.2 ? 'text-amber-400 font-semibold' : 'text-slate-300'}>
                                        {ent.toFixed(2)}
                                      </span>
                                    </div>
                                  </td>
                                  <td className="py-1.5">
                                    {Boolean(s.rwx) ? (
                                      <span className="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 font-bold">RWX</span>
                                    ) : Boolean(s.executable) ? (
                                      <span className="text-slate-400">RX</span>
                                    ) : (
                                      <span className="text-slate-500">R/W</span>
                                    )}
                                  </td>
                                </tr>
                              )
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Code / AST / LNK Metadata */}
              {(lnkMeta || scriptMeta || astMeta || supplyMeta) && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-2">
                    <FileCode2 className="w-4 h-4 text-amber-400" />
                    Parsed Code &amp; Artifact Metadata
                  </h4>
                  <pre className="rounded-xl bg-[#060911] border border-slate-800 p-3.5 text-[11px] font-mono text-slate-200 overflow-x-auto">
                    {JSON.stringify(
                      {
                        ...(lnkMeta ? { lnk: lnkMeta } : {}),
                        ...(scriptMeta ? { script: scriptMeta } : {}),
                        ...(astMeta ? { ast: astMeta } : {}),
                        ...(supplyMeta ? { supply_chain: supplyMeta } : {}),
                      },
                      null,
                      2,
                    )}
                  </pre>
                </div>
              )}

              {/* Defanged IOCs */}
              {detail.iocs && detail.iocs.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-[#00E5FF]" />
                    Extracted IOCs — Auto-Defanged ({detail.iocs.length})
                  </h4>
                  <div className="rounded-xl border border-slate-800 bg-[#060911] divide-y divide-slate-800/70 max-h-60 overflow-y-auto">
                    {detail.iocs.map((ioc, i) => (
                      <div key={i} className="px-3.5 py-2 flex items-center justify-between gap-3 text-xs">
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono uppercase text-slate-300 shrink-0">
                          {ioc.ioc_type}
                        </span>
                        <code className="font-mono text-[11px] text-amber-200 break-all flex-1">
                          {ioc.value_defanged}
                        </code>
                        <span className="text-[11px] text-slate-500 shrink-0">{ioc.context}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
