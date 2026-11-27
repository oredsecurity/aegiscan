import React, { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FolderPlus,
  Play,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react'
import { api, formatBytes } from '../api'
import type { GuardStatus, HostAuditReport, RiskLevel } from '../types'

interface Props {
  defenderAvailable: boolean
  onInspectPath: (path: string) => void
}

const SEV_PILL: Record<RiskLevel, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-700/60 text-slate-300 border-slate-600/50',
  clean: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
}

export const LiveGuardView: React.FC<Props> = ({ defenderAvailable, onInspectPath }) => {
  const [subTab, setSubTab] = useState<'watchdog' | 'host'>('watchdog')
  const [guard, setGuard] = useState<GuardStatus | null>(null)
  const [dirs, setDirs] = useState<string[]>([])
  const [newDir, setNewDir] = useState('')
  const [useDefender, setUseDefender] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [audit, setAudit] = useState<HostAuditReport | null>(null)
  const [auditing, setAuditing] = useState(false)

  const refreshGuard = async () => {
    try {
      const st = await api.getGuardStatus()
      setGuard(st)
      if (st.watched_dirs.length > 0) setDirs(st.watched_dirs)
      setUseDefender(st.enable_defender)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    refreshGuard()
    const timer = setInterval(refreshGuard, 2500)
    return () => clearInterval(timer)
  }, [])

  const addDir = () => {
    const clean = newDir.trim()
    if (!clean || dirs.includes(clean)) return
    setDirs([...dirs, clean])
    setNewDir('')
  }

  const handleToggleGuard = async () => {
    setBusy(true)
    setError(null)
    try {
      if (guard?.running) {
        const st = await api.stopGuard()
        setGuard(st)
      } else {
        const st = await api.startGuard(dirs, useDefender)
        setGuard(st)
        setDirs(st.watched_dirs)
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Guard toggle failed')
    } finally {
      setBusy(false)
    }
  }

  const handleRunHostAudit = async () => {
    setAuditing(true)
    setError(null)
    try {
      const rep = await api.runHostAudit()
      setAudit(rep)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Host audit failed')
    } finally {
      setAuditing(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className="rounded-2xl surface-card p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                guard?.running
                  ? 'bg-[#2DD48F] shadow-[0_0_12px_#2DD48F] animate-pulse'
                  : 'bg-slate-600'
              }`}
            />
            <h1 className="text-lg font-bold text-white">ORED Live Guard &amp; Host Forensic Audit</h1>
            <span
              className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${
                guard?.running
                  ? 'border-[#2DD48F]/40 bg-[#2DD48F]/15 text-[#2DD48F]'
                  : 'border-slate-700 bg-slate-800/70 text-slate-400'
              }`}
            >
              {guard?.running ? 'WATCHING LIVE' : 'STANDBY'}
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-2xl">
            User-mode, strictly read-only real-time folder watchdog + Windows Startup &amp; running
            process Authenticode auditor. Designed to complement Windows Defender&apos;s kernel protection.
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-xl bg-slate-950/80 p-1 border border-slate-800">
          <button
            onClick={() => setSubTab('watchdog')}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition ${
              subTab === 'watchdog' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Folder Watchdog
          </button>
          <button
            onClick={() => setSubTab('host')}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition ${
              subTab === 'host' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Host Persistence &amp; Processes
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {subTab === 'watchdog' && (
        <div className="space-y-5">
          {/* Watchdog Controls */}
          <div className="rounded-2xl surface-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-6 text-xs">
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">Inspected Live</div>
                  <div className="text-xl font-bold font-mono tabular-nums text-white">
                    {(guard?.files_inspected ?? 0).toLocaleString()}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">Alerts Raised</div>
                  <div className="text-xl font-bold font-mono tabular-nums text-orange-400">
                    {(guard?.alerts_raised ?? 0).toLocaleString()}
                  </div>
                </div>
                {defenderAvailable && (
                  <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={useDefender}
                      disabled={guard?.running}
                      onChange={(e) => setUseDefender(e.target.checked)}
                      className="rounded border-slate-700 bg-slate-900 text-[#00E5FF]"
                    />
                    Auto Defender Cross-Check (Read-Only)
                  </label>
                )}
              </div>

              <button
                onClick={handleToggleGuard}
                disabled={busy}
                className={`flex items-center gap-2 rounded-xl px-5 py-2.5 text-xs font-bold transition ${
                  guard?.running
                    ? 'border border-red-500/40 bg-red-950/50 text-red-200 hover:bg-red-900/60'
                    : 'ored-gradient-bg text-slate-950 shadow-lg shadow-[#00E5FF]/15 hover:opacity-95'
                }`}
              >
                {guard?.running ? (
                  <>
                    <Square className="w-3.5 h-3.5 fill-current" /> Stop Live Guard
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" /> Start Live Guard
                  </>
                )}
              </button>
            </div>

            {/* Watched Folders */}
            <div className="pt-3 border-t border-slate-800/80 space-y-2.5">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newDir}
                  disabled={guard?.running}
                  onChange={(e) => setNewDir(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && addDir()}
                  placeholder="Add folder to watch in real time (e.g. C:\Users\YourUser\Downloads — defaults to Downloads if empty)"
                  className="flex-1 rounded-xl border border-slate-700/80 bg-[#070b14] px-3.5 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:border-[#00E5FF] focus:outline-none disabled:opacity-50"
                />
                <button
                  onClick={addDir}
                  disabled={guard?.running}
                  className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-[#00E5FF]/60 disabled:opacity-40"
                >
                  <FolderPlus className="w-3.5 h-3.5 text-[#00E5FF]" /> Add Folder
                </button>
              </div>

              <div className="flex flex-wrap gap-2">
                {dirs.map((d) => (
                  <span
                    key={d}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-1 text-xs font-mono text-slate-200"
                  >
                    <Radio className="w-3 h-3 text-[#2DD48F]" />
                    {d}
                    {!guard?.running && (
                      <button
                        onClick={() => setDirs(dirs.filter((x) => x !== d))}
                        className="text-slate-500 hover:text-red-400"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    )}
                  </span>
                ))}
                {dirs.length === 0 && (
                  <span className="text-[11px] text-slate-500">
                    Click Start Live Guard to automatically monitor your Downloads folder, or add custom directories above.
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Live Event Stream Table */}
          <div className="rounded-2xl surface-card overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <Activity className="w-4 h-4 text-[#00E5FF]" />
                Real-Time File Triage Feed ({guard?.recent_events?.length ?? 0})
              </div>
              <button
                onClick={() => api.clearGuardEvents().then(setGuard)}
                className="text-[11px] text-slate-400 hover:text-white"
              >
                Clear Feed
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/70 text-slate-400 uppercase text-[10px] tracking-wider">
                  <tr>
                    <th className="px-4 py-3">Risk</th>
                    <th className="px-4 py-3">Event</th>
                    <th className="px-4 py-3">File</th>
                    <th className="px-4 py-3">Type / Sig</th>
                    <th className="px-4 py-3 text-right">Size</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(guard?.recent_events || []).map((ev, i) => (
                    <tr key={`${ev.file_path}-${i}`} className="hover:bg-slate-800/35">
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded-md text-[11px] font-bold border ${SEV_PILL[ev.risk_level]}`}
                        >
                          {ev.risk_score} &bull; {ev.risk_level.toUpperCase()}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{ev.event_type}</td>
                      <td className="px-4 py-3 max-w-md">
                        <div className="font-mono text-slate-100 truncate">{ev.file_name}</div>
                        <div className="text-[11px] text-slate-500 truncate">{ev.file_path}</div>
                        {ev.top_findings.length > 0 && (
                          <div className="text-[11px] text-amber-300 truncate mt-0.5">
                            {ev.top_findings.join(' • ')}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                        <div>{ev.magic_type}</div>
                        <div className="text-slate-500">{ev.signature_status}</div>
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300">
                        {formatBytes(ev.file_size)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={() => onInspectPath(ev.file_path)}
                          className="rounded-lg border border-[#00E5FF]/35 bg-[#00E5FF]/10 px-2.5 py-1 text-[11px] font-medium text-[#00E5FF] hover:bg-[#00E5FF]/20"
                        >
                          Deep Lab
                        </button>
                      </td>
                    </tr>
                  ))}
                  {(!guard?.recent_events || guard.recent_events.length === 0) && (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                        {guard?.running
                          ? 'Live Guard is active — drop or modify any file inside a watched folder to see instant static triage.'
                          : 'Start Live Guard above to monitor new downloads and dropped files in real time.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === 'host' && (
        <div className="space-y-5">
          <div className="rounded-2xl surface-card p-6 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Windows Startup Persistence &amp; Running Process Audit (Read-Only)
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                Inspects HKCU/HKLM <code className="text-[#00E5FF]">Run</code>/<code className="text-[#00E5FF]">RunOnce</code>,
                Startup folders, and active running process images via OS Authenticode trust — flagging unsigned
                binaries executing from <code className="text-amber-300">Temp / AppData / Downloads</code>.
              </p>
            </div>
            <button
              onClick={handleRunHostAudit}
              disabled={auditing}
              className="flex items-center gap-2 rounded-xl ored-gradient-bg px-5 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-[#00E5FF]/15 hover:opacity-95 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${auditing ? 'animate-spin' : ''}`} />
              {auditing ? 'Auditing Host...' : 'Run Read-Only Host Audit'}
            </button>
          </div>

          {audit && (
            <div className="space-y-5">
              {/* Autoruns Table */}
              <div className="rounded-2xl surface-card overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between text-xs">
                  <span className="font-semibold text-white flex items-center gap-2">
                    <Shield className="w-4 h-4 text-[#00E5FF]" />
                    Startup Persistence Entries ({audit.autoruns.length})
                  </span>
                  <span className={audit.autorun_suspicious_count > 0 ? 'text-orange-300 font-semibold' : 'text-[#2DD48F]'}>
                    {audit.autorun_suspicious_count} suspicious
                  </span>
                </div>
                <div className="overflow-x-auto max-h-72 overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/80 text-slate-400 uppercase text-[10px] sticky top-0">
                      <tr>
                        <th className="px-4 py-2.5">Status</th>
                        <th className="px-4 py-2.5">Location</th>
                        <th className="px-4 py-2.5">Entry / Command</th>
                        <th className="px-4 py-2.5">Authenticode</th>
                        <th className="px-4 py-2.5 text-right">Inspect</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {audit.autoruns.map((a, idx) => (
                        <tr key={idx} className="hover:bg-slate-800/30">
                          <td className="px-4 py-2.5">
                            {a.suspicious ? (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-orange-500/20 text-orange-300 text-[10px] font-bold">
                                <AlertTriangle className="w-3 h-3" /> REVIEW
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[#2DD48F] text-[11px]">
                                <CheckCircle2 className="w-3.5 h-3.5" /> Normal
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">{a.location}</td>
                          <td className="px-4 py-2.5 max-w-md">
                            <div className="font-medium text-slate-100">{a.name}</div>
                            <div className="font-mono text-[11px] text-slate-400 truncate" title={a.command}>
                              {a.command}
                            </div>
                            {a.reasons.length > 0 && (
                              <div className="text-[11px] text-orange-300 mt-0.5">{a.reasons.join(' • ')}</div>
                            )}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">{a.signature_status}</td>
                          <td className="px-4 py-2.5 text-right">
                            {a.resolved_path ? (
                              <button
                                onClick={() => onInspectPath(a.resolved_path!)}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-[#00E5FF] hover:border-[#00E5FF]/60"
                              >
                                Deep Lab
                              </button>
                            ) : (
                              <span className="text-slate-600">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Active Processes Table */}
              <div className="rounded-2xl surface-card overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800/80 flex items-center justify-between text-xs">
                  <span className="font-semibold text-white flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-[#2DD48F]" />
                    Active Process Binaries ({audit.processes.length} unique images)
                  </span>
                  <span className={audit.process_suspicious_count > 0 ? 'text-orange-300 font-semibold' : 'text-[#2DD48F]'}>
                    {audit.process_suspicious_count} flagged
                  </span>
                </div>
                <div className="overflow-x-auto max-h-96 overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/80 text-slate-400 uppercase text-[10px] sticky top-0">
                      <tr>
                        <th className="px-4 py-2.5">Trust</th>
                        <th className="px-4 py-2.5">Process &amp; Path</th>
                        <th className="px-4 py-2.5">PIDs</th>
                        <th className="px-4 py-2.5">Signer</th>
                        <th className="px-4 py-2.5 text-right">Inspect</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {audit.processes.map((p, idx) => (
                        <tr key={idx} className="hover:bg-slate-800/30">
                          <td className="px-4 py-2.5">
                            {p.suspicious ? (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-500/20 text-red-300 text-[10px] font-bold">
                                <ShieldAlert className="w-3 h-3" /> SUSPICIOUS
                              </span>
                            ) : p.signature_valid ? (
                              <span className="inline-flex items-center gap-1 text-[#2DD48F] text-[11px]">
                                <CheckCircle2 className="w-3.5 h-3.5" /> Signed
                              </span>
                            ) : (
                              <span className="text-slate-400 text-[11px]">{p.signature_status}</span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 max-w-md">
                            <div className="font-mono text-slate-100">{p.name}</div>
                            <div className="font-mono text-[11px] text-slate-500 truncate" title={p.path}>
                              {p.path}
                            </div>
                            {p.reasons.length > 0 && (
                              <div className="text-[11px] text-red-300 mt-0.5">{p.reasons.join(' • ')}</div>
                            )}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                            {p.sample_pid} {p.pid_count > 1 ? `(+${p.pid_count - 1})` : ''}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                            {p.signer || '—'}
                          </td>
                          <td className="px-4 py-2.5 text-right">
                            <button
                              onClick={() => onInspectPath(p.path)}
                              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-[#00E5FF] hover:border-[#00E5FF]/60"
                            >
                              Deep Lab
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
