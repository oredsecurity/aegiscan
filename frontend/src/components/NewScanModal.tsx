import React, { useEffect, useState } from 'react'
import { Folder, FolderOpen, HardDrive, Lock, Play, ShieldAlert, X, ChevronUp } from 'lucide-react'
import { api } from '../api'
import type { BrowseResponse, ScanProfile, StartScanPayload, SystemStatus } from '../types'

interface Props {
  open: boolean
  status: SystemStatus | null
  onClose: () => void
  onStarted: (scanId: string) => void
}

export const NewScanModal: React.FC<Props> = ({ open, status, onClose, onStarted }) => {
  const [targetPath, setTargetPath] = useState('')
  const [profile, setProfile] = useState<ScanProfile>('fast_triage')
  const [incremental, setIncremental] = useState(true)
  const [scanArchives, setScanArchives] = useState(true)
  const [verifySigs, setVerifySigs] = useState(true)
  const [auditGit, setAuditGit] = useState(false)
  const [enableDefender, setEnableDefender] = useState(false)
  const [enableMB, setEnableMB] = useState(false)
  const [enableVT, setEnableVT] = useState(false)
  const [vtKey, setVtKey] = useState('')
  const [excludeText, setExcludeText] = useState('.git, node_modules')
  const [browseOpen, setBrowseOpen] = useState(false)
  const [browseData, setBrowseData] = useState<BrowseResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (open && browseOpen && !browseData) {
      api.browseFs().then(setBrowseData).catch(() => {})
    }
  }, [open, browseOpen, browseData])

  if (!open) return null

  const loadDir = async (dirPath?: string) => {
    try {
      const data = await api.browseFs(dirPath)
      setBrowseData(data)
      if (data.current_path) setTargetPath(data.current_path)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to browse directory')
    }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!targetPath.trim()) {
      setError('Enter or browse to a folder or file path to scan.')
      return
    }
    setError(null)
    setSubmitting(true)
    try {
      const payload: StartScanPayload = {
        target_path: targetPath.trim(),
        profile,
        workers: 0,
        enable_defender: enableDefender,
        enable_virustotal: enableVT,
        virustotal_api_key: enableVT && vtKey.trim() ? vtKey.trim() : null,
        enable_malwarebazaar: enableMB,
        incremental,
        scan_archives: scanArchives,
        extract_iocs: true,
        verify_signatures: verifySigs,
        audit_git_metadata: auditGit,
        exclude_patterns: excludeText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      }
      const rec = await api.startScan(payload)
      onStarted(rec.scan_id)
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="w-full max-w-2xl rounded-2xl border border-slate-800 bg-[#0d1424] shadow-2xl overflow-hidden max-h-[92vh] flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div>
            <h2 className="text-lg font-bold text-white">New Read-Only Folder Scan</h2>
            <p className="text-xs text-slate-400">
              AegiScan by ORED Security &bull; Large-scale triage &bull; Zero execution &bull; Offline by default
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-5 overflow-y-auto">
          {error && (
            <div className="rounded-lg border border-red-500/40 bg-red-950/50 px-4 py-2.5 text-sm text-red-200">
              {error}
            </div>
          )}

          {/* Target Folder Input + Built-in Folder Picker */}
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Target Folder or File Path
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                placeholder="e.g. D:\LargeArchive or C:\Users\YourUser\Downloads"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  setBrowseOpen(!browseOpen)
                  if (!browseOpen && !browseData) loadDir()
                }}
                className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-slate-200 hover:border-cyan-500/60 hover:text-white"
              >
                <FolderOpen className="w-4 h-4 text-cyan-400" />
                Browse
              </button>
            </div>

            {browseOpen && browseData && (
              <div className="mt-2 rounded-xl border border-slate-800 bg-slate-950/90 p-3">
                <div className="flex items-center justify-between gap-2 pb-2 mb-2 border-b border-slate-800 text-xs">
                  <span className="font-mono text-cyan-300 truncate">
                    {browseData.current_path || 'Drives'}
                  </span>
                  <div className="flex gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => loadDir()}
                      className="flex items-center gap-1 px-2 py-1 rounded bg-slate-800 text-slate-300 hover:bg-slate-700"
                    >
                      <HardDrive className="w-3.5 h-3.5" /> Drives
                    </button>
                    {browseData.parent_path !== null && (
                      <button
                        type="button"
                        onClick={() => loadDir(browseData.parent_path || undefined)}
                        className="flex items-center gap-1 px-2 py-1 rounded bg-slate-800 text-slate-300 hover:bg-slate-700"
                      >
                        <ChevronUp className="w-3.5 h-3.5" /> Up
                      </button>
                    )}
                  </div>
                </div>
                <div className="max-h-44 overflow-y-auto grid grid-cols-2 gap-1">
                  {browseData.entries.map((entry) => (
                    <button
                      key={entry.path}
                      type="button"
                      onClick={() => loadDir(entry.path)}
                      className="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs text-slate-200 hover:bg-slate-800/80 truncate"
                    >
                      <Folder className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      <span className="truncate">{entry.name}</span>
                    </button>
                  ))}
                  {browseData.entries.length === 0 && (
                    <div className="col-span-2 text-xs text-slate-500 py-2 px-2">
                      No subfolders (current folder selected above).
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Scan Profile Selector */}
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Scan Profile
            </label>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
              {(['fast_triage', 'balanced', 'forensic'] as ScanProfile[]).map((p) => {
                const meta = status?.profiles?.[p]
                const selected = profile === p
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setProfile(p)}
                    className={`rounded-xl border p-3 text-left transition ${
                      selected
                        ? 'border-cyan-500 bg-cyan-950/35 ring-1 ring-cyan-500/40'
                        : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-semibold text-white">
                      {p === 'fast_triage' ? 'Fast Triage (Large Dirs)' : p === 'balanced' ? 'Balanced' : 'Forensic Full'}
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                      {meta?.description ||
                        (p === 'fast_triage'
                          ? 'Deep scans all code/executables/docs; fast header checks large verified media.'
                          : p === 'balanced'
                          ? 'Full YARA + static analysis up to 100 MB per file.'
                          : 'Exhaustive full-file SHA-256 + deep static analysis on every byte.')}
                    </p>
                  </button>
                )
              })}
            </div>
          </div>

          {/* Analysis & Privacy Controls */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={incremental}
                onChange={(e) => setIncremental(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              <span>
                <strong className="block text-slate-100">Incremental Rescan Cache</strong>
                Skip unchanged files already scanned with the same ruleset.
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={scanArchives}
                onChange={(e) => setScanArchives(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              <span>
                <strong className="block text-slate-100">In-Memory Archive Inspection</strong>
                Inspect ZIP/JAR/TAR safely with zip-bomb &amp; ZipSlip guards.
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={verifySigs}
                onChange={(e) => setVerifySigs(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              <span>
                <strong className="block text-slate-100">OS Authenticode Verification</strong>
                Offline WinVerifyTrust signature validation to cut false positives.
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableDefender}
                disabled={!status?.defender_available}
                onChange={(e) => setEnableDefender(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500 disabled:opacity-40"
              />
              <span>
                <strong className="block text-slate-100">Windows Defender Cross-Check</strong>
                Read-only <code className="text-cyan-300">-DisableRemediation</code> on suspicious/PE files.
              </span>
            </label>

            <label className="sm:col-span-2 flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer pt-2 border-t border-slate-800/80">
              <input
                type="checkbox"
                checked={auditGit}
                onChange={(e) => setAuditGit(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
              />
              <span>
                <strong className="block text-slate-100">Targeted <code className="text-cyan-300">.git</code> Config &amp; Hooks Audit</strong>
                Even when <code className="text-slate-300">.git</code> is excluded below, inspect <code className="text-cyan-300">.git/config</code> (<code className="text-slate-300">fsmonitor</code>, <code className="text-slate-300">hooksPath</code>, <code className="text-slate-300">sshCommand</code>) &amp; active hooks without scanning <code className="text-slate-300">.git/objects/</code>.
              </span>
            </label>
          </div>

          {/* Strictly Opt-In Hash-Only Threat Intel */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
              <Lock className="w-3.5 h-3.5" />
              Optional Hash-Only Threat Intelligence (Off by default — Files NEVER leave disk)
            </div>
            <div className="flex flex-wrap gap-5 text-xs text-slate-300">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableMB}
                  onChange={(e) => setEnableMB(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-cyan-500"
                />
                abuse.ch MalwareBazaar (SHA-256 only, flagged files)
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableVT}
                  onChange={(e) => setEnableVT(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-cyan-500"
                />
                VirusTotal v3 (SHA-256 only, flagged files)
              </label>
            </div>
            {enableVT && (
              <input
                type="password"
                value={vtKey}
                onChange={(e) => setVtKey(e.target.value)}
                placeholder="VirusTotal API key (or leave blank to use VT_API_KEY env var — never stored on disk)"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            )}
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
              Exclude Glob Patterns (comma-separated)
            </label>
            <input
              type="text"
              value={excludeText}
              onChange={(e) => setExcludeText(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-800">
            <span className="flex items-center gap-1.5 text-[11px] text-slate-400">
              <ShieldAlert className="w-3.5 h-3.5 text-emerald-400" />
              Read-only guarantee: no files are executed, modified, or deleted.
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="flex items-center gap-2 rounded-xl ored-gradient-bg px-5 py-2 text-sm font-bold text-[#060911] shadow-lg shadow-[#00E5FF]/15 hover:opacity-95 disabled:opacity-50"
              >
                <Play className="w-4 h-4 fill-current" />
                {submitting ? 'Starting...' : 'Start Scan'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  )
}
