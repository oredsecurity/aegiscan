import React, { useEffect, useState } from 'react'
import {
  CheckCircle2,
  CloudDownload,
  Cpu,
  FileCode,
  Lock,
  Plus,
  ShieldCheck,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react'
import { api, formatBytes } from '../api'
import type { RulesResponse, SystemStatus } from '../types'

interface Props {
  status: SystemStatus | null
}

const SAMPLE_RULE = `rule Custom_Suspicious_Marker {
    meta:
        description = "Example custom YARA-X rule"
        severity = "medium"
        score = 45
        mitre = "T1027"
    strings:
        $s1 = "ReplaceWithSuspiciousToken" ascii wide
    condition:
        filesize < 10MB and $s1
}`

export const RulesAndTrustView: React.FC<Props> = ({ status }) => {
  const [rules, setRules] = useState<RulesResponse | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  // Custom rule editor state
  const [editorOpen, setEditorOpen] = useState(false)
  const [ruleFilename, setRuleFilename] = useState('custom_hunt.yar')
  const [ruleSource, setRuleSource] = useState(SAMPLE_RULE)

  const refresh = () => {
    api.getRules().then(setRules).catch(() => {})
  }

  useEffect(() => {
    refresh()
  }, [])

  const handleSyncYaraForge = async () => {
    setBusy('yara-forge')
    setBanner(null)
    try {
      const res = await api.syncYaraForge()
      setBanner({
        kind: 'ok',
        text: `Synced YARA-Forge Core (${String(res.release_tag || 'latest')}): ${String(
          res.files_installed,
        )} pack file(s) compile-verified. Total active YARA-X rules: ${Number(
          res.total_active_rules || 0,
        ).toLocaleString()}.`,
      })
      refresh()
    } catch (e) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : 'YARA-Forge sync failed' })
    } finally {
      setBusy(null)
    }
  }

  const handleSyncCapa = async () => {
    setBusy('capa')
    setBanner(null)
    try {
      const res = await api.syncCapaRules()
      setBanner({
        kind: 'ok',
        text: `Synced official Mandiant capa-rules (${String(res.release_tag || 'latest')}): ${Number(
          res.rule_files_installed || 0,
        ).toLocaleString()} YAML rules installed.`,
      })
      refresh()
    } catch (e) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : 'capa-rules sync failed' })
    } finally {
      setBusy(null)
    }
  }

  const handleZipUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setBusy('upload')
    setBanner(null)
    try {
      if (file.name.toLowerCase().endsWith('.zip')) {
        const res = await api.importRulesZip(file.name.replace(/\.zip$/i, ''), file)
        setBanner({
          kind: 'ok',
          text: `Imported ZIP pack '${String(res.pack_name)}' (${String(res.files_installed)} valid YARA file(s), ${Number(
            res.total_active_rules || 0,
          ).toLocaleString()} total active rules).`,
        })
      } else {
        const text = await file.text()
        const res = await api.saveCustomRule(file.name, text)
        setBanner({
          kind: 'ok',
          text: `Imported ${String(res.file_name)} (${String(res.rules_in_file)} rule(s)).`,
        })
      }
      refresh()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Import failed' })
    } finally {
      setBusy(null)
      e.target.value = ''
    }
  }

  const handleValidate = async () => {
    setBusy('validate')
    setBanner(null)
    try {
      const res = await api.validateRule(ruleSource)
      if (res.valid) {
        setBanner({ kind: 'ok', text: `YARA-X validation passed (${res.rule_count} rule(s)).` })
      } else {
        setBanner({ kind: 'err', text: `YARA-X compile error: ${res.error}` })
      }
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Validation failed' })
    } finally {
      setBusy(null)
    }
  }

  const handleSaveCustom = async () => {
    setBusy('save')
    setBanner(null)
    try {
      const res = await api.saveCustomRule(ruleFilename, ruleSource)
      setBanner({
        kind: 'ok',
        text: `Saved ${String(res.file_name)} (${String(res.rules_in_file)} rule(s)). Total active rules: ${Number(
          res.total_active_rules || 0,
        ).toLocaleString()}.`,
      })
      setEditorOpen(false)
      refresh()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Save failed' })
    } finally {
      setBusy(null)
    }
  }

  const handleDeleteCommunity = async (rel: string) => {
    try {
      await api.deleteCommunityRule(rel)
      setBanner({ kind: 'ok', text: `Removed community rule: ${rel}` })
      refresh()
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Delete failed' })
    }
  }

  return (
    <div className="space-y-6">
      {/* Trust Invariants */}
      <div className="rounded-2xl border border-emerald-500/30 bg-emerald-950/15 p-6">
        <div className="flex items-center gap-2.5 mb-3">
          <ShieldCheck className="w-5 h-5 text-emerald-400" />
          <h2 className="text-base font-semibold text-white">Security &amp; Trust Guarantees</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs text-slate-200">
          {(status?.trust_invariants || []).map((inv, idx) => (
            <div
              key={idx}
              className="flex items-start gap-2.5 rounded-xl border border-emerald-500/20 bg-slate-950/50 p-3"
            >
              <Lock className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{inv}</span>
            </div>
          ))}
        </div>
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs ${
            banner.kind === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-200'
              : 'border-red-500/40 bg-red-950/40 text-red-200'
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* Community YARA & Mandiant capa Sync / Import Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800 bg-[#0d1424] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <CloudDownload className="w-4 h-4 text-cyan-400" />
              YARA-Forge Community Ruleset
            </h3>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
              OPT-IN SYNC
            </span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Explicitly fetch the latest vetted <strong className="text-slate-200">YARA-Forge Core</strong>{' '}
            community pack (thousands of high-precision malware rules from YARAHQ). Every rule is
            compile-verified by YARA-X before installation.
          </p>
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              onClick={handleSyncYaraForge}
              disabled={busy !== null}
              className="flex items-center gap-1.5 rounded-lg bg-cyan-500/20 border border-cyan-500/40 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <CloudDownload className="w-3.5 h-3.5" />
              {busy === 'yara-forge' ? 'Downloading & Compiling...' : 'Sync YARA-Forge Core'}
            </button>
            <label className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/50 cursor-pointer">
              <Upload className="w-3.5 h-3.5 text-cyan-400" />
              Import Local .yar / .zip
              <input
                type="file"
                accept=".yar,.yara,.zip"
                onChange={handleZipUpload}
                className="hidden"
              />
            </label>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-[#0d1424] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Cpu className="w-4 h-4 text-indigo-400" />
              Mandiant FLARE capa Rules
            </h3>
            <span className="text-[11px] font-mono text-indigo-300">
              {rules?.capa?.synced_rules_count
                ? `${rules.capa.synced_rules_count.toLocaleString()} synced`
                : `${rules?.capa?.builtin_rules_count ?? 13} built-in starter`}
            </span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Powers the on-demand <strong className="text-slate-200">Deep Disassemble + Mandiant capa</strong>{' '}
            analyzer for PE, ELF, and .NET binaries. Sync the official{' '}
            <code className="text-indigo-300">mandiant/capa-rules</code> library (~1,000+ ATT&amp;CK/MBC rules).
          </p>
          <div className="pt-1">
            <button
              onClick={handleSyncCapa}
              disabled={busy !== null}
              className="flex items-center gap-1.5 rounded-lg bg-indigo-500/20 border border-indigo-500/40 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/30 disabled:opacity-50"
            >
              <CloudDownload className="w-3.5 h-3.5" />
              {busy === 'capa' ? 'Syncing capa-rules...' : 'Sync Official Mandiant capa-rules'}
            </button>
          </div>
        </div>
      </div>

      {/* YARA-X Ruleset Manifest & Custom Rule Editor */}
      <div className="rounded-2xl border border-slate-800 bg-[#0d1424] p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <FileCode className="w-5 h-5 text-cyan-400" />
              Active YARA-X Rulesets ({rules?.total_rules?.toLocaleString() ?? status?.rule_count ?? 0} rules)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Manifest SHA-256:{' '}
              <code className="font-mono text-cyan-300">
                {rules?.ruleset_sha256 || status?.ruleset_sha256}
              </code>
            </p>
          </div>
          <button
            onClick={() => setEditorOpen(!editorOpen)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/60"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            {editorOpen ? 'Close Rule Editor' : 'Author Custom YARA Rule'}
          </button>
        </div>

        {editorOpen && (
          <div className="rounded-xl border border-slate-700 bg-slate-950 p-4 space-y-3">
            <div className="flex items-center gap-3">
              <input
                type="text"
                value={ruleFilename}
                onChange={(e) => setRuleFilename(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-mono text-slate-100 w-64"
                placeholder="my_hunt_rule.yar"
              />
              <button
                onClick={handleValidate}
                disabled={busy !== null}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                Validate with YARA-X
              </button>
              <button
                onClick={handleSaveCustom}
                disabled={busy !== null}
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Save &amp; Activate
              </button>
            </div>
            <textarea
              rows={10}
              value={ruleSource}
              onChange={(e) => setRuleSource(e.target.value)}
              className="w-full rounded-lg border border-slate-800 bg-[#070b14] p-3 text-xs font-mono text-emerald-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        )}

        <div className="overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase text-[11px]">
              <tr>
                <th className="px-4 py-3">Rule File</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">SHA-256 Digest</th>
                <th className="px-4 py-3 text-right">Size</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {(rules?.files || []).map((rf) => (
                <tr key={rf.path} className="hover:bg-slate-900/40">
                  <td className="px-4 py-3 font-mono text-slate-100">{rf.name}</td>
                  <td className="px-4 py-3">
                    {rf.is_community ? (
                      <span className="px-2 py-0.5 rounded bg-cyan-950 border border-cyan-500/30 text-[10px] text-cyan-300">
                        Community
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300">
                        Built-in
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    {rf.compiled ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Compiled
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-red-400">
                        <XCircle className="w-3.5 h-3.5" /> {rf.error}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">{rf.sha256.slice(0, 24)}...</td>
                  <td className="px-4 py-3 text-right font-mono text-slate-300">{formatBytes(rf.size_bytes)}</td>
                  <td className="px-4 py-3 text-right">
                    {rf.is_community && rf.community_rel ? (
                      <button
                        onClick={() => handleDeleteCommunity(rf.community_rel!)}
                        className="p-1 rounded text-slate-400 hover:text-red-400 hover:bg-red-950/40"
                        title="Delete community rule file"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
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
    </div>
  )
}
