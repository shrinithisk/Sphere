import React, { useState } from 'react';
import {
  X, ShieldCheck, CheckCircle2, XCircle, AlertTriangle, Terminal,
  FileCode, Layers, Download, Check, Copy, ChevronDown, ChevronRight, Lock,
  CheckSquare, Square
} from 'lucide-react';

export default function VerificationModal({
  isOpen,
  onClose,
  verificationData,
  onDownloadPatch,
  scanId,
  selectedFixIds = [],
  onToggleSelectFix,
  onSelectAllFixes,
}) {
  const [activeTab, setActiveTab] = useState('diff'); // diff, applied, reverted, manual, logs

  if (!isOpen) return null;

  const vStatus = verificationData?.status || 'IDLE';
  const vLabel = verificationData?.verification_label || 'UNVERIFIED';
  const appliedFixes = verificationData?.applied_fixes || [];
  const revertedFixes = verificationData?.reverted_fixes || [];
  const manualFixes = verificationData?.manual_only_fixes || [];
  const majorBumps = verificationData?.major_bump_fixes || [];
  const logs = verificationData?.logs || [];
  const unifiedDiff = verificationData?.unified_diff || '';

  const selectedCount = selectedFixIds ? selectedFixIds.length : appliedFixes.length;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="bg-[#0f172a] border border-slate-800 rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-900/60">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-bold text-base text-slate-100">Sandboxed Verification Inspection</h3>
                <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold ${
                  vLabel === 'STATIC-VERIFIED (tests not run)'
                    ? 'bg-emerald-500/15 border border-emerald-500/30 text-emerald-400'
                    : 'bg-amber-500/15 border border-amber-500/30 text-amber-400'
                }`}>
                  {vLabel}
                </span>
                <span className="px-2 py-0.5 bg-slate-800 border border-slate-700 rounded text-[9px] font-mono text-slate-300">
                  Status: {vStatus}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Full review of verified changes, reverted breaking fixes, and sandbox execution logs.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {onDownloadPatch && (
              <button
                onClick={onDownloadPatch}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-750 text-slate-200 text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all border border-slate-700"
              >
                <Download className="w-3.5 h-3.5" />
                Download Patch
              </button>
            )}
            <button
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Status Alerts */}
        {vStatus === 'TIMEOUT' && (
          <div className="bg-orange-500/10 border-b border-orange-500/20 px-6 py-2.5 text-xs text-orange-300 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-orange-400" />
            <span>Verification job timed out after 300s. Work was cleanly terminated to prevent host lockup.</span>
          </div>
        )}

        {vStatus === 'FAILED (interrupted)' && (
          <div className="bg-red-500/10 border-b border-red-500/20 px-6 py-2.5 text-xs text-red-300 flex items-center gap-2">
            <XCircle className="w-4 h-4 shrink-0 text-red-400" />
            <span>Verification was interrupted by a backend server restart. Re-running will start from a clean sandbox.</span>
          </div>
        )}

        {/* Requirement 3: Per-Fix Selection Toolbar */}
        {appliedFixes.length > 0 && (
          <div className="px-6 py-2.5 bg-indigo-950/20 border-b border-slate-800 flex items-center justify-between text-xs">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-slate-300">
                PR Publishing Selection:
              </span>
              <span className="font-mono text-indigo-400 font-bold">
                {selectedCount} of {appliedFixes.length} fixes selected
              </span>
            </div>
            {onSelectAllFixes && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSelectAllFixes(true)}
                  className="px-2.5 py-1 bg-slate-900 hover:bg-slate-850 border border-slate-800 rounded text-[11px] font-semibold text-slate-300 hover:text-slate-100 transition-colors"
                >
                  Select All
                </button>
                <button
                  type="button"
                  onClick={() => onSelectAllFixes(false)}
                  className="px-2.5 py-1 bg-slate-900 hover:bg-slate-850 border border-slate-800 rounded text-[11px] font-semibold text-slate-400 hover:text-slate-200 transition-colors"
                >
                  Deselect All
                </button>
              </div>
            )}
          </div>
        )}

        {/* Tab Navigation */}
        <div className="px-6 border-b border-slate-800 bg-slate-950/40 flex items-center gap-2 text-xs font-semibold">
          <button
            onClick={() => setActiveTab('diff')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 ${
              activeTab === 'diff'
                ? 'border-indigo-500 text-indigo-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileCode className="w-3.5 h-3.5" />
            Unified Diff ({appliedFixes.length} fixes)
          </button>
          <button
            onClick={() => setActiveTab('applied')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 ${
              activeTab === 'applied'
                ? 'border-emerald-500 text-emerald-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            Applied ({appliedFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('reverted')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 ${
              activeTab === 'reverted'
                ? 'border-red-500 text-red-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <XCircle className="w-3.5 h-3.5 text-red-400" />
            Reverted Regressions ({revertedFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('manual')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 ${
              activeTab === 'manual'
                ? 'border-amber-500 text-amber-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5 text-amber-400" />
            Manual Quarantined ({manualFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('logs')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 ${
              activeTab === 'logs'
                ? 'border-indigo-500 text-indigo-400'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            Sandbox Logs ({logs.length})
          </button>
        </div>

        {/* Tab Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {activeTab === 'diff' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Verified code modifications applied across {appliedFixes.length} patches:</span>
                <span className="font-mono text-[11px] text-slate-500">
                  {appliedFixes.length} committed changes
                </span>
              </div>

              {/* Quick per-fix toggle in diff view */}
              {appliedFixes.length > 0 && onToggleSelectFix && (
                <div className="bg-slate-900/50 border border-slate-800 p-3 rounded-xl space-y-2">
                  <span className="text-[11px] font-semibold text-slate-300 block">
                    Select fixes to include in Pull Requests:
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {appliedFixes.map((fix) => {
                      const isChecked = selectedFixIds.includes(fix.id);
                      return (
                        <button
                          key={fix.id}
                          type="button"
                          onClick={() => onToggleSelectFix(fix.id)}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-mono flex items-center gap-1.5 border transition-all ${
                            isChecked
                              ? 'bg-indigo-600/20 border-indigo-500/50 text-indigo-300'
                              : 'bg-slate-950 border-slate-800 text-slate-500 line-through'
                          }`}
                        >
                          {isChecked ? (
                            <CheckSquare className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                          ) : (
                            <Square className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                          )}
                          <span>{fix.file}: {fix.rule_id}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Requirement 5: Repo-derived diff rendered strictly as plain text (no dangerouslySetInnerHTML) */}
              {unifiedDiff ? (
                <div className="bg-slate-950 rounded-xl border border-slate-850 p-4 font-mono text-xs overflow-x-auto leading-relaxed">
                  {unifiedDiff.split('\n').map((line, idx) => {
                    let lineStyle = 'text-slate-400';
                    if (line.startsWith('+') && !line.startsWith('+++')) {
                      lineStyle = 'text-emerald-400 bg-emerald-950/20 px-1 rounded block';
                    } else if (line.startsWith('-') && !line.startsWith('---')) {
                      lineStyle = 'text-red-400 bg-red-950/20 px-1 rounded block';
                    } else if (line.startsWith('@@')) {
                      lineStyle = 'text-indigo-400 font-bold block pt-2';
                    } else if (line.startsWith('diff --git')) {
                      lineStyle = 'text-purple-300 font-bold block pt-3 border-t border-slate-800/60 first:border-0 first:pt-0';
                    }
                    return (
                      <div key={idx} className={lineStyle}>
                        {line || ' '}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="p-12 text-center text-slate-500 text-xs italic">
                  No verified automated patches available. Run verification to generate clean diffs.
                </div>
              )}
            </div>
          )}

          {activeTab === 'applied' && (
            <div className="space-y-3">
              {appliedFixes.length === 0 ? (
                <p className="text-center py-8 text-xs text-slate-500 italic">No applied fixes recorded yet.</p>
              ) : (
                appliedFixes.map((fix, idx) => {
                  const isSelected = selectedFixIds.includes(fix.id);

                  return (
                    <div key={idx} className="bg-slate-950/60 border border-slate-850 p-4 rounded-xl space-y-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2 flex-wrap">
                          {onToggleSelectFix && (
                            <button
                              type="button"
                              onClick={() => onToggleSelectFix(fix.id)}
                              className="text-slate-400 hover:text-indigo-400 transition-colors"
                              title={isSelected ? "Deselect fix" : "Select fix"}
                            >
                              {isSelected ? (
                                <CheckSquare className="w-4 h-4 text-indigo-400" />
                              ) : (
                                <Square className="w-4 h-4 text-slate-600" />
                              )}
                            </button>
                          )}
                          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                          <span className="text-xs font-bold text-slate-200">{fix.file}</span>
                          {fix.line && <span className="text-[10px] text-indigo-400 font-mono">Line {fix.line}</span>}
                          <span className="px-2 py-0.5 rounded text-[9px] font-mono bg-slate-900 border border-slate-800 text-slate-400">
                            {fix.rule_id}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                            isSelected
                              ? 'text-indigo-400 bg-indigo-500/10 border border-indigo-500/20'
                              : 'text-slate-500 bg-slate-900 border border-slate-800'
                          }`}>
                            {isSelected ? "Approved for PR" : "Excluded"}
                          </span>
                          <span className="text-[10px] font-bold text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 px-2 py-0.5 rounded">
                            Verified & Committed
                          </span>
                        </div>
                      </div>
                      <p className="text-xs text-slate-400">{fix.suggested_fix}</p>
                      {fix.original_block && fix.patched_block && (
                        <div className="bg-slate-950 p-2.5 rounded font-mono text-[10px] space-y-1 border border-slate-900">
                          <div className="text-red-400">- {fix.original_block}</div>
                          <div className="text-emerald-400">+ {fix.patched_block}</div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}

          {activeTab === 'reverted' && (
            <div className="space-y-3">
              {revertedFixes.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500 italic">
                  No regressions detected! All tested fixes passed static validation cleanly.
                </div>
              ) : (
                revertedFixes.map((fix, idx) => (
                  <div key={idx} className="bg-red-950/10 border border-red-500/20 p-4 rounded-xl space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <XCircle className="w-4 h-4 text-red-400" />
                        <span className="text-xs font-bold text-slate-200">{fix.file}</span>
                        <span className="px-2 py-0.5 rounded text-[9px] font-mono bg-red-500/10 text-red-300 border border-red-500/20">
                          {fix.rule_id}
                        </span>
                      </div>
                      <span className="text-[10px] font-bold text-red-400 bg-red-500/10 border border-red-500/30 px-2 py-0.5 rounded">
                        REVERTED
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{fix.suggested_fix}</p>
                    {fix.regression_reason && (
                      <div className="bg-slate-950/80 p-2.5 rounded text-[11px] font-mono text-red-300 border border-red-950/50">
                        <strong className="block text-red-400 text-[10px] uppercase font-sans mb-1">Reversion Reason:</strong>
                        {fix.regression_reason}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === 'manual' && (
            <div className="space-y-3">
              {manualFixes.length === 0 ? (
                <p className="text-center py-8 text-xs text-slate-500 italic">No manual-only findings detected.</p>
              ) : (
                manualFixes.map((fix, idx) => (
                  <div key={idx} className="bg-amber-950/10 border border-amber-500/20 p-4 rounded-xl space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Lock className="w-4 h-4 text-amber-400" />
                        <span className="text-xs font-bold text-slate-200">{fix.file}</span>
                        {fix.line && <span className="text-[10px] text-amber-400 font-mono">Line {fix.line}</span>}
                        <span className="px-2 py-0.5 rounded text-[9px] font-mono bg-amber-500/10 text-amber-300 border border-amber-500/20">
                          {fix.rule_id}
                        </span>
                      </div>
                      <span className="text-[10px] font-bold text-amber-400 bg-amber-500/10 border border-amber-500/30 px-2 py-0.5 rounded">
                        MANUAL ROTATION ONLY
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{fix.suggested_fix}</p>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === 'logs' && (
            <div className="bg-slate-950 rounded-xl border border-slate-850 p-4 font-mono text-xs overflow-x-auto space-y-1 max-h-[500px]">
              {logs.length === 0 ? (
                <span className="text-slate-500 italic">No logs recorded yet.</span>
              ) : (
                logs.map((log, idx) => (
                  <div key={idx} className="text-slate-400 leading-normal">
                    {log}
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-800 bg-slate-900/60 flex items-center justify-between text-xs text-slate-400">
          <span>{appliedFixes.length} fixes verified • {selectedCount} selected for PR • {revertedFixes.length} reverted</span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-750 text-slate-200 font-semibold rounded-lg transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
