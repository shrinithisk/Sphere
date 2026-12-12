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
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#14243A]/60 backdrop-blur-sm">
      <div className="bg-white border border-[#DCE7F3] rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-xl overflow-hidden text-[#14243A]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#DCE7F3] flex items-center justify-between bg-[#F5F7FA]">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-[#DCE7F3]/60 border border-[#527DA5]/35 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-[#527DA5]" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="font-bold text-base text-[#14243A]">Sandboxed Verification Inspection</h3>
                <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${
                  vLabel === 'STATIC-VERIFIED (tests not run)'
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                    : 'bg-amber-50 border-amber-200 text-amber-700'
                }`}>
                  {vLabel}
                </span>
                <span className="px-2 py-0.5 bg-white border border-[#DCE7F3] rounded text-[10px] font-mono text-[#233E5D]">
                  Status: {vStatus}
                </span>
              </div>
              <p className="text-xs text-[#233E5D]/75 mt-0.5">
                Full review of verified changes, reverted breaking fixes, and sandbox execution logs.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {onDownloadPatch && (
              <button
                onClick={onDownloadPatch}
                className="px-3 py-1.5 bg-white hover:bg-[#F5F7FA] text-[#14243A] text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all border border-[#DCE7F3] cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-[#527DA5]" />
                Download Patch
              </button>
            )}
            <button
              onClick={onClose}
              className="p-1.5 text-[#233E5D]/60 hover:text-[#14243A] hover:bg-[#DCE7F3]/40 rounded-lg transition-colors cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Status Alerts */}
        {vStatus === 'TIMEOUT' && (
          <div className="bg-amber-50 border-b border-amber-200 px-6 py-2.5 text-xs text-amber-800 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
            <span>Verification job timed out after 300s. Work was cleanly terminated to prevent host lockup.</span>
          </div>
        )}

        {vStatus === 'FAILED (interrupted)' && (
          <div className="bg-red-50 border-b border-red-200 px-6 py-2.5 text-xs text-red-800 flex items-center gap-2">
            <XCircle className="w-4 h-4 shrink-0 text-red-600" />
            <span>Verification was interrupted by a backend server restart. Re-running will start from a clean sandbox.</span>
          </div>
        )}

        {/* Per-Fix Selection Toolbar */}
        {appliedFixes.length > 0 && (
          <div className="px-6 py-2.5 bg-[#DCE7F3]/50 border-b border-[#DCE7F3] flex items-center justify-between text-xs">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[#14243A]">
                PR Publishing Selection:
              </span>
              <span className="font-mono text-[#527DA5] font-bold">
                {selectedCount} of {appliedFixes.length} fixes selected
              </span>
            </div>
            {onSelectAllFixes && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSelectAllFixes(true)}
                  className="px-2.5 py-1 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] rounded text-[11px] font-semibold text-[#14243A] transition-colors cursor-pointer"
                >
                  Select All
                </button>
                <button
                  type="button"
                  onClick={() => onSelectAllFixes(false)}
                  className="px-2.5 py-1 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] rounded text-[11px] font-semibold text-[#233E5D] hover:text-[#14243A] transition-colors cursor-pointer"
                >
                  Deselect All
                </button>
              </div>
            )}
          </div>
        )}

        {/* Tab Navigation */}
        <div className="px-6 border-b border-[#DCE7F3] bg-white flex items-center gap-2 text-xs font-semibold overflow-x-auto">
          <button
            onClick={() => setActiveTab('diff')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              activeTab === 'diff'
                ? 'border-[#527DA5] text-[#14243A]'
                : 'border-transparent text-[#233E5D]/70 hover:text-[#14243A]'
            }`}
          >
            <FileCode className="w-3.5 h-3.5" />
            Unified Diff ({appliedFixes.length} fixes)
          </button>
          <button
            onClick={() => setActiveTab('applied')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              activeTab === 'applied'
                ? 'border-emerald-600 text-emerald-700'
                : 'border-transparent text-[#233E5D]/70 hover:text-[#14243A]'
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
            Applied ({appliedFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('reverted')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              activeTab === 'reverted'
                ? 'border-red-600 text-red-700'
                : 'border-transparent text-[#233E5D]/70 hover:text-[#14243A]'
            }`}
          >
            <XCircle className="w-3.5 h-3.5 text-red-600" />
            Reverted ({revertedFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('manual')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              activeTab === 'manual'
                ? 'border-amber-600 text-amber-700'
                : 'border-transparent text-[#233E5D]/70 hover:text-[#14243A]'
            }`}
          >
            <Lock className="w-3.5 h-3.5 text-amber-600" />
            Manual Quarantined ({manualFixes.length})
          </button>
          <button
            onClick={() => setActiveTab('logs')}
            className={`py-3 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap cursor-pointer ${
              activeTab === 'logs'
                ? 'border-[#527DA5] text-[#14243A]'
                : 'border-transparent text-[#233E5D]/70 hover:text-[#14243A]'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            Sandbox Logs ({logs.length})
          </button>
        </div>

        {/* Tab Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4 bg-[#F5F7FA]">
          {activeTab === 'diff' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between text-xs text-[#233E5D]">
                <span>Verified code modifications applied across {appliedFixes.length} patches:</span>
                <span className="font-mono text-[11px] text-[#233E5D]/70">
                  {appliedFixes.length} committed changes
                </span>
              </div>

              {appliedFixes.length > 0 && onToggleSelectFix && (
                <div className="bg-white border border-[#DCE7F3] p-3.5 rounded-xl space-y-2">
                  <span className="text-[11px] font-semibold text-[#14243A] block">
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
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-mono flex items-center gap-1.5 border transition-all cursor-pointer ${
                            isChecked
                              ? 'bg-[#DCE7F3]/60 border-[#527DA5] text-[#14243A] font-semibold'
                              : 'bg-[#F5F7FA] border-[#DCE7F3] text-[#233E5D]/45 line-through'
                          }`}
                        >
                          {isChecked ? (
                            <CheckSquare className="w-3.5 h-3.5 text-[#527DA5] shrink-0" />
                          ) : (
                            <Square className="w-3.5 h-3.5 text-[#233E5D]/40 shrink-0" />
                          )}
                          <span>{fix.file}: {fix.rule_id}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {unifiedDiff ? (
                <div className="bg-white rounded-xl border border-[#DCE7F3] p-4 font-mono text-xs overflow-x-auto leading-relaxed">
                  {unifiedDiff.split('\n').map((line, idx) => {
                    let lineStyle = 'text-[#233E5D]';
                    if (line.startsWith('+') && !line.startsWith('+++')) {
                      lineStyle = 'text-emerald-800 bg-emerald-50 px-1 rounded block';
                    } else if (line.startsWith('-') && !line.startsWith('---')) {
                      lineStyle = 'text-red-800 bg-red-50 px-1 rounded block';
                    } else if (line.startsWith('@@')) {
                      lineStyle = 'text-[#527DA5] font-bold block pt-2';
                    } else if (line.startsWith('diff --git')) {
                      lineStyle = 'text-[#14243A] font-bold block pt-3 border-t border-[#DCE7F3] first:border-0 first:pt-0';
                    }
                    return (
                      <div key={idx} className={lineStyle}>
                        {line || ' '}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="p-12 text-center text-[#233E5D]/70 text-xs italic bg-white rounded-xl border border-[#DCE7F3]">
                  No verified automated patches available. Run verification to generate clean diffs.
                </div>
              )}
            </div>
          )}

          {activeTab === 'applied' && (
            <div className="space-y-3">
              {appliedFixes.length === 0 ? (
                <p className="text-center py-8 text-xs text-[#233E5D]/70 italic">No applied fixes recorded yet.</p>
              ) : (
                appliedFixes.map((fix, idx) => {
                  const isSelected = selectedFixIds.includes(fix.id);

                  return (
                    <div key={idx} className="bg-white border border-[#DCE7F3] p-4 rounded-xl space-y-2">
                      <div className="flex items-center justify-between flex-wrap gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          {onToggleSelectFix && (
                            <button
                              type="button"
                              onClick={() => onToggleSelectFix(fix.id)}
                              className="text-[#527DA5]/70 hover:text-[#527DA5] transition-colors cursor-pointer"
                              title={isSelected ? "Deselect fix" : "Select fix"}
                            >
                              {isSelected ? (
                                <CheckSquare className="w-4 h-4 text-[#527DA5]" />
                              ) : (
                                <Square className="w-4 h-4 text-[#233E5D]/40" />
                              )}
                            </button>
                          )}
                          <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                          <span className="text-xs font-bold text-[#14243A]">{fix.file}</span>
                          {fix.line && <span className="text-[10px] text-[#527DA5] font-mono">Line {fix.line}</span>}
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#F5F7FA] border border-[#DCE7F3] text-[#233E5D]">
                            {fix.rule_id}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${
                            isSelected
                              ? 'text-[#14243A] bg-[#DCE7F3]/60 border-[#527DA5]/35'
                              : 'text-[#233E5D]/70 bg-[#F5F7FA] border-[#DCE7F3]'
                          }`}>
                            {isSelected ? "Approved for PR" : "Excluded"}
                          </span>
                          <span className="text-[10px] font-bold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">
                            Verified &amp; Committed
                          </span>
                        </div>
                      </div>
                      <p className="text-xs text-[#233E5D]">{fix.suggested_fix}</p>
                      {fix.original_block && fix.patched_block && (
                        <div className="bg-[#F5F7FA] p-2.5 rounded-lg font-mono text-[11px] space-y-1 border border-[#DCE7F3]">
                          <div className="text-red-700">- {fix.original_block}</div>
                          <div className="text-emerald-700">+ {fix.patched_block}</div>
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
                <div className="p-8 text-center text-xs text-[#233E5D]/70 italic bg-white rounded-xl border border-[#DCE7F3]">
                  No regressions detected! All tested fixes passed static validation cleanly.
                </div>
              ) : (
                revertedFixes.map((fix, idx) => (
                  <div key={idx} className="bg-red-50 border border-red-200 p-4 rounded-xl space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <XCircle className="w-4 h-4 text-red-600" />
                        <span className="text-xs font-bold text-[#14243A]">{fix.file}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-white text-red-700 border border-red-200">
                          {fix.rule_id}
                        </span>
                      </div>
                      <span className="text-[10px] font-bold text-red-700 bg-white border border-red-200 px-2 py-0.5 rounded-full">
                        REVERTED
                      </span>
                    </div>
                    <p className="text-xs text-[#233E5D]">{fix.suggested_fix}</p>
                    {fix.regression_reason && (
                      <div className="bg-white p-2.5 rounded text-[11px] font-mono text-red-700 border border-red-200">
                        <strong className="block text-red-800 text-[10px] uppercase font-sans mb-1">Reversion Reason:</strong>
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
                <p className="text-center py-8 text-xs text-[#233E5D]/70 italic">No manual-only findings detected.</p>
              ) : (
                manualFixes.map((fix, idx) => (
                  <div key={idx} className="bg-amber-50 border border-amber-200 p-4 rounded-xl space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Lock className="w-4 h-4 text-amber-600" />
                        <span className="text-xs font-bold text-[#14243A]">{fix.file}</span>
                        {fix.line && <span className="text-[10px] text-amber-700 font-mono">Line {fix.line}</span>}
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-white text-amber-700 border border-amber-200">
                          {fix.rule_id}
                        </span>
                      </div>
                      <span className="text-[10px] font-bold text-amber-800 bg-white border border-amber-200 px-2 py-0.5 rounded-full">
                        MANUAL ROTATION ONLY
                      </span>
                    </div>
                    <p className="text-xs text-[#233E5D]">{fix.suggested_fix}</p>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === 'logs' && (
            <div className="bg-[#14243A] rounded-xl border border-[#233E5D] p-4 font-mono text-xs overflow-x-auto space-y-1 max-h-[500px]">
              {logs.length === 0 ? (
                <span className="text-[#DCE7F3]/60 italic">No logs recorded yet.</span>
              ) : (
                logs.map((log, idx) => (
                  <div key={idx} className="text-[#F5F7FA] leading-normal">
                    {log}
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-[#DCE7F3] bg-white flex items-center justify-between text-xs text-[#233E5D]">
          <span>{appliedFixes.length} fixes verified • {selectedCount} selected for PR • {revertedFixes.length} reverted</span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-[#DCE7F3]/50 hover:bg-[#DCE7F3] text-[#14243A] font-semibold rounded-lg transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
