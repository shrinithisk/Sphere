import React, { useState, useEffect } from 'react';
import axios from 'axios';
import {
  ShieldCheck, AlertTriangle, RefreshCw, GitPullRequest,
  FileCode, Package, Lock, Layers, Eye, Download,
  ExternalLink, Terminal, CheckCircle2, CheckSquare, Square,
  Sparkles
} from 'lucide-react';
import { API_BASE_URL } from '../config';

const PHASE_CONFIG = {
  1: {
    short: 'Secrets',
    title: 'Phase 1: Secrets & Credentials',
    description: 'Quarantines exposed credentials, tokens, and private keys. Excluded from automated pull requests.',
    icon: Lock,
    isManualOnly: true,
  },
  2: {
    short: 'Baseline',
    title: 'Phase 2: Baseline Environment',
    description: 'Captures and verifies compile, syntax, and test status of the untouched repository prior to changes.',
    icon: Terminal,
    isManualOnly: true,
  },
  3: {
    short: 'Dependencies',
    title: 'Phase 3: Dependencies & Packages',
    description: 'Updates vulnerable packages to minimal safe versions with lockfile synchronization.',
    icon: Package,
    isManualOnly: false,
  },
  4: {
    short: 'Source Code',
    title: 'Phase 4: Code & SAST Remediations',
    description: 'Applies verified static application security fixes to source code files.',
    icon: FileCode,
    isManualOnly: false,
  },
  5: {
    short: 'Containers',
    title: 'Phase 5: Dockerfile Hardening',
    description: 'Hardens container specifications, enforces non-root USER execution, and pins base images.',
    icon: Layers,
    isManualOnly: false,
  },
  6: {
    short: 'CI Workflows',
    title: 'Phase 6: CI/CD Workflows & Hygiene',
    description: 'Hardens GitHub Actions workflows, pins immutable commit SHAs, and limits workflow permissions.',
    icon: GitPullRequest,
    isManualOnly: false,
  },
};

export default function PlanStepper({
  scanId,
  repoUrl,
  sourceType,
  githubToken,
  token,
  onOpenVerificationModal,
  verificationData,
  onRefreshVerification,
  selectedFixIds = [],
  onToggleSelectFix,
  onSelectAllFixes,
}) {
  const [plan, setPlan] = useState(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [activeStep, setActiveStep] = useState(1);
  const [publishing, setPublishing] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState('');

  const isZip = sourceType === 'zip' || (repoUrl && repoUrl.startsWith('ZIP Upload:'));

  useEffect(() => {
    if (!scanId) return;
    const fetchPlan = async () => {
      setLoadingPlan(true);
      setError('');
      try {
        const resp = await axios.get(`${API_BASE_URL}/api/scans/${scanId}/plan`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        setPlan(resp.data);
      } catch (err) {
        console.error("Failed to load fix plan:", err);
        setError("Could not load structured remediation plan.");
      } finally {
        setLoadingPlan(false);
      }
    };
    fetchPlan();
  }, [scanId, token]);

  const handleStartVerification = async () => {
    setVerifying(true);
    setError('');
    try {
      await axios.post(
        `${API_BASE_URL}/api/scans/${scanId}/verify`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      if (onRefreshVerification) onRefreshVerification();
      if (onOpenVerificationModal) onOpenVerificationModal();
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || "Failed to trigger verification";
      setError(typeof msg === 'object' ? JSON.stringify(msg) : String(msg));
    } finally {
      setVerifying(false);
    }
  };

  const handleDownloadPatch = async () => {
    try {
      const resp = await axios.get(`${API_BASE_URL}/api/scans/${scanId}/patch`, {
        headers: { Authorization: `Bearer ${token}` },
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `sphere-scan-${scanId}.patch`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || "Failed to download patch";
      setError(typeof msg === 'object' ? JSON.stringify(msg) : String(msg));
    }
  };

  const handlePublishPRs = async () => {
    if (!githubToken || !githubToken.trim()) {
      setError("Please provide a GitHub Personal Access Token in the sidebar to publish Pull Requests.");
      return;
    }
    setPublishing(true);
    setError('');
    try {
      const payload = {
        selected_fix_ids: selectedFixIds && selectedFixIds.length > 0 ? selectedFixIds : undefined,
      };
      await axios.post(
        `${API_BASE_URL}/api/scans/${scanId}/publish-prs`,
        payload,
        {
          headers: {
            Authorization: `Bearer ${token}`,
            'X-GitHub-Token': githubToken.trim(),
          }
        }
      );
      if (onRefreshVerification) onRefreshVerification();
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || "Failed to publish pull requests";
      setError(typeof msg === 'object' ? JSON.stringify(msg) : String(msg));
    } finally {
      setPublishing(false);
    }
  };

  const vStatus = verificationData?.status || 'IDLE';
  const vLabel = verificationData?.verification_label || 'UNVERIFIED';
  const appliedCount = verificationData?.total_applied || 0;

  // Use phases directly from plan, or fallback to standard 6 phases if plan still loading
  const phases = plan?.phases || [
    { phase_number: 1, name: "Phase 1: Secrets & Credentials", category: "secret", auto_fixable: false, findings: [] },
    { phase_number: 2, name: "Phase 2: Baseline Environment", category: "baseline", auto_fixable: false, findings: [] },
    { phase_number: 3, name: "Phase 3: Dependencies & Packages", category: "dependency", auto_fixable: true, findings: [] },
    { phase_number: 4, name: "Phase 4: Code & SAST Remediations", category: "code", auto_fixable: true, findings: [] },
    { phase_number: 5, name: "Phase 5: Dockerfile Hardening", category: "docker", auto_fixable: true, findings: [] },
    { phase_number: 6, name: "Phase 6: CI/CD Workflows & Hygiene", category: "workflow", auto_fixable: true, findings: [] },
  ];

  const currentPhase = phases.find(p => p.phase_number === activeStep) || phases[0];
  const currentConfig = PHASE_CONFIG[activeStep] || PHASE_CONFIG[1];

  return (
    <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-6">
      {/* Header */}
      <div className="border-b border-[#DCE7F3] pb-4 flex items-center justify-between flex-wrap gap-3">
        <div>
          <h3 className="text-lg font-bold text-[#14243A] tracking-tight flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-[#527DA5]" />
            Remediation Pipeline
          </h3>
          <p className="text-xs sm:text-sm text-[#233E5D] mt-1 font-medium">
            Ordered, verified multi-phase fix plan with automated safety verification.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleStartVerification}
            disabled={verifying}
            className="px-3.5 py-2 bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all cursor-pointer"
          >
            <ShieldCheck className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
            {verifying ? 'Verifying...' : 'Run Sandbox Verify'}
          </button>

          {appliedCount > 0 && onOpenVerificationModal && (
            <button
              type="button"
              onClick={onOpenVerificationModal}
              className="px-3 py-2 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] text-[#14243A] text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all cursor-pointer"
            >
              <Eye className="w-3.5 h-3.5 text-[#527DA5]" />
              Inspect ({appliedCount})
            </button>
          )}

          {appliedCount > 0 && (
            <button
              type="button"
              onClick={handleDownloadPatch}
              className="px-3 py-2 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] text-[#14243A] text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#527DA5]" />
              Patch
            </button>
          )}

          {!isZip && appliedCount > 0 && (
            <button
              type="button"
              onClick={handlePublishPRs}
              disabled={publishing}
              className="px-3.5 py-2 bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all cursor-pointer"
            >
              <GitPullRequest className="w-3.5 h-3.5" />
              {publishing ? 'Publishing...' : 'Publish PRs'}
            </button>
          )}
        </div>
      </div>

      {/* Error alert */}
      {error && (
        <div className="bg-red-50 border border-red-200 text-red-700 p-3.5 rounded-xl text-xs sm:text-sm flex items-center gap-2 font-medium">
          <AlertTriangle className="w-4 h-4 shrink-0 text-red-600" />
          <span>{error}</span>
        </div>
      )}

      {/* 6-Phase Stage Selector */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
        {phases.map((p) => {
          const cfg = PHASE_CONFIG[p.phase_number] || {};
          const Icon = cfg.icon || Lock;
          const isCurrent = activeStep === p.phase_number;
          const count = p.findings?.length || 0;

          return (
            <button
              key={p.phase_number}
              type="button"
              onClick={() => setActiveStep(p.phase_number)}
              className={`p-3 rounded-xl border text-left transition-all flex flex-col justify-between gap-2.5 cursor-pointer focus:outline-none ${
                isCurrent
                  ? 'bg-[#DCE7F3]/60 border-[#527DA5] shadow-sm ring-1 ring-[#527DA5]/30'
                  : 'bg-[#F5F7FA] border-[#DCE7F3] hover:border-[#527DA5]/50 hover:bg-white'
              }`}
            >
              <div className="flex items-center justify-between w-full">
                <span className={`w-6 h-6 rounded-md text-xs font-bold flex items-center justify-center font-mono ${
                  isCurrent
                    ? 'bg-[#14243A] text-white'
                    : 'bg-white text-[#233E5D] border border-[#DCE7F3]'
                }`}>
                  {p.phase_number}
                </span>
                <span className={`text-[11px] font-mono px-2 py-0.5 rounded-full font-semibold ${
                  count > 0 
                    ? 'bg-[#DCE7F3] text-[#14243A]' 
                    : 'text-[#233E5D]/45'
                }`}>
                  {count} {count === 1 ? 'issue' : 'issues'}
                </span>
              </div>

              <div className="w-full">
                <div className="flex items-center gap-1.5">
                  <Icon className={`w-4 h-4 shrink-0 ${isCurrent ? 'text-[#527DA5]' : 'text-[#233E5D]/60'}`} />
                  <span className={`text-xs truncate ${isCurrent ? 'text-[#14243A] font-bold' : 'text-[#233E5D] font-semibold'}`}>
                    {cfg.short || p.name.replace(/^Phase \d+:\s*/, '')}
                  </span>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Selected Phase Detail Panel */}
      <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-5 sm:p-6 space-y-5">
        {/* Phase Header */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 border-b border-[#DCE7F3] pb-4">
          <div>
            <div className="flex items-center gap-3 flex-wrap">
              <h4 className="text-base sm:text-lg font-bold text-[#14243A] tracking-tight">
                {currentConfig.title || currentPhase.name}
              </h4>
              <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                currentConfig.isManualOnly || !currentPhase.auto_fixable
                  ? 'bg-amber-50 text-amber-700 border-amber-200'
                  : 'bg-emerald-50 text-emerald-700 border-emerald-200'
              }`}>
                {currentConfig.isManualOnly || !currentPhase.auto_fixable ? 'Manual Review' : 'Automated Fixes Available'}
              </span>
            </div>
            <p className="text-xs sm:text-sm text-[#233E5D] mt-1.5 leading-relaxed">
              {currentConfig.description || currentPhase.description}
            </p>
          </div>

          <div className="text-xs text-[#14243A] font-mono font-semibold bg-white border border-[#DCE7F3] px-3 py-1.5 rounded-lg shrink-0">
            {currentPhase.findings?.length || 0} {(currentPhase.findings?.length || 0) === 1 ? 'finding' : 'findings'} mapped
          </div>
        </div>

        {/* Phase 1: Security Quarantine Guidance */}
        {currentPhase.phase_number === 1 && (
          <div className="bg-amber-50/60 border border-amber-200 rounded-xl p-5 text-sm text-[#233E5D] space-y-3">
            <div className="flex items-center gap-2.5 font-bold text-amber-900 text-sm">
              <Lock className="w-4 h-4 text-amber-600" />
              <span>Quarantine Policy for Hardcoded Secrets</span>
            </div>
            <p className="text-[#233E5D] leading-relaxed text-xs sm:text-sm">
              Exposed API tokens, private keys, and credentials flagged by scanner engines are quarantined and strictly excluded from automated code commits.
            </p>
            <div className="text-xs text-[#233E5D] space-y-1.5 pt-2.5 border-t border-amber-200">
              <div>• <strong className="text-[#14243A] font-semibold">Revoke &amp; Rotate:</strong> Invalidate the exposed secret at its identity or cloud service provider.</div>
              <div>• <strong className="text-[#14243A] font-semibold">Git History Scrub:</strong> Committing a deletion does not scrub history. Use <code className="px-1.5 py-0.5 rounded bg-white border border-amber-200 text-[#233E5D] font-mono text-xs font-semibold">git-filter-repo</code> or BFG Repo-Cleaner to remove past blob entries.</div>
            </div>
          </div>
        )}

        {/* Phase 2: Baseline Environment Guidance */}
        {currentPhase.phase_number === 2 && (
          <div className="bg-white border border-[#DCE7F3] rounded-xl p-5 text-sm text-[#233E5D] space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="font-bold text-[#14243A] text-sm">Baseline Verification State</span>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-[#DCE7F3]/60 border border-[#527DA5]/35 text-[#14243A]">
                {plan?.baseline_status || vStatus || 'PENDING'}
              </span>
            </div>
            <p className="text-[#233E5D] leading-relaxed text-xs sm:text-sm">
              Captures compile and syntax status of the unmodified repository. If baseline compilation fails, automated promotions are safely held until repository health is restored.
            </p>
          </div>
        )}

        {/* Findings List for Selected Phase */}
        <div className="space-y-4">
          {(!currentPhase.findings || currentPhase.findings.length === 0) ? (
            <div className="py-10 text-center bg-white rounded-xl border border-[#DCE7F3]">
              <CheckCircle2 className="w-6 h-6 text-emerald-600 mx-auto mb-2" />
              <p className="text-sm text-[#14243A] font-semibold">No vulnerabilities detected in this phase</p>
            </div>
          ) : (
            currentPhase.findings.map((f, idx) => {
              const isSelected = selectedFixIds.includes(f.id);
              const isAutoFixable = f.fix_class !== 'MANUAL_ONLY';

              return (
                <div key={idx} className="bg-white border border-[#DCE7F3] hover:border-[#527DA5]/60 p-5 rounded-xl space-y-3.5 shadow-sm transition-all">
                  <div className="flex items-center justify-between flex-wrap gap-2.5">
                    <div className="flex items-center gap-2.5 flex-wrap">
                      {isAutoFixable && onToggleSelectFix && (
                        <button
                          type="button"
                          onClick={() => onToggleSelectFix(f.id)}
                          className="text-[#527DA5]/70 hover:text-[#527DA5] transition-colors"
                          title={isSelected ? "Deselect fix" : "Select fix for publishing"}
                        >
                          {isSelected ? (
                            <CheckSquare className="w-5 h-5 text-[#527DA5]" />
                          ) : (
                            <Square className="w-5 h-5 text-[#233E5D]/40" />
                          )}
                        </button>
                      )}
                      <span className="text-sm font-bold text-[#14243A] font-mono">{f.file}</span>
                      {f.line && (
                        <span className="text-xs font-mono font-semibold text-[#14243A] bg-[#DCE7F3]/60 px-2 py-0.5 rounded border border-[#527DA5]/35">
                          Line {f.line}
                        </span>
                      )}
                      <span className="px-2 py-0.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded text-xs font-mono font-medium text-[#233E5D]">
                        {f.rule_id}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      {isAutoFixable && f.score_gain > 0 && (
                        <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-[#DCE7F3]/60 border border-[#527DA5]/35 text-[#14243A]">
                          +{f.score_gain} pts
                        </span>
                      )}
                      {f.cvss_score && (
                        <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-[#DCE7F3]/60 border border-[#527DA5]/35 text-[#14243A]">
                          CVSS {f.cvss_score}
                        </span>
                      )}
                      <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                        f.severity === 'Critical' ? 'bg-red-50 border-red-200 text-red-700' :
                        f.severity === 'High' ? 'bg-amber-50 border-amber-200 text-amber-700' :
                        f.severity === 'Medium' ? 'bg-sky-50 border-sky-200 text-sky-700' :
                        'bg-emerald-50 border-emerald-200 text-emerald-700'
                      }`}>
                        {f.severity}
                      </span>
                    </div>
                  </div>

                  {/* CWE / CVE Links */}
                  <div className="flex items-center gap-3.5 flex-wrap text-xs">
                    {f.cve_link && f.cve && f.cve !== "N/A" && (
                      <a
                        href={f.cve_link}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-[#527DA5] hover:text-[#233E5D] underline flex items-center gap-1 font-mono font-semibold"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        {f.cve}
                      </a>
                    )}
                    {f.cwe && (
                      f.cwe_link ? (
                        <a
                          href={f.cwe_link}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-[#527DA5] hover:text-[#233E5D] underline flex items-center gap-1 font-mono font-semibold"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                          {f.cwe}
                        </a>
                      ) : (
                        <span className="text-[#233E5D] font-mono font-semibold">{f.cwe}</span>
                      )
                    )}
                    {Array.isArray(f.references) && f.references.length > 0 && (
                      <a
                        href={f.references[0]}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-[#233E5D] hover:text-[#14243A] underline flex items-center gap-1 font-mono font-medium"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        Scanner Documentation
                      </a>
                    )}
                  </div>

                  <p className="text-sm font-medium text-[#14243A] leading-relaxed">{f.suggested_fix}</p>

                  {/* Scanner-derived Guidance */}
                  {f.why_it_matters && (
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-3.5 text-xs sm:text-sm space-y-1">
                      <span className="font-bold text-[#527DA5] block text-[11px] uppercase tracking-wider">
                        Security Impact
                      </span>
                      <p className="leading-relaxed text-[#233E5D]">{f.why_it_matters}</p>
                    </div>
                  )}

                  {f.how_to_fix_manually && (
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-3.5 text-xs sm:text-sm space-y-1">
                      <span className="font-bold text-emerald-700 block text-[11px] uppercase tracking-wider">
                        Remediation Guidance
                      </span>
                      <p className="leading-relaxed text-[#233E5D]">{f.how_to_fix_manually}</p>
                    </div>
                  )}

                  {f.original_block && f.patched_block && (
                    <div className="bg-[#F5F7FA] p-3.5 rounded-xl font-mono text-xs space-y-1 border border-[#DCE7F3]">
                      <div className="text-red-700 bg-red-50 px-2 py-1 rounded font-semibold">- {f.original_block}</div>
                      <div className="text-emerald-700 bg-emerald-50 px-2 py-1 rounded font-semibold">+ {f.patched_block}</div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
