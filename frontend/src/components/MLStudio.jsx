import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { 
  Cpu, RefreshCw, CheckCircle2, XCircle, AlertTriangle, 
  ShieldCheck, FileCode, Sliders, ArrowRight, GitPullRequest,
  Terminal, Activity
} from 'lucide-react';
import { API_BASE_URL } from '../config';

const PRESET_SCENARIOS = [
  {
    id: 'patch_bump',
    title: 'Safe Patch Bump',
    badge: 'Low Risk',
    badgeColor: 'emerald',
    subtitle: 'requests 2.31.0 → 2.31.1',
    repo_language: 'python',
    finding: {
      file: 'requirements.txt',
      package: 'requests',
      tool: 'osv',
      original_block: 'requests==2.31.0',
      patched_block: 'requests==2.31.1',
      description: 'Upgrade requests to 2.31.1 patch release to fix CVE-2023-32681 without breaking API changes.'
    }
  },
  {
    id: 'major_bump',
    title: 'Major Version Jump',
    badge: 'Breaking Risk',
    badgeColor: 'red',
    subtitle: 'flask 1.1.1 → 3.1.3',
    repo_language: 'python',
    finding: {
      file: 'requirements.txt',
      package: 'flask',
      tool: 'osv',
      original_block: 'flask==1.1.1\nWerkzeug==1.0.1',
      patched_block: 'flask==3.1.3\nWerkzeug==3.1.3',
      description: 'Major framework upgrade from Flask 1.x to 3.x with deprecated context locals and removed submodules.'
    }
  },
  {
    id: 'workflow_fix',
    title: 'CI/CD Pipeline Hardening',
    badge: 'Workflow Fix',
    badgeColor: 'indigo',
    subtitle: '.github/workflows/ci.yml',
    repo_language: 'python',
    finding: {
      file: '.github/workflows/ci.yml',
      package: 'actionlint',
      tool: 'actionlint',
      original_block: 'runs-on: ubuntu-latest\nsteps:\n- run: npm ci\n- run: npm test',
      patched_block: 'runs-on: ubuntu-latest\nsteps:\n- uses: actions/checkout@v4\n- uses: actions/setup-python@v5\n  with:\n    python-version: "3.11"\n- run: pip install -r requirements.txt\n- run: pytest',
      description: 'Replace unconstrained Node workflow with hardened Python CI/CD pipeline and pinned checkout actions.'
    }
  },
  {
    id: 'dockerfile_pin',
    title: 'Base Image Digest Pinning',
    badge: 'Container Security',
    badgeColor: 'emerald',
    subtitle: 'Dockerfile',
    repo_language: 'dockerfile',
    finding: {
      file: 'Dockerfile',
      package: 'hadolint',
      tool: 'hadolint',
      original_block: 'FROM python:3.9\nCMD ["python", "app.py"]',
      patched_block: 'FROM python:3.9-slim@sha256:d8c5f928e4695b2c...\nCMD ["python", "app.py"]',
      description: 'Pin Docker base image to immutable SHA256 digest to prevent supply chain tampering.'
    }
  }
];

export default function MLStudio() {
  const [selectedPreset, setSelectedPreset] = useState('patch_bump');
  const [isCustom, setIsCustom] = useState(false);
  const [finding, setFinding] = useState(PRESET_SCENARIOS[0].finding);
  const [repoLanguage, setRepoLanguage] = useState(PRESET_SCENARIOS[0].repo_language);

  // Custom form inputs
  const [customFile, setCustomFile] = useState('requirements.txt');
  const [customPackage, setCustomPackage] = useState('urllib3');
  const [customTool, setCustomTool] = useState('osv');
  const [customOriginal, setCustomOriginal] = useState('urllib3==1.26.4');
  const [customPatched, setCustomPatched] = useState('urllib3==2.2.1');
  const [customDesc, setCustomDesc] = useState('Upgrade urllib3 to mitigate HTTP header injection');
  const [customLanguage, setCustomLanguage] = useState('python');

  // Simulation state
  const [simResult, setSimResult] = useState(null);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState(null);

  const runSimulation = async (targetFinding, targetLanguage) => {
    try {
      setSimulating(true);
      setError(null);
      const token = localStorage.getItem('token');
      const resp = await axios.post(
        `${API_BASE_URL}/api/ml/predict-safety`,
        {
          finding: targetFinding,
          repo_language: targetLanguage || 'python'
        },
        {
          headers: { Authorization: `Bearer ${token}` }
        }
      );
      setSimResult(resp.data);
    } catch (err) {
      console.error('Safety prediction error:', err);
      setError('Failed to compute safety prediction. Backend may be offline or returned an error.');
    } finally {
      setSimulating(false);
    }
  };

  // Run on initial mount with default preset
  useEffect(() => {
    runSimulation(PRESET_SCENARIOS[0].finding, PRESET_SCENARIOS[0].repo_language);
  }, []);

  const handleSelectPreset = (preset) => {
    setIsCustom(false);
    setSelectedPreset(preset.id);
    setFinding(preset.finding);
    setRepoLanguage(preset.repo_language);
    runSimulation(preset.finding, preset.repo_language);
  };

  const handleRunCustomSimulation = (e) => {
    e.preventDefault();
    const newFinding = {
      file: customFile.trim() || 'requirements.txt',
      package: customPackage.trim() || 'custom-pkg',
      tool: customTool,
      original_block: customOriginal,
      patched_block: customPatched,
      description: customDesc
    };
    setFinding(newFinding);
    setRepoLanguage(customLanguage);
    runSimulation(newFinding, customLanguage);
  };

  const isLowRisk = simResult?.risk_level === 'LOW_RISK';
  const isModerateRisk = simResult?.risk_level === 'MODERATE_RISK';
  const isHighRisk = simResult?.risk_level === 'HIGH_RISK';

  const passPct = simResult ? Math.round(simResult.ci_pass_probability * 100) : 0;
  const breakPct = simResult ? Math.round(simResult.ci_failure_risk * 100) : 0;

  return (
    <div className="space-y-6">
      {/* Top Header Card */}
      <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#DCE7F3] pb-4">
          <div>
            <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
              <Cpu className="w-5 h-5 text-[#527DA5]" />
              Patch Safety &amp; Repository Impact Simulator
            </h2>
            <p className="text-xs text-[#233E5D] mt-1 leading-relaxed">
              Simulate how automated security patches affect repository build stability, CI workflows, and code compatibility before merging.
            </p>
          </div>
          <div className="flex items-center gap-2 self-start md:self-auto">
            <span className="text-[11px] font-mono text-[#14243A] font-semibold px-3 py-1 rounded-full bg-[#DCE7F3]/60 border border-[#527DA5]/35">
              Model: Random Forest Ensemble
            </span>
          </div>
        </div>

        {/* Preset Scenarios & Custom Toggle */}
        <div className="flex items-center gap-2 flex-wrap pt-1">
          <span className="text-xs font-semibold text-[#233E5D] mr-1">Scenarios:</span>
          {PRESET_SCENARIOS.map((p) => {
            const isSelected = !isCustom && selectedPreset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => handleSelectPreset(p)}
                className={`px-3 py-1.5 rounded-full text-xs font-medium border transition-all cursor-pointer flex items-center gap-2 ${
                  isSelected
                    ? 'bg-[#DCE7F3]/70 border-[#527DA5] text-[#14243A] font-semibold shadow-sm'
                    : 'bg-white border-[#DCE7F3] text-[#233E5D] hover:text-[#14243A] hover:border-[#527DA5]/50'
                }`}
              >
                <span>{p.title}</span>
                <span className={`text-[10px] px-1.5 py-0.5 rounded-full font-mono font-semibold ${
                  p.badgeColor === 'emerald'
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    : p.badgeColor === 'red'
                    ? 'bg-red-50 text-red-700 border border-red-200'
                    : 'bg-[#F5F7FA] text-[#233E5D] border border-[#DCE7F3]'
                }`}>
                  {p.badge}
                </span>
              </button>
            );
          })}

          <button
            onClick={() => setIsCustom(true)}
            className={`px-3 py-1.5 rounded-full text-xs font-medium border transition-all cursor-pointer flex items-center gap-1.5 ${
              isCustom
                ? 'bg-[#DCE7F3]/70 border-[#527DA5] text-[#14243A] font-semibold shadow-sm'
                : 'bg-white border-[#DCE7F3] text-[#233E5D] hover:text-[#14243A] hover:border-[#527DA5]/50'
            }`}
          >
            <Sliders className="w-3.5 h-3.5 text-[#527DA5]" />
            <span>Custom Patch</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-50 border border-red-200 p-3.5 rounded-xl flex items-center gap-2.5 text-red-700 text-xs font-medium">
          <AlertTriangle className="w-4 h-4 shrink-0 text-red-600" />
          <span>{error}</span>
        </div>
      )}

      {/* Main Grid: Patch Inspection (Left) vs Repository Impact & Prediction (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Left Column: Patch Details & Diff (5 cols) */}
        <div className="lg:col-span-5 space-y-4">
          <div className="bg-white border border-[#DCE7F3] rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-[#DCE7F3] pb-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[#233E5D] flex items-center gap-2">
                <FileCode className="w-4 h-4 text-[#527DA5]" />
                {isCustom ? 'Custom Patch Input' : 'Proposed Patch Diff'}
              </h3>
              <span className="text-[11px] font-mono text-[#233E5D]/70">
                {isCustom ? 'Interactive' : finding.tool}
              </span>
            </div>

            {isCustom ? (
              /* Custom Form Inputs */
              <form onSubmit={handleRunCustomSimulation} className="space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Target File</label>
                    <input
                      type="text"
                      value={customFile}
                      onChange={(e) => setCustomFile(e.target.value)}
                      className="w-full bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5] font-mono"
                    />
                  </div>
                  <div>
                    <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Package / Dependency</label>
                    <input
                      type="text"
                      value={customPackage}
                      onChange={(e) => setCustomPackage(e.target.value)}
                      className="w-full bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5] font-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Scanner Tool</label>
                    <select
                      value={customTool}
                      onChange={(e) => setCustomTool(e.target.value)}
                      className="w-full bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                    >
                      <option value="osv">OSV-Scanner (SCA)</option>
                      <option value="semgrep">Semgrep (SAST)</option>
                      <option value="actionlint">Actionlint (CI/CD)</option>
                      <option value="hadolint">Hadolint (Docker)</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Repo Language</label>
                    <select
                      value={customLanguage}
                      onChange={(e) => setCustomLanguage(e.target.value)}
                      className="w-full bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                    >
                      <option value="python">Python</option>
                      <option value="javascript">JavaScript / TypeScript</option>
                      <option value="go">Go</option>
                      <option value="dockerfile">Dockerfile</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Original Vulnerable Code</label>
                  <textarea
                    rows={3}
                    value={customOriginal}
                    onChange={(e) => setCustomOriginal(e.target.value)}
                    className="w-full bg-red-50/40 border border-[#DCE7F3] rounded-lg p-2 text-xs font-mono text-red-700 focus:outline-none focus:border-[#527DA5]"
                  />
                </div>

                <div>
                  <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Proposed Patched Code</label>
                  <textarea
                    rows={3}
                    value={customPatched}
                    onChange={(e) => setCustomPatched(e.target.value)}
                    className="w-full bg-emerald-50/40 border border-[#DCE7F3] rounded-lg p-2 text-xs font-mono text-emerald-700 focus:outline-none focus:border-[#527DA5]"
                  />
                </div>

                <div>
                  <label className="text-[11px] font-semibold text-[#233E5D] block mb-1">Patch Description</label>
                  <input
                    type="text"
                    value={customDesc}
                    onChange={(e) => setCustomDesc(e.target.value)}
                    className="w-full bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={simulating}
                  className="w-full py-2 bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white text-xs font-semibold rounded-lg flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${simulating ? 'animate-spin' : ''}`} />
                  {simulating ? 'Evaluating Safety...' : 'Run Safety Simulation'}
                </button>
              </form>
            ) : (
              /* Preset Patch Preview */
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono text-[#233E5D] bg-[#F5F7FA] px-3 py-2 rounded-lg border border-[#DCE7F3]">
                  <span className="text-[#14243A] font-semibold">{finding.file}</span>
                  <span className="text-[#233E5D]/70">{finding.package}</span>
                </div>

                <p className="text-xs text-[#233E5D] leading-relaxed">
                  {finding.description}
                </p>

                {/* Diff View */}
                <div className="space-y-2">
                  <span className="text-[10px] uppercase font-bold tracking-wider text-[#233E5D]/75 block">
                    Unified Code Delta
                  </span>

                  <div className="rounded-lg border border-[#DCE7F3] overflow-hidden font-mono text-xs">
                    {/* Original Block */}
                    <div className="bg-red-50 border-b border-[#DCE7F3] p-2.5 text-red-700 flex gap-2">
                      <span className="text-red-500 select-none font-bold">-</span>
                      <pre className="whitespace-pre-wrap font-mono text-[11px] leading-tight">
                        {finding.original_block}
                      </pre>
                    </div>

                    {/* Patched Block */}
                    <div className="bg-emerald-50 p-2.5 text-emerald-700 flex gap-2">
                      <span className="text-emerald-600 select-none font-bold">+</span>
                      <pre className="whitespace-pre-wrap font-mono text-[11px] leading-tight">
                        {finding.patched_block}
                      </pre>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-[#DCE7F3] flex items-center justify-between text-[11px] text-[#233E5D]/75">
                  <span>Runtime: {repoLanguage}</span>
                  <span>Target: {finding.file.split('/').pop()}</span>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Repository Impact & CI Pass Analysis (7 cols) */}
        <div className="lg:col-span-7 space-y-4">
          <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-5">
            
            {/* Header / Likelihood Card */}
            <div className="flex items-center justify-between border-b border-[#DCE7F3] pb-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-[#233E5D] flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-600" />
                Repository Impact &amp; CI Stability Assessment
              </h3>
              {simulating && (
                <span className="text-[11px] text-[#527DA5] flex items-center gap-1 font-mono font-semibold">
                  <RefreshCw className="w-3 h-3 animate-spin" /> Evaluating...
                </span>
              )}
            </div>

            {/* Risk & Safety Score Banner */}
            {simResult ? (
              <div className={`p-4 rounded-xl border space-y-2.5 ${
                isHighRisk
                  ? 'bg-red-50 border-red-200 text-red-900'
                  : isModerateRisk
                  ? 'bg-amber-50 border-amber-200 text-amber-900'
                  : 'bg-emerald-50 border-emerald-200 text-emerald-900'
              }`}>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    {isLowRisk ? (
                      <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />
                    ) : isModerateRisk ? (
                      <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0" />
                    ) : (
                      <XCircle className="w-5 h-5 text-red-600 shrink-0" />
                    )}
                    <div>
                      <span className="text-xs font-bold uppercase tracking-wide">
                        {isLowRisk ? 'Low Risk — Safe to Merge' : isModerateRisk ? 'Moderate Risk — Review Advised' : 'High Risk — CI Break Predicted'}
                      </span>
                      <p className="text-[11px] text-[#233E5D] mt-0.5">
                        {simResult.recommendation}
                      </p>
                    </div>
                  </div>

                  <div className="text-right shrink-0">
                    <span className="text-2xl font-bold font-mono block">
                      {passPct}%
                    </span>
                    <span className="text-[10px] uppercase font-semibold text-[#233E5D]">
                      CI Pass Likelihood
                    </span>
                  </div>
                </div>
              </div>
            ) : null}

            {/* Impact Dimensions 4-Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="bg-[#F5F7FA] p-3 rounded-xl border border-[#DCE7F3]">
                <span className="text-[10px] uppercase font-bold text-[#233E5D]/75 block mb-1">CI Safety</span>
                <span className={`text-base font-bold font-mono ${isLowRisk ? 'text-emerald-700' : isModerateRisk ? 'text-amber-700' : 'text-red-700'}`}>
                  {passPct}% Pass
                </span>
                <span className="text-[10px] text-[#233E5D]/70 block mt-0.5">
                  {breakPct}% failure risk
                </span>
              </div>

              <div className="bg-[#F5F7FA] p-3 rounded-xl border border-[#DCE7F3]">
                <span className="text-[10px] uppercase font-bold text-[#233E5D]/75 block mb-1">API Delta</span>
                <span className="text-base font-bold text-[#14243A] font-mono">
                  {simResult?.features?.version_jump_type === 2
                    ? 'Major'
                    : simResult?.features?.version_jump_type === 1
                    ? 'Minor'
                    : 'Patch'}
                </span>
                <span className="text-[10px] text-[#233E5D]/70 block mt-0.5">
                  {simResult?.features?.version_jump_type === 2 ? 'Breaking change' : 'Backward compat'}
                </span>
              </div>

              <div className="bg-[#F5F7FA] p-3 rounded-xl border border-[#DCE7F3]">
                <span className="text-[10px] uppercase font-bold text-[#233E5D]/75 block mb-1">Code Churn</span>
                <span className="text-base font-bold text-[#14243A] font-mono">
                  {simResult?.features?.total_churn !== undefined ? `${simResult.features.total_churn} lines` : 'Low'}
                </span>
                <span className="text-[10px] text-[#233E5D]/70 block mt-0.5">
                  +{simResult?.features?.lines_added ?? 1} / -{simResult?.features?.lines_deleted ?? 1}
                </span>
              </div>

              <div className="bg-[#F5F7FA] p-3 rounded-xl border border-[#DCE7F3]">
                <span className="text-[10px] uppercase font-bold text-[#233E5D]/75 block mb-1">Toolchain</span>
                <span className="text-base font-bold text-[#14243A] font-mono">
                  {simResult?.features?.language_mismatch ? 'Mismatch' : 'Aligned'}
                </span>
                <span className="text-[10px] text-[#233E5D]/70 block mt-0.5">
                  {simResult?.features?.touches_workflow ? 'Workflow edit' : 'Standard file'}
                </span>
              </div>
            </div>

            {/* Explainable Risk Factors */}
            <div className="space-y-2.5 pt-2">
              <span className="text-[11px] uppercase font-bold tracking-wider text-[#233E5D] block">
                Evaluated Repository Factors
              </span>

              {simResult?.risk_factors && simResult.risk_factors.length > 0 ? (
                <div className="space-y-2">
                  {simResult.risk_factors.map((rf, idx) => (
                    <div
                      key={idx}
                      className="bg-[#F5F7FA] p-3 rounded-xl border border-[#DCE7F3] flex items-start justify-between gap-3 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-[#14243A]">{rf.factor}</span>
                        </div>
                        <p className="text-[11px] text-[#233E5D] leading-relaxed">
                          {rf.detail}
                        </p>
                      </div>
                      <span className={`font-mono text-[11px] font-semibold px-2.5 py-0.5 rounded-full shrink-0 border ${
                        rf.impact.includes('+') || rf.impact.includes('Risk')
                          ? 'bg-[#DCE7F3]/60 border-[#527DA5]/35 text-[#14243A]'
                          : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      }`}>
                        {rf.impact}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-[#233E5D]/70 bg-[#F5F7FA] p-3 rounded-lg border border-[#DCE7F3]">
                  No abnormal risk factors detected.
                </div>
              )}
            </div>

            {/* Actionable Merge Guidance */}
            <div className="pt-3 border-t border-[#DCE7F3] space-y-2">
              <span className="text-[11px] uppercase font-bold tracking-wider text-[#233E5D] block">
                Actionable Merge Guidance
              </span>

              <div className="bg-[#F5F7FA] p-3.5 rounded-xl border border-[#DCE7F3] space-y-2 text-xs">
                {isLowRisk ? (
                  <>
                    <div className="flex items-center gap-2 text-emerald-700 font-medium">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>Patch adheres to semantic versioning; zero breaking API signatures detected.</span>
                    </div>
                    <div className="flex items-center gap-2 text-[#233E5D]">
                      <ShieldCheck className="w-3.5 h-3.5 text-[#527DA5] shrink-0" />
                      <span>Safe to submit and squash-merge automatically through GitHub PR.</span>
                    </div>
                    <div className="flex items-center gap-2 text-[#233E5D]/80">
                      <Terminal className="w-3.5 h-3.5 text-[#527DA5] shrink-0" />
                      <span>Existing test harness (pytest / npm test) expected to pass cleanly.</span>
                    </div>
                  </>
                ) : isModerateRisk ? (
                  <>
                    <div className="flex items-center gap-2 text-amber-800 font-medium">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span>Moderate code delta: lockfile regeneration recommended after applying patch.</span>
                    </div>
                    <div className="flex items-center gap-2 text-[#233E5D]">
                      <GitPullRequest className="w-3.5 h-3.5 text-[#527DA5] shrink-0" />
                      <span>Submit as draft pull request to verify CI build matrix before merging.</span>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="flex items-center gap-2 text-red-700 font-medium">
                      <XCircle className="w-3.5 h-3.5 shrink-0" />
                      <span>High probability of CI failure: major version bump introduces breaking changes.</span>
                    </div>
                    <div className="flex items-center gap-2 text-[#233E5D]">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0" />
                      <span>Audit deprecated function calls in project codebase before committing upgrade.</span>
                    </div>
                    <div className="flex items-center gap-2 text-[#233E5D]/80">
                      <Terminal className="w-3.5 h-3.5 text-[#527DA5] shrink-0" />
                      <span>Run isolated sandbox verification with test suite prior to branch merge.</span>
                    </div>
                  </>
                )}
              </div>
            </div>

          </div>
        </div>

      </div>
    </div>
  );
}
