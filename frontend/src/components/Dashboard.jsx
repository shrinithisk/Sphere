import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { 
  ShieldAlert, LogOut, Terminal, UploadCloud, Globe, RefreshCw, 
  CheckCircle2, XCircle, Info, ExternalLink, Calendar, ChevronRight, ChevronDown,
  MessageSquare, GitBranch, Trash2, FileText, Layers, Lock, Sparkles, Flame,
  Download, GitCompare, History, AlertTriangle, Cpu, Search, BookOpen, Shield, Wrench,
  Plus, X, LayoutGrid, ScanSearch, Share2, BrainCircuit, Workflow, Settings
} from 'lucide-react';
import SphereLogo from './SphereLogo';
import YAMLDiff from './YAMLDiff';
import AIAssistantTab from './AIAssistantTab';
import MarkdownRenderer from './MarkdownRenderer';
import PlanStepper from './PlanStepper';
import VerificationModal from './VerificationModal';
import MLStudio from './MLStudio';
import AttackSurfaceGraph from './AttackSurfaceGraph';
import { API_BASE_URL } from '../config';

const capitalizeSentences = (text) => {
  if (!text) return '';
  return text.replace(/(^\s*|[.!?]\s+)([a-z])/g, (match, prefix, char) => {
    return prefix + char.toUpperCase();
  });
};

const GitHubBranchStatus = ({ repoUrl, branchName, githubToken }) => {
  const [status, setStatus] = React.useState('loading'); // loading, success, failure, pending, none
  
  React.useEffect(() => {
    if (!githubToken || !repoUrl || !branchName) {
      setStatus('none');
      return;
    }
    
    let isMounted = true;
    const fetchStatus = async () => {
      try {
        const urlClean = repoUrl.replace(/\/$/, '');
        const parts = urlClean.split("github.com/")[1]?.split("/");
        if (!parts || parts.length < 2) return;
        const owner = parts[0];
        const repo = parts[1].replace(".git", "");
        
        const res = await axios.get(
          `https://api.github.com/repos/${owner}/${repo}/commits/${branchName}/check-runs`,
          {
            headers: {
              Authorization: `token ${githubToken}`,
              Accept: 'application/vnd.github.v3+json'
            }
          }
        );
        
        if (!isMounted) return;
        
        const runs = res.data.check_runs || [];
        if (runs.length === 0) {
          setStatus('none');
          return;
        }
        
        if (runs.some(r => r.conclusion === 'failure' || r.conclusion === 'action_required')) {
          setStatus('failure');
        } else if (runs.some(r => r.status !== 'completed')) {
          setStatus('pending');
        } else if (runs.every(r => r.conclusion === 'success' || r.conclusion === 'skipped')) {
          setStatus('success');
        } else {
          setStatus('pending');
        }
      } catch (err) {
        if (isMounted) setStatus('none');
      }
    };
    
    fetchStatus();
    const interval = setInterval(fetchStatus, 15000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [repoUrl, branchName, githubToken]);

  if (status === 'loading') {
    return (
      <span className="inline-flex items-center gap-1 text-[10px] text-slate-500 font-mono">
        <span className="w-1.5 h-1.5 bg-slate-400 rounded-full animate-ping" />
        Checking CI...
      </span>
    );
  }
  
  if (status === 'success') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-mono text-[10px] font-semibold">
        ✓ Build Passing
      </span>
    );
  }
  
  if (status === 'failure') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-red-50 border border-red-200 text-red-700 font-mono text-[10px] font-semibold">
        ✗ Build Failing
      </span>
    );
  }
  
  if (status === 'pending') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-700 font-mono text-[10px] font-semibold">
        ⚡ CI Running
      </span>
    );
  }
  
  return null;
};

export default function Dashboard({ username, onLogout, theme, setTheme }) {
  const [repoUrl, setRepoUrl] = useState('');
  const [zipFile, setZipFile] = useState(null);
  const [history, setHistory] = useState([]);
  const [scannerStatus, setScannerStatus] = useState({});
  const [activeScan, setActiveScan] = useState(null);
  const [loading, setLoading] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [progressPercent, setProgressPercent] = useState(10);
  const [statusMsg, setStatusMsg] = useState('');
  const [severityFilter, setSeverityFilter] = useState('All');
  const [auditSearch, setAuditSearch] = useState('');
  const [auditViewFilter, setAuditViewFilter] = useState('all'); // all, autofix, fixed, ignored
  const [scanInputMode, setScanInputMode] = useState('url'); // url, zip
  const [depSearch, setDepSearch] = useState('');
  const [depFilter, setDepFilter] = useState('all');
  const [error, setError] = useState('');
  const [prPolicy, setPrPolicy] = useState(localStorage.getItem('pr_policy') || 'all');
  const [activeTab, setActiveTab] = useState('dashboard'); // dashboard, workflows, ai-assistant
  const [expandedFindings, setExpandedFindings] = useState({});
  const [applyingFix, setApplyingFix] = useState(null);
  const [githubToken, setGithubToken] = useState(''); // Stored strictly in React memory; never in localStorage/sessionStorage
  const [verificationData, setVerificationData] = useState(null);
  const [isVerificationModalOpen, setIsVerificationModalOpen] = useState(false);
  const [isRefreshingCI, setIsRefreshingCI] = useState(false);
  const [selectedFixIds, setSelectedFixIds] = useState([]);
  const [backendHealthy, setBackendHealthy] = useState(true);
  const [mergingPr, setMergingPr] = useState(null);
  const [syncingPr, setSyncingPr] = useState(null);
  const [prMergeStatus, setPrMergeStatus] = useState({});
  const [isNewScanModalOpen, setIsNewScanModalOpen] = useState(false);
  const [topPopover, setTopPopover] = useState(null); // null | 'pat' | 'cli'
  const [assessmentSubTab, setAssessmentSubTab] = useState('workflows'); // 'workflows' | 'dependencies'

  // Module P2: Export handlers
  const handleDownloadExport = async (format) => {
    if (!activeScan) return;
    try {
      const resp = await axios.get(`${API_BASE_URL}/api/scans/${activeScan.id}/export/${format}`, {
        headers,
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `sphere-scan-${activeScan.id}.${format}`);
      document.body.appendChild(link);
      link.click();
      link.parentNode.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error(`Export ${format} failed:`, err);
    }
  };

  // Module P2: False positive / accepted risk state & handlers
  const [ignoreModalFinding, setIgnoreModalFinding] = useState(null);
  const [ignoreReason, setIgnoreReason] = useState('');
  const [ignoreStatus, setIgnoreStatus] = useState('accepted_risk');
  const [isIgnoreSubmitting, setIsIgnoreSubmitting] = useState(false);

  const handleOpenIgnoreModal = (finding) => {
    setIgnoreModalFinding(finding);
    setIgnoreReason('');
    setIgnoreStatus('accepted_risk');
  };

  const handleSubmitIgnore = async (e) => {
    e?.preventDefault();
    if (!ignoreModalFinding || !activeScan) return;
    const fp = ignoreModalFinding.fingerprint || ignoreModalFinding.id;
    setIsIgnoreSubmitting(true);
    try {
      await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/findings/${encodeURIComponent(fp)}/ignore`,
        { reason: ignoreReason || 'Accepted risk documented by user', status: ignoreStatus },
        { headers }
      );
      setIgnoreModalFinding(null);
      await fetchScanDetail(activeScan.id);
      await fetchHistory(false);
    } catch (err) {
      console.error('Failed to ignore finding:', err);
    } finally {
      setIsIgnoreSubmitting(false);
    }
  };

  const handleUnignoreFinding = async (fp) => {
    if (!activeScan) return;
    try {
      await axios.delete(
        `${API_BASE_URL}/api/scans/${activeScan.id}/findings/${encodeURIComponent(fp)}/ignore`,
        { headers }
      );
      await fetchScanDetail(activeScan.id);
      await fetchHistory(false);
    } catch (err) {
      console.error('Failed to unignore finding:', err);
    }
  };

  // Module P2: Scan Diff state and handlers
  const [isDiffModalOpen, setIsDiffModalOpen] = useState(false);
  const [diffBaseScanId, setDiffBaseScanId] = useState('');
  const [diffTargetScanId, setDiffTargetScanId] = useState('');
  const [diffResult, setDiffResult] = useState(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState('');

  const handleOpenDiffModal = () => {
    if (history.length >= 2) {
      const currIdx = history.findIndex(s => s.id === activeScan?.id);
      if (currIdx !== -1 && currIdx < history.length - 1) {
        setDiffBaseScanId(history[currIdx + 1].id);
        setDiffTargetScanId(history[currIdx].id);
      } else {
        setDiffBaseScanId(history[1].id);
        setDiffTargetScanId(history[0].id);
      }
    } else if (history.length === 1) {
      setDiffBaseScanId(history[0].id);
      setDiffTargetScanId(history[0].id);
    }
    setDiffResult(null);
    setDiffError('');
    setIsDiffModalOpen(true);
  };

  const handleFetchDiff = async () => {
    if (!diffBaseScanId || !diffTargetScanId) return;
    setDiffLoading(true);
    setDiffError('');
    try {
      const resp = await axios.get(
        `${API_BASE_URL}/api/scans/diff?base_id=${diffBaseScanId}&target_id=${diffTargetScanId}`,
        { headers }
      );
      setDiffResult(resp.data);
    } catch (err) {
      setDiffError(err.response?.data?.detail || 'Failed to compare scans');
    } finally {
      setDiffLoading(false);
    }
  };

  const checkBackendHealth = async () => {
    try {
      const res = await axios.get(`${API_BASE_URL}/health`, { timeout: 4000 });
      if (res.status === 200) {
        setBackendHealthy(true);
      } else {
        setBackendHealthy(false);
      }
    } catch (err) {
      setBackendHealthy(false);
    }
  };

  useEffect(() => {
    checkBackendHealth();
    const timer = setInterval(checkBackendHealth, 30000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (verificationData?.applied_fixes) {
      setSelectedFixIds(prev => {
        const available = verificationData.applied_fixes.map(f => f.id);
        if (!prev || prev.length === 0) return available;
        const valid = prev.filter(id => available.includes(id));
        return valid.length > 0 ? valid : available;
      });
    }
  }, [verificationData?.applied_fixes]);

  const handleToggleSelectFix = (fixId) => {
    setSelectedFixIds(prev =>
      prev.includes(fixId) ? prev.filter(id => id !== fixId) : [...prev, fixId]
    );
  };

  const handleSelectAllFixes = (select) => {
    if (!verificationData?.applied_fixes) return;
    if (select) {
      setSelectedFixIds(verificationData.applied_fixes.map(f => f.id));
    } else {
      setSelectedFixIds([]);
    }
  };

  useEffect(() => {
    localStorage.setItem('pr_policy', prPolicy);
  }, [prPolicy]);

  useEffect(() => {
    setExpandedFindings({});
  }, [activeScan]);

  const toggleExpandFinding = (idx) => {
    setExpandedFindings(prev => ({ ...prev, [idx]: !prev[idx] }));
  };

  const token = localStorage.getItem('token');
  const headers = { Authorization: `Bearer ${token}` };

  useEffect(() => {
    const interceptor = axios.interceptors.response.use(
      response => response,
      error => {
        if (error.response?.status === 401) {
          onLogout();
        }
        return Promise.reject(error);
      }
    );
    return () => {
      axios.interceptors.response.eject(interceptor);
    };
  }, [onLogout]);

  useEffect(() => {
    fetchHistory();
    fetchScannerStatus();
  }, []);

  const fetchHistory = async (autoSelect = false) => {
    setLoadingHistory(true);
    try {
      const response = await axios.get(`${API_BASE_URL}/api/scans/history`, { headers });
      setHistory(response.data);
      if (response.data.length > 0 && (autoSelect || !activeScan)) {
        // Load latest scan automatically
        fetchScanDetail(response.data[0].id);
      }
    } catch (err) {
      console.error("Failed to fetch history:", err);
    } finally {
      setLoadingHistory(false);
    }
  };

  const fetchScannerStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE_URL}/api/scanners/status`, { headers });
      setScannerStatus(response.data);
    } catch (err) {
      console.error("Failed to fetch scanner status:", err);
    }
  };

  const fetchScanDetail = async (scanId) => {
    setLoading(true);
    setError('');
    try {
      const response = await axios.get(`${API_BASE_URL}/api/scans/${scanId}`, { headers });
      setActiveScan({ ...response.data, id: scanId });
      fetchVerificationStatus(scanId);
    } catch (err) {
      setError("Failed to load report details.");
    } finally {
      setLoading(false);
    }
  };

  const fetchVerificationStatus = async (scanId) => {
    const targetId = scanId || activeScan?.id;
    if (!targetId) return;
    try {
      const resp = await axios.get(`${API_BASE_URL}/api/scans/${targetId}/verify/status`, { headers });
      setVerificationData(resp.data);
    } catch (err) {
      console.error("Failed to fetch verification status:", err);
    }
  };

  const handleDownloadPatch = async () => {
    if (!activeScan?.id) return;
    try {
      const resp = await axios.get(`${API_BASE_URL}/api/scans/${activeScan.id}/patch`, {
        headers,
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `sphere-scan-${activeScan.id}.patch`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || "Failed to download patch";
      alert(typeof msg === 'object' ? JSON.stringify(msg) : String(msg));
    }
  };

  useEffect(() => {
    if (activeScan?.id) {
      fetchVerificationStatus(activeScan.id);
    } else {
      setVerificationData(null);
    }
  }, [activeScan?.id]);

  useEffect(() => {
    if (!activeScan?.id || verificationData?.status !== 'RUNNING') return;
    const interval = setInterval(() => {
      fetchVerificationStatus(activeScan.id);
    }, 2500);
    return () => clearInterval(interval);
  }, [activeScan?.id, verificationData?.status]);

  // Requirement M4: Polling /prs/refresh-ci every ~30 seconds for up to ~15 minutes
  useEffect(() => {
    if (!activeScan?.id || !verificationData?.published_prs || verificationData.published_prs.length === 0) {
      return;
    }

    const hasUnfinishedPRs = verificationData.published_prs.some(pr => {
      const ci = pr.ci_status;
      if (!ci) return true;
      if (ci.status === 'in_progress' || ci.status === 'queued' || ci.status === 'pending') return true;
      return false;
    });

    if (!hasUnfinishedPRs) return;

    let pollCount = 0;
    const maxPolls = 30; // 30 * 30s = 15 minutes

    const pollCI = async () => {
      if (pollCount >= maxPolls) return;
      pollCount++;
      try {
        const resp = await axios.post(
          `${API_BASE_URL}/api/scans/${activeScan.id}/prs/refresh-ci`,
          {},
          {
            headers: {
              ...headers,
              'X-GitHub-Token': githubToken ? githubToken.trim() : '',
            }
          }
        );
        if (resp.data.published_prs) {
          setVerificationData(prev => ({
            ...prev,
            published_prs: resp.data.published_prs,
          }));
        }
      } catch (err) {
        console.error("Auto-polling CI status failed:", err);
      }
    };

    const ciInterval = setInterval(pollCI, 30000);
    return () => clearInterval(ciInterval);
  }, [activeScan?.id, verificationData?.published_prs, githubToken]);

  const handleManualRefreshCI = async () => {
    if (!activeScan?.id) return;
    setIsRefreshingCI(true);
    try {
      const resp = await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/prs/refresh-ci`,
        {},
        {
          headers: {
            ...headers,
            'X-GitHub-Token': githubToken ? githubToken.trim() : '',
          }
        }
      );
      if (resp.data.published_prs) {
        setVerificationData(prev => ({
          ...prev,
          published_prs: resp.data.published_prs,
        }));
      }
    } catch (err) {
      console.error("Manual refresh CI failed:", err);
      alert("Failed to refresh CI: " + (err.response?.data?.detail || err.message));
    } finally {
      setIsRefreshingCI(false);
    }
  };

  const handleUrlScan = async (e) => {
    e.preventDefault();
    if (!repoUrl.trim()) return;
    setIsNewScanModalOpen(false);
    setTopPopover(null);
    setLoading(true);
    setError('');
    setStatusMsg('Cloning repository and initializing state graph...');
    setProgressPercent(10);
    
    const statusInterval = setInterval(async () => {
      try {
        const resp = await axios.get(`${API_BASE_URL}/api/scans/active-status`);
        if (resp.data.status && resp.data.status !== 'Idle') {
          setStatusMsg(resp.data.status);
        }
        if (resp.data.percentage) {
          setProgressPercent(resp.data.percentage);
        }
      } catch (err) {
        // ignore errors
      }
    }, 1000);

    try {
      await axios.post(`${API_BASE_URL}/api/scan/url`, 
        { repo_url: repoUrl.trim() }, 
        { headers }
      );
      setRepoUrl('');
      await fetchHistory(true);
    } catch (err) {
      const errMsg = err.response?.data?.detail || err.response?.data?.message || err.response?.data || err.message || "Scanning failed. Ensure the URL is public and valid.";
      setError(typeof errMsg === 'object' ? JSON.stringify(errMsg) : String(errMsg));
    } finally {
      clearInterval(statusInterval);
      setLoading(false);
      setStatusMsg('');
    }
  };

  const handleZipScan = async (e) => {
    e.preventDefault();
    if (!zipFile) return;

    if (!zipFile.name.toLowerCase().endsWith('.zip')) {
      setError("Please select a valid .zip archive (e.g., project.zip). Folders must be compressed into a ZIP before uploading.");
      return;
    }

    setIsNewScanModalOpen(false);
    setTopPopover(null);
    setLoading(true);
    setError('');
    setStatusMsg('Extracting ZIP package and executing local linters...');
    setProgressPercent(10);
    const formData = new FormData();
    formData.append('file', zipFile);

    const statusInterval = setInterval(async () => {
      try {
        const resp = await axios.get(`${API_BASE_URL}/api/scans/active-status`);
        if (resp.data.status && resp.data.status !== 'Idle') {
          setStatusMsg(resp.data.status);
        }
        if (resp.data.percentage) {
          setProgressPercent(resp.data.percentage);
        }
      } catch (err) {
        // ignore errors
      }
    }, 1000);

    try {
      await axios.post(`${API_BASE_URL}/api/scan/zip`, formData, {
        headers: {
          ...headers
        }
      });
      setZipFile(null);
      e.target.reset();
      await fetchHistory(true);
    } catch (err) {
      const errMsg = err.response?.data?.detail || err.response?.data?.message || err.message || "Scanning ZIP failed. Ensure it is a valid directory structure.";
      if (errMsg === 'Network Error') {
        setError("Network Error: Could not connect to backend. If the service is waking up, please wait 10 seconds and try again.");
      } else {
        setError(typeof errMsg === 'object' ? JSON.stringify(errMsg) : String(errMsg));
      }
    } finally {
      clearInterval(statusInterval);
      setLoading(false);
      setStatusMsg('');
    }
  };

  const handleDeleteScan = async (scanId) => {
    if (!window.confirm("Are you sure you want to delete this scan run?")) return;
    try {
      await axios.delete(`${API_BASE_URL}/api/scans/${scanId}`, { headers });
      if (activeScan && activeScan.id === scanId) {
        setActiveScan(null);
      }
      fetchHistory(false);
    } catch (err) {
      console.error("Failed to delete scan:", err);
      alert("Failed to delete scan");
    }
  };

  const handleClearAllScans = async () => {
    if (!window.confirm("Are you sure you want to clear all scan history and temp files? This cannot be undone.")) return;
    try {
      await axios.delete(`${API_BASE_URL}/api/scans/clear-all`, { headers });
      setHistory([]);
      setActiveScan(null);
    } catch (err) {
      console.error("Failed to clear all scans:", err);
      alert("Failed to clear all scans: " + (err.response?.data?.detail || err.message));
    }
  };

  const [editedPatches, setEditedPatches] = useState({});
  const [editingPatchIdx, setEditingPatchIdx] = useState(null);
  const [webScanUrl, setWebScanUrl] = useState('');
  const [webScanAuth, setWebScanAuth] = useState(false);
  const [webScanning, setWebScanning] = useState(false);
  const [webScanResult, setWebScanResult] = useState(null);
  const [webScanError, setWebScanError] = useState('');
  const [attackSurfaceData, setAttackSurfaceData] = useState(null);
  const [attackSurfaceLoading, setAttackSurfaceLoading] = useState(false);
  const [selectedReportMode, setSelectedReportMode] = useState('repo'); // 'repo' | 'web'
  const [githubAppConfigured, setGithubAppConfigured] = useState(false);
  const [workflowPrBanner, setWorkflowPrBanner] = useState(null);

  useEffect(() => {
    axios.get(`${API_BASE_URL}/api/github-app/status`, { headers })
      .then((res) => setGithubAppConfigured(Boolean(res.data?.configured)))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (activeTab !== 'attack-surface' || !activeScan?.id) return;
    let cancelled = false;
    setAttackSurfaceLoading(true);
    axios
      .get(`${API_BASE_URL}/api/scans/${activeScan.id}/attack-surface`, { headers })
      .then((res) => {
        if (!cancelled) setAttackSurfaceData(res.data);
      })
      .catch(() => {
        if (!cancelled) setAttackSurfaceData(null);
      })
      .finally(() => {
        if (!cancelled) setAttackSurfaceLoading(false);
      });
    return () => { cancelled = true; };
  }, [activeTab, activeScan?.id]);

  const runWebAssessment = async (e) => {
    e.preventDefault();
    if (!webScanUrl.trim()) return;
    if (!webScanAuth) {
      setWebScanError('Please confirm you are authorized to assess this target.');
      return;
    }
    setWebScanning(true);
    setWebScanError('');
    try {
      const resp = await axios.post(
        `${API_BASE_URL}/api/web-scan`,
        { url: webScanUrl.trim(), authorized: true },
        { headers }
      );
      setWebScanResult(resp.data);
    } catch (err) {
      setWebScanError(err.response?.data?.detail || err.message || 'Web assessment failed.');
    } finally {
      setWebScanning(false);
    }
  };

  const applySecurityFix = async (originalIndex) => {
    if (!activeScan) return;
    if (!githubAppConfigured && (!githubToken || !githubToken.trim())) {
      alert("Please provide your GitHub Personal Access Token in the top bar or Settings first to commit codebase fixes!");
      return;
    }
    setApplyingFix(originalIndex);
    try {
      const customPatch = editedPatches[originalIndex];
      const response = await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/apply-fix`,
        { 
          finding_index: originalIndex,
          ...(customPatch !== undefined && customPatch.trim() ? { custom_patched_block: customPatch } : {})
        },
        { 
          headers: {
            ...headers,
            'X-GitHub-Token': githubToken ? githubToken.trim() : ''
          }
        }
      );
      // Merge the database scan ID and info back into the returned LangGraph state object
      const updatedScan = {
        ...activeScan,
        ...response.data,
        health_scores: response.data.health_scores
      };
      setActiveScan(updatedScan);
      
      // Update history list with new score
      setHistory(prev => prev.map(s => 
        s.id === activeScan.id 
          ? { ...s, score: response.data.health_scores.repo_score } 
          : s
      ));
    } catch (err) {
      console.error("Failed to apply security fix:", err);
      const detailMsg = err.response?.data?.detail || err.message || "";
      if (err.response?.status === 401) {
        alert(detailMsg || "GitHub rejected your Personal Access Token (401 Unauthorized). Please generate a fresh PAT on GitHub and update it.");
      } else if (err.response?.status === 403 || detailMsg.toLowerCase().includes("token access required")) {
        alert("Token Access Required: Your Personal Access Token requires 'Contents (Read and write)' and 'Pull Requests (Read and write)' permissions on GitHub to auto-create feature branches and Pull Requests.");
      } else {
        alert("Error applying fix: " + detailMsg);
      }
    } finally {
      setApplyingFix(null);
    }
  };

  const handleMergePr = async (prNumber) => {
    if (!activeScan || !prNumber) return;
    if (!githubToken || !githubToken.trim()) {
      alert("Please provide your GitHub Personal Access Token in the sidebar to merge Pull Requests!");
      return;
    }
    setMergingPr(prNumber);
    try {
      const resp = await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/prs/${prNumber}/merge`,
        {},
        {
          headers: {
            ...headers,
            'X-GitHub-Token': githubToken ? githubToken.trim() : ''
          }
        }
      );
      setPrMergeStatus(prev => ({
        ...prev,
        [prNumber]: { merged: true, message: resp.data.message }
      }));
      setActiveScan(prev => {
        if (!prev) return prev;
        const newFindings = (prev.findings || []).map(f => {
          if (f.pr_number === prNumber) {
            return { ...f, pr_merged: true };
          }
          return f;
        });
        return { ...prev, findings: newFindings };
      });
      alert(`PR #${prNumber} merged into base branch successfully!`);
    } catch (err) {
      console.error("Failed to merge PR:", err);
      const detail = err.response?.data?.detail || err.message;
      setPrMergeStatus(prev => ({
        ...prev,
        [prNumber]: { merged: false, error: detail }
      }));
      alert(`Could not merge PR #${prNumber}: ${detail}`);
    } finally {
      setMergingPr(null);
    }
  };

  const handleSyncPrBranch = async (prNumber) => {
    if (!activeScan || !prNumber) return;
    if (!githubToken || !githubToken.trim()) {
      alert("Please provide your GitHub Personal Access Token to sync PR branch!");
      return;
    }
    setSyncingPr(prNumber);
    try {
      await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/prs/${prNumber}/sync-branch`,
        {},
        {
          headers: {
            ...headers,
            'X-GitHub-Token': githubToken ? githubToken.trim() : ''
          }
        }
      );
      alert(`PR #${prNumber} branch successfully synchronized with base branch! You can now merge cleanly.`);
      setPrMergeStatus(prev => ({
        ...prev,
        [prNumber]: { merged: false, error: null }
      }));
    } catch (err) {
      console.error("Failed to sync branch:", err);
      alert("Failed to sync branch: " + (err.response?.data?.detail || err.message));
    } finally {
      setSyncingPr(null);
    }
  };

  // Derived KPI metrics & filters
  const allFindings = activeScan?.findings || [];
  const openFindings = allFindings.filter(f => !f.fixed && !f.is_ignored);
  const fixedCount = allFindings.filter(f => f.fixed).length;
  const ignoredCount = allFindings.filter(f => f.is_ignored).length;
  const autoFixableCount = openFindings.filter(f => f.auto_fixable || f.fix_suggestion || f.suggested_fix).length;

  const critCount = openFindings.filter(f => f.severity === 'Critical').length;
  const highCount = openFindings.filter(f => f.severity === 'High').length;
  const medCount = openFindings.filter(f => f.severity === 'Medium').length;
  const lowCount = openFindings.filter(f => f.severity === 'Low').length;
  const openTotal = openFindings.length || 1;

  const vulnDepsCount = (activeScan?.dependencies || []).filter(d => d.is_vulnerable).length;
  const activeToolsList = Object.entries(scannerStatus);
  const activeToolsCount = activeToolsList.filter(([, active]) => active).length;

  const filteredFindings = allFindings.filter(f => {
    if (severityFilter !== 'All' && f.severity !== severityFilter) return false;
    if (auditViewFilter === 'autofix' && !(f.auto_fixable && !f.fixed && !f.is_ignored)) return false;
    if (auditViewFilter === 'fixed' && !f.fixed) return false;
    if (auditViewFilter === 'ignored' && !f.is_ignored) return false;
    if (auditSearch.trim()) {
      const q = auditSearch.toLowerCase();
      const hay = `${f.type || ''} ${f.file || ''} ${f.cve || ''} ${f.tool || ''} ${f.description || ''} ${f.rule_id || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const getFileTypeBadge = (finding) => {
    const file = (finding.file || '').toLowerCase();
    const tool = (finding.tool || '').toLowerCase();
    if (tool === 'gitleaks') return { label: 'KEY', cls: 'bg-rose-50 text-rose-700 border-rose-200' };
    if (tool === 'hadolint' || file.includes('dockerfile')) return { label: 'DOC', cls: 'bg-sky-50 text-sky-700 border-sky-200' };
    if (tool === 'actionlint' || file.endsWith('.yml') || file.endsWith('.yaml')) return { label: 'YML', cls: 'bg-[#DCE7F3]/70 text-[#233E5D] border-[#527DA5]/30' };
    if (file.endsWith('.js') || file.endsWith('.ts') || file.includes('package.json')) return { label: 'JS', cls: 'bg-amber-50 text-amber-700 border-amber-200' };
    if (file.endsWith('.py') || file.includes('requirements.txt')) return { label: 'PY', cls: 'bg-[#DCE7F3] text-[#14243A] border-[#527DA5]/40' };
    return { label: 'AST', cls: 'bg-[#F5F7FA] text-[#233E5D] border-[#DCE7F3]' };
  };

  const renderSeverityPill = (severity) => {
    if (severity === 'Critical') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-red-50 text-red-700 border border-red-200">
          <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
          Critical
        </span>
      );
    }
    if (severity === 'High') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-50 text-amber-700 border border-amber-200">
          <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
          High
        </span>
      );
    }
    if (severity === 'Medium') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-sky-50 text-sky-700 border border-sky-200">
          <span className="w-1.5 h-1.5 rounded-full bg-sky-500" />
          Medium
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
        Low
      </span>
    );
  };

  const sectionTitles = {
    workspace: 'WORKSPACE',
    intel: 'SECURITY INTELLIGENCE',
    remediation: 'REMEDIATION & REPORTING',
  };

  const navItems = [
    { id: 'dashboard', label: 'Overview', icon: LayoutGrid, section: 'workspace' },
    { id: 'ml-studio', label: 'ML Model', icon: BrainCircuit, section: 'workspace' },
    { id: 'workflows', label: 'Suggest Workflow', icon: GitBranch, section: 'workspace' },
    { id: 'remediation', label: 'Remediation', icon: Wrench, section: 'intel' },
    { id: 'attack-surface', label: 'Attack Surface', icon: Share2, section: 'intel' },
    { id: 'web-apps', label: 'Web Applications', icon: Globe, section: 'intel' },
    { id: 'ai-assistant', label: 'Agent Activity', icon: Workflow, section: 'intel' },
    { id: 'reports', label: 'Security Reports', icon: FileText, section: 'remediation' },
  ];

  const isGlobalTab = ['web-apps', 'ml-studio', 'ai-assistant', 'settings'].includes(activeTab);

  return (
    <div className="min-h-screen bg-[#F5F7FA] text-[#14243A] flex flex-col lg:flex-row">
      {/* Click-away backdrop for topbar popovers */}
      {topPopover && (
        <div
          className="fixed inset-0 z-20"
          onClick={() => setTopPopover(null)}
        />
      )}

      {/* LEFT SPHERE AI NAVY SIDEBAR (Exact Reference Structure) */}
      <aside className="w-full lg:w-[272px] shrink-0 bg-[#14243A] text-[#F5F7FA] border-r border-[#233E5D] flex flex-col lg:sticky lg:top-0 lg:h-screen no-print">
        {/* Brand Header */}
        <div className="px-5 py-5 flex items-center gap-3.5 border-b border-[#233E5D] shrink-0">
          <SphereLogo
            sizeClass="w-10 h-10"
            iconClass="w-6 h-6"
            bgClass="bg-[#27466d] border border-[#527DA5]/35 text-white"
          />
          <div className="min-w-0">
            <span className="font-bold text-lg tracking-tight text-white block leading-tight">Sphere AI</span>
            <span className="text-[10.5px] font-semibold uppercase tracking-widest text-[#DCE7F3]/55 block mt-0.5 truncate">
              Security Intelligence
            </span>
          </div>
        </div>

        {/* Primary Navigation (Evenly Distributed Sections) */}
        <nav className="px-4 py-6 flex-1 min-h-0 overflow-y-auto flex flex-col justify-between gap-5">
          {['workspace', 'intel', 'remediation'].map((sectionKey) => (
            <div key={sectionKey} className="space-y-1">
              <div className="px-3.5 pb-1.5 text-[11px] font-bold uppercase tracking-wider text-[#DCE7F3]/50">
                {sectionTitles[sectionKey]}
              </div>
              {navItems
                .filter((item) => item.section === sectionKey)
                .map((item) => {
                  const Icon = item.icon;
                  const isActive = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => setActiveTab(item.id)}
                      className={`w-full px-3.5 py-2.5 rounded-xl text-[15px] font-medium flex items-center gap-3.5 transition-all cursor-pointer ${
                        isActive
                          ? 'bg-[#233E5D] text-white font-semibold shadow-sm'
                          : 'text-[#DCE7F3]/80 hover:text-white hover:bg-[#233E5D]/55'
                      }`}
                    >
                      <Icon className={`w-[18px] h-[18px] shrink-0 ${isActive ? 'text-white' : 'text-[#DCE7F3]/65'}`} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
            </div>
          ))}
        </nav>

        {/* Bottom Settings Pin */}
        <div className="px-4 py-4 mt-auto border-t border-[#233E5D]/80 shrink-0">
          <button
            onClick={() => setActiveTab('settings')}
            className={`w-full px-3.5 py-2.5 rounded-xl text-[15px] font-medium flex items-center gap-3.5 transition-all cursor-pointer ${
              activeTab === 'settings'
                ? 'bg-[#233E5D] text-white font-semibold shadow-sm'
                : 'text-[#DCE7F3]/80 hover:text-white hover:bg-[#233E5D]/55'
            }`}
          >
            <Settings className={`w-[18px] h-[18px] shrink-0 ${activeTab === 'settings' ? 'text-white' : 'text-[#DCE7F3]/65'}`} />
            <span className="truncate">Settings</span>
          </button>
        </div>
      </aside>

      {/* RIGHT LIGHT CANVAS */}
      <div className="flex-1 min-w-0 flex flex-col bg-[#F5F7FA]">
        {/* Top White Utility Header */}
        <header className="bg-white border-b border-[#DCE7F3] px-6 py-3 sticky top-0 z-30 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-2.5 min-w-0">
            {history.length > 0 ? (
              <div className="flex items-center gap-1.5">
                <div className="px-3 py-1.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-lg text-xs font-semibold text-[#14243A] flex items-center gap-2 max-w-[260px]">
                  <span className="w-2 h-2 rounded-full bg-emerald-500 shrink-0" />
                  <select
                    value={activeScan?.id || ''}
                    onChange={(e) => e.target.value && fetchScanDetail(Number(e.target.value))}
                    className="bg-transparent text-xs font-semibold text-[#14243A] focus:outline-none cursor-pointer truncate max-w-[200px]"
                    title="Switch active repository scan"
                  >
                    {history.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.repo_name} ({s.score ?? 100}/100)
                      </option>
                    ))}
                  </select>
                </div>
                {activeScan?.id && (
                  <button
                    onClick={() => handleDeleteScan(activeScan.id)}
                    className="p-1.5 bg-white hover:bg-red-50 border border-[#DCE7F3] hover:border-red-200 text-[#233E5D]/70 hover:text-red-600 rounded-lg transition-colors shrink-0 cursor-pointer"
                    title="Delete current scan"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ) : (
              <div className="px-3 py-1.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-lg text-xs font-semibold text-[#14243A] flex items-center gap-2 truncate max-w-[240px]">
                <span className="w-2 h-2 rounded-full bg-[#527DA5] shrink-0" />
                <span className="truncate">No Active Scan</span>
              </div>
            )}
            {activeScan?.created_at && (
              <span className="text-xs text-[#233E5D]/70 hidden xl:inline truncate">
                Scanned {new Date(activeScan.created_at).toLocaleString()}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Primary Topbar New Scan Action */}
            <button
              type="button"
              onClick={() => { setTopPopover(null); setIsNewScanModalOpen(true); }}
              className="px-3.5 py-1.5 bg-[#527DA5] hover:bg-[#233E5D] text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-colors shadow-sm cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Scan</span>
            </button>

            {/* Topbar GitHub PAT Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setTopPopover(topPopover === 'pat' ? null : 'pat')}
                className={`px-3 py-1.5 border text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer ${
                  githubToken
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-800 hover:bg-emerald-100/70'
                    : 'bg-white hover:bg-[#F5F7FA] border-[#DCE7F3] text-[#14243A]'
                }`}
                title="Configure GitHub Auto-Fix Personal Access Token"
              >
                <Lock className={`w-3.5 h-3.5 ${githubToken ? 'text-emerald-600' : 'text-[#527DA5]'}`} />
                <span className="hidden sm:inline">{githubToken ? 'PAT Active' : 'GitHub PAT'}</span>
              </button>

              {topPopover === 'pat' && (
                <div className="absolute right-0 mt-2 w-80 bg-white border border-[#DCE7F3] rounded-xl shadow-xl p-4 z-40 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-[#14243A] flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5 text-[#527DA5]" />
                      GitHub Auto-Fix PAT
                    </span>
                    <div className="flex items-center gap-2">
                      {githubToken && (
                        <button
                          type="button"
                          onClick={() => setGithubToken('')}
                          className="text-[11px] text-red-600 hover:text-red-700 font-semibold cursor-pointer"
                        >
                          Clear
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setTopPopover(null)}
                        className="text-[#233E5D]/60 hover:text-[#14243A]"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                  <input
                    type="password"
                    placeholder="ghp_xxxxxxxxxxxx"
                    className="w-full text-xs text-[#14243A] bg-[#F5F7FA] border border-[#DCE7F3] focus:border-[#527DA5] rounded-lg px-3 py-2 focus:outline-none placeholder-[#233E5D]/45 font-mono"
                    value={githubToken}
                    onChange={(e) => setGithubToken(e.target.value)}
                  />
                  <p className="text-[11px] text-[#233E5D]/75 leading-relaxed">
                    Stored in memory only for Pull Request creation. Needs <code className="px-1 py-0.5 rounded bg-[#F5F7FA] border border-[#DCE7F3] font-mono text-[#14243A]">Contents</code> &amp; <code className="px-1 py-0.5 rounded bg-[#F5F7FA] border border-[#DCE7F3] font-mono text-[#14243A]">Workflows</code> (Read/Write).
                  </p>
                </div>
              )}
            </div>

            {activeScan && (
              <button
                onClick={() => handleDownloadExport('pdf')}
                className="px-3 py-1.5 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] text-xs font-semibold text-[#14243A] rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                title="Export PDF Audit Report"
              >
                <Download className="w-3.5 h-3.5 text-emerald-600" />
                <span>PDF</span>
              </button>
            )}

            {/* Topbar Host CLI Tools Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setTopPopover(topPopover === 'cli' ? null : 'cli')}
                className="flex items-center gap-1.5 px-2.5 py-1.5 bg-[#F5F7FA] hover:bg-[#DCE7F3]/50 border border-[#DCE7F3] rounded-lg text-xs font-medium text-[#233E5D] transition-colors cursor-pointer"
                title="View local scanner CLI status"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-500" />
                <span>{activeToolsCount}/{activeToolsList.length || 8} CLI</span>
              </button>

              {topPopover === 'cli' && (
                <div className="absolute right-0 mt-2 w-72 bg-white border border-[#DCE7F3] rounded-xl shadow-xl p-4 z-40 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-[#14243A] flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-emerald-600" />
                      Host CLI Tools ({activeToolsCount}/{activeToolsList.length || 8})
                    </span>
                    <button
                      type="button"
                      onClick={() => setTopPopover(null)}
                      className="text-[#233E5D]/60 hover:text-[#14243A]"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {activeToolsList.map(([scanner, active]) => (
                      <div
                        key={scanner}
                        className="bg-[#F5F7FA] border border-[#DCE7F3] px-2.5 py-1.5 rounded-lg flex items-center justify-between text-xs"
                      >
                        <span className="capitalize text-[#14243A] font-medium truncate">{scanner}</span>
                        <span className={`w-2 h-2 rounded-full shrink-0 ${active ? 'bg-emerald-500' : 'bg-amber-500'}`} title={active ? 'Active' : 'Missing'} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="h-5 w-px bg-[#DCE7F3] mx-0.5" />

            <div className="flex items-center gap-2">
              <div className="w-7 h-7 rounded-full bg-[#14243A] text-white text-xs font-bold flex items-center justify-center uppercase">
                {(username || 'U')[0]}
              </div>
              <span className="text-xs font-semibold text-[#14243A] hidden sm:inline">{username}</span>
            </div>

            <button
              onClick={onLogout}
              className="px-2.5 py-1.5 text-xs font-semibold text-[#233E5D] hover:text-red-600 hover:bg-red-50 border border-[#DCE7F3] hover:border-red-200 rounded-lg flex items-center gap-1 transition-colors cursor-pointer"
              title="Sign out"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        </header>

        {/* Reconnecting Banner */}
        {!backendHealthy && (
          <div className="bg-amber-50 border-b border-amber-200 px-6 py-2.5 flex items-center justify-between text-amber-800 text-xs">
            <div className="flex items-center gap-2">
              <RefreshCw className="w-4 h-4 text-amber-600 shrink-0 animate-spin" />
              <span>
                <strong>Connecting to Sphere Server:</strong> Waiting for backend at{' '}
                <code className="bg-amber-100 px-1.5 py-0.5 rounded text-amber-900">{API_BASE_URL}</code>.
              </span>
            </div>
            <button
              onClick={checkBackendHealth}
              className="px-2.5 py-1 bg-amber-100 hover:bg-amber-200 text-amber-900 rounded text-xs font-semibold transition"
            >
              Retry
            </button>
          </div>
        )}

        {/* Main Content Area */}
        <main className="flex-1 max-w-[1440px] w-full mx-auto p-6 space-y-6">
          {/* Scan Loader State */}
          {loading && (
            <div className="bg-white border border-[#DCE7F3] rounded-xl p-8 flex flex-col items-center justify-center gap-4 shadow-sm">
              <RefreshCw className="w-8 h-8 text-[#527DA5] animate-spin" />
              <div className="text-center">
                <p className="text-sm font-bold text-[#14243A]">Scanning in progress</p>
                <p className="text-xs text-[#527DA5] font-mono mt-0.5">Progress: {progressPercent}%</p>
              </div>
              <div className="w-full max-w-md bg-[#F5F7FA] rounded-full h-2 overflow-hidden border border-[#DCE7F3]">
                <div
                  className="bg-[#527DA5] h-2 rounded-full transition-all duration-500 ease-out"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>
              <p className="text-xs text-[#233E5D]/75 text-center max-w-md">{statusMsg || "Triggering orchestrator pipeline..."}</p>
            </div>
          )}

          {error && (
            <div className="bg-red-50 border border-red-200 text-red-700 text-xs font-medium rounded-xl p-4 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* Active Scan Display */}
          {!loading && activeScan && !isGlobalTab && (
            <div className="space-y-6">
              {/* Print-Only Header */}
              <div className="print-block border-b border-[#DCE7F3] pb-4 mb-6">
                <h1 className="text-xl font-bold text-[#14243A]">Sphere - DevSecOps Security Audit</h1>
                <p className="text-xs text-[#233E5D] mt-2">
                  <strong>Audited Target:</strong> {activeScan.repo_url || activeScan.repo_name}
                </p>
                <p className="text-[10px] text-[#233E5D]/60 mt-1">
                  Report generated on {activeScan.created_at ? new Date(activeScan.created_at).toLocaleString() : new Date().toLocaleString()}
                </p>
              </div>

              {/* 4 KPI SUMMARY CARDS */}
              {(activeTab === 'dashboard' || activeTab === 'audit') && (
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 no-print">
                  {/* Card 1: Open Issues + Segmented Severity Bar */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 shadow-sm flex flex-col justify-between gap-3">
                    <div className="w-full h-2 rounded-full bg-[#F5F7FA] overflow-hidden flex gap-0.5">
                      {critCount > 0 && <div className="h-full bg-red-500" style={{ width: `${(critCount / openTotal) * 100}%` }} />}
                      {highCount > 0 && <div className="h-full bg-amber-400" style={{ width: `${(highCount / openTotal) * 100}%` }} />}
                      {medCount > 0 && <div className="h-full bg-sky-400" style={{ width: `${(medCount / openTotal) * 100}%` }} />}
                      {lowCount > 0 && <div className="h-full bg-emerald-400" style={{ width: `${(lowCount / openTotal) * 100}%` }} />}
                    </div>
                    <div className="flex items-baseline gap-2">
                      <span className="text-2xl font-bold text-[#14243A]">{openFindings.length}</span>
                      <span className="text-xs font-medium text-[#233E5D]/75">Open issues</span>
                    </div>
                    <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-[#233E5D]">
                      <span className="flex items-center gap-1.5"><span className="w-1.5 h-1.5 rounded-full bg-red-500" />{critCount} critical</span>
                      <span className="flex items-center gap-1.5"><span className="w-1.5 h-1.5 rounded-full bg-amber-400" />{highCount} high</span>
                      <span className="flex items-center gap-1.5"><span className="w-1.5 h-1.5 rounded-full bg-sky-400" />{medCount} medium</span>
                      <span className="flex items-center gap-1.5"><span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />{lowCount} low</span>
                    </div>
                  </div>

                  {/* Card 2: Repository Health */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 shadow-sm flex flex-col justify-between gap-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-[#233E5D] flex items-center gap-1.5">
                        <Shield className="w-3.5 h-3.5 text-[#527DA5]" />
                        Repository Health
                      </span>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                        (activeScan.health_scores?.repo_score ?? 100) >= 80
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-amber-50 text-amber-700 border-amber-200'
                      }`}>
                        {(activeScan.health_scores?.repo_score ?? 100) >= 80 ? 'Strong' : 'Needs Review'}
                      </span>
                    </div>
                    <div className="text-2xl font-bold text-[#14243A]">
                      {activeScan.health_scores?.repo_score ?? 100}
                      <span className="text-sm font-medium text-[#233E5D]/50"> / 100</span>
                    </div>
                    <span className="text-[11px] text-[#233E5D]/75">Consolidated code &amp; CVE grade</span>
                  </div>

                  {/* Card 3: Pipeline Health */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 shadow-sm flex flex-col justify-between gap-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-[#233E5D] flex items-center gap-1.5">
                        <GitBranch className="w-3.5 h-3.5 text-[#527DA5]" />
                        Pipeline Health
                      </span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[#F5F7FA] text-[#233E5D] border border-[#DCE7F3]">
                        CI / Docker
                      </span>
                    </div>
                    <div className="text-2xl font-bold text-[#14243A]">
                      {activeScan.health_scores?.pipeline_score != null ? (
                        <>
                          {activeScan.health_scores.pipeline_score}
                          <span className="text-sm font-medium text-[#233E5D]/50"> / 100</span>
                        </>
                      ) : (
                        <span className="text-lg font-mono text-[#233E5D]/50">N/A</span>
                      )}
                    </div>
                    <span className="text-[11px] text-[#233E5D]/75">
                      {activeScan.health_scores?.pipeline_score != null ? 'YAML & container compliance' : 'No CI/CD workflows detected'}
                    </span>
                  </div>

                  {/* Card 4: Solved & Triaged */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 shadow-sm flex flex-col justify-between gap-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-[#233E5D] flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                        Solved
                      </span>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-[#DCE7F3]/60 text-[#14243A] border border-[#527DA5]/30">
                        {autoFixableCount} AutoFixable
                      </span>
                    </div>
                    <div className="text-2xl font-bold text-[#14243A]">{fixedCount}</div>
                    <span className="text-[11px] text-[#233E5D]/75">
                      {ignoredCount} accepted risk / ignored
                    </span>
                  </div>
                </div>
              )}

              {/* Module: Dedicated Remediation Pipeline Tab */}
              {activeTab === 'remediation' && (
                <div className="space-y-6">
                  {/* Tool-by-File Coverage & Visualization */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-4">
                    <div className="flex items-center justify-between border-b border-[#DCE7F3] pb-3">
                      <div>
                        <h3 className="text-sm font-bold text-[#14243A] flex items-center gap-2">
                          <Wrench className="w-4 h-4 text-[#527DA5]" />
                          Scanner Tool &amp; Codebase Coverage
                        </h3>
                        <p className="text-xs text-[#233E5D]/75 mt-0.5">
                          Breakdown of which security tools analyzed which files in this repository.
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('audit')}
                        className="px-3 py-1.5 bg-[#F5F7FA] hover:bg-[#DCE7F3]/50 border border-[#DCE7F3] text-xs font-semibold text-[#14243A] rounded-lg cursor-pointer"
                      >
                        Open Vulnerabilities ({openFindings.length})
                      </button>
                    </div>
                    {(() => {
                      const byTool = {};
                      allFindings.forEach((f) => {
                        const t = String(f.tool || 'scanner').toUpperCase();
                        if (!byTool[t]) byTool[t] = { total: 0, fixed: 0, files: new Set() };
                        byTool[t].total += 1;
                        if (f.fixed) byTool[t].fixed += 1;
                        if (f.file) byTool[t].files.add(f.file);
                      });
                      const entries = Object.entries(byTool);
                      const maxTotal = Math.max(1, ...entries.map(([, v]) => v.total));
                      if (entries.length === 0) {
                        return <p className="text-xs text-[#233E5D]/70">No scanner findings recorded for this target.</p>;
                      }
                      return (
                        <div className="overflow-x-auto">
                          <table className="w-full text-left text-xs">
                            <thead className="bg-[#F5F7FA] border-b border-[#DCE7F3] text-[#233E5D] font-semibold">
                              <tr>
                                <th className="py-2.5 px-3 w-36">Tool</th>
                                <th className="py-2.5 px-3 w-48">Volume</th>
                                <th className="py-2.5 px-3">Files Analyzed</th>
                                <th className="py-2.5 px-3 w-28 text-right">Resolved</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#DCE7F3]/60">
                              {entries.map(([toolName, info]) => (
                                <tr key={toolName}>
                                  <td className="py-2.5 px-3 font-bold text-[#14243A]">{toolName}</td>
                                  <td className="py-2.5 px-3">
                                    <div className="flex items-center gap-2">
                                      <div className="flex-1 h-2 bg-[#F5F7FA] rounded-full overflow-hidden border border-[#DCE7F3]">
                                        <div
                                          className="h-full bg-[#527DA5]"
                                          style={{ width: `${Math.round((info.total / maxTotal) * 100)}%` }}
                                        />
                                      </div>
                                      <span className="font-mono text-[11px] text-[#233E5D] w-6 text-right">{info.total}</span>
                                    </div>
                                  </td>
                                  <td className="py-2.5 px-3 font-mono text-[11px] text-[#233E5D]">
                                    {Array.from(info.files).join(', ') || '—'}
                                  </td>
                                  <td className="py-2.5 px-3 text-right font-mono font-semibold text-emerald-700">
                                    {info.fixed}/{info.total}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      );
                    })()}
                  </div>

                  <PlanStepper
                    scanId={activeScan.id}
                    repoUrl={activeScan.repo_url}
                    sourceType={activeScan.source_type}
                    githubToken={githubToken}
                    token={token}
                    onOpenVerificationModal={() => setIsVerificationModalOpen(true)}
                    verificationData={verificationData}
                    onRefreshVerification={() => fetchVerificationStatus(activeScan.id)}
                    selectedFixIds={selectedFixIds}
                    onToggleSelectFix={handleToggleSelectFix}
                    onSelectAllFixes={handleSelectAllFixes}
                  />

                  {/* Published PRs & GitHub Actions CI Status */}
                  {verificationData?.published_prs?.length > 0 && (
                    <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-4">
                      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between border-b border-[#DCE7F3] pb-4 gap-3">
                        <div className="flex items-center gap-2.5">
                          <GitBranch className="w-4 h-4 text-[#527DA5]" />
                          <h3 className="text-sm font-bold text-[#14243A]">
                            Published Pull Requests &amp; GitHub Actions CI Status
                          </h3>
                          <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[#DCE7F3]/60 border border-[#527DA5]/30 text-[#14243A] font-mono">
                            {verificationData.published_prs.length} PR{verificationData.published_prs.length !== 1 ? 's' : ''}
                          </span>
                        </div>
                        <button
                          onClick={handleManualRefreshCI}
                          disabled={isRefreshingCI}
                          className="px-3 py-1.5 bg-white hover:bg-[#F5F7FA] border border-[#DCE7F3] text-[#14243A] text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all"
                        >
                          <RefreshCw className={`w-3.5 h-3.5 ${isRefreshingCI ? 'animate-spin text-[#527DA5]' : 'text-[#233E5D]/70'}`} />
                          Refresh CI
                        </button>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        {verificationData.published_prs.map((pr, idx) => {
                          const ci = pr.ci_status || {};
                          const isPassing = ci.all_passed === true || ci.conclusion === 'success';
                          const isFailing = ci.all_passed === false || ci.conclusion === 'failure';
                          const isRunning = ci.status === 'in_progress';
                          const isPending = ci.status === 'queued' || ci.status === 'pending';
                          const isNeverStarted = !isPassing && !isFailing && !isRunning && !isPending;

                          return (
                            <div key={idx} className="bg-[#F5F7FA] border border-[#DCE7F3] p-4 rounded-xl flex flex-col justify-between gap-3">
                              <div className="space-y-1.5">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="px-2 py-0.5 bg-white border border-[#DCE7F3] rounded text-[10px] font-mono text-[#233E5D] font-semibold uppercase">
                                    {pr.group}
                                  </span>
                                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                                    pr.draft
                                      ? 'bg-amber-50 text-amber-700 border-amber-200'
                                      : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                  }`}>
                                    {pr.draft ? 'Draft PR' : 'Ready for Review'}
                                  </span>
                                </div>
                                <h4 className="text-xs font-bold text-[#14243A] font-mono truncate">
                                  Branch: {pr.branch}
                                </h4>
                                <p className="text-[11px] text-[#233E5D]/75">
                                  {pr.commit_count || 1} verified commit(s) pushed via GitHub API
                                </p>
                              </div>

                              <div className="flex items-center justify-between border-t border-[#DCE7F3] pt-3">
                                <div>
                                  {isPassing && (
                                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-mono text-[10px] font-semibold">
                                      <CheckCircle2 className="w-3.5 h-3.5" />
                                      CI Passing
                                    </span>
                                  )}
                                  {isFailing && (
                                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-red-50 border border-red-200 text-red-700 font-mono text-[10px] font-semibold">
                                      <XCircle className="w-3.5 h-3.5" />
                                      CI Failing
                                    </span>
                                  )}
                                  {isRunning && (
                                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-700 font-mono text-[10px] font-semibold animate-pulse">
                                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                      CI Running
                                    </span>
                                  )}
                                  {isPending && (
                                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-700 font-mono text-[10px] font-semibold">
                                      Queued / Pending
                                    </span>
                                  )}
                                  {isNeverStarted && (
                                    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-white border border-[#DCE7F3] text-[#233E5D]/70 font-mono text-[10px] font-medium">
                                      Not Started
                                    </span>
                                  )}
                                </div>

                                {pr.pr_url && (
                                  <a
                                    href={pr.pr_url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="px-3 py-1 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold flex items-center gap-1 transition-all"
                                  >
                                    <ExternalLink className="w-3 h-3" />
                                    View PR #{pr.pr_number || ''}
                                  </a>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'dashboard' && (
                <>
                  {/* Quick Jump to Remediation Pipeline */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 shadow-sm">
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 rounded-xl bg-[#DCE7F3]/60 border border-[#527DA5]/30 flex items-center justify-center text-[#527DA5] shrink-0">
                        <Sparkles className="w-5 h-5" />
                      </div>
                      <div>
                        <h4 className="text-sm font-bold text-[#14243A]">6-Phase Automated Remediation Pipeline</h4>
                        <p className="text-xs text-[#233E5D]/80 mt-0.5">Step-by-step fix orchestration, sandboxed verification, diff inspection, and PR publishing.</p>
                      </div>
                    </div>
                    <button
                      onClick={() => setActiveTab('remediation')}
                      className="px-4 py-2 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold transition-all flex items-center gap-1.5 shrink-0 cursor-pointer"
                    >
                      Open Remediation Pipeline <ChevronRight className="w-4 h-4" />
                    </button>
                  </div>

                  {/* AI Threat Scenario Analysis */}
                  {activeScan.health_scores?.repo_score === 100 ? (
                    <div className="bg-emerald-50 border border-emerald-200 p-8 rounded-xl text-center flex flex-col items-center gap-3">
                      <div className="w-12 h-12 bg-emerald-100 border border-emerald-200 text-emerald-700 rounded-full flex items-center justify-center">
                        <CheckCircle2 className="w-6 h-6" />
                      </div>
                      <div>
                        <h3 className="text-base font-bold text-emerald-900">Repository Security Fully Hardened</h3>
                        <p className="text-xs text-emerald-700 mt-1 max-w-lg mx-auto leading-relaxed">
                          No package vulnerabilities, static code flaws, or leaked secret credentials were detected in this scan.
                        </p>
                      </div>
                    </div>
                  ) : activeScan.risk_assessment ? (
                    <div className="bg-white border border-[#DCE7F3] p-6 rounded-xl shadow-sm space-y-5">
                      <div className="flex justify-between items-center pb-3.5 border-b border-[#DCE7F3]">
                        <h3 className="text-sm font-bold text-[#14243A] flex items-center gap-2">
                          <Flame className="w-4 h-4 text-red-500" />
                          AI Threat Scenario Analysis
                        </h3>
                        <span className="px-2.5 py-0.5 bg-red-50 border border-red-200 text-red-700 text-[10px] font-semibold rounded-full uppercase tracking-wider">
                          Risk Assessment
                        </span>
                      </div>
                      
                      <div className="text-sm leading-relaxed text-[#233E5D]">
                        <MarkdownRenderer content={activeScan.risk_assessment.summary} />
                      </div>
                      
                      {activeScan.risk_assessment.threat_scenario && (
                        <div className="bg-rose-50/50 border border-rose-200/80 p-5 rounded-xl space-y-3">
                          <div className="flex items-center justify-between">
                            <h4 className="text-xs font-bold text-red-700 flex items-center gap-1.5 uppercase tracking-wider">
                              <ShieldAlert className="w-4 h-4 text-red-600" />
                              Attacker Exploitation Lifecycle
                            </h4>
                            <span className="text-[10px] font-mono text-red-600 uppercase tracking-wider font-semibold">
                              Attack Vector Simulation
                            </span>
                          </div>
                          
                          <div className="pl-3 border-l-2 border-rose-200 space-y-3">
                            <MarkdownRenderer 
                              content={activeScan.risk_assessment.threat_scenario} 
                              className="text-[#233E5D]" 
                              badgeColor="red"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  ) : null}

                  {/* Preview Table of Top Findings on Overview */}
                  {allFindings.length > 0 && (
                    <div className="bg-white border border-[#DCE7F3] rounded-xl shadow-sm overflow-hidden">
                      <div className="px-5 py-3.5 border-b border-[#DCE7F3] flex items-center justify-between">
                        <h3 className="text-sm font-bold text-[#14243A]">Top Security Findings</h3>
                        <button
                          onClick={() => setActiveTab('audit')}
                          className="text-xs font-semibold text-[#527DA5] hover:text-[#233E5D] flex items-center gap-1 cursor-pointer"
                        >
                          View all → ({allFindings.length})
                        </button>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-[#F5F7FA] border-b border-[#DCE7F3] text-[#233E5D] font-semibold">
                            <tr>
                              <th className="py-2.5 px-4 w-16">Type</th>
                              <th className="py-2.5 px-4">Name</th>
                              <th className="py-2.5 px-4 w-32">Severity</th>
                              <th className="py-2.5 px-4">Location</th>
                              <th className="py-2.5 px-4 w-36 text-right">Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#DCE7F3]/60">
                            {allFindings.slice(0, 3).map((f, i) => {
                              const badge = getFileTypeBadge(f);
                              return (
                                <tr
                                  key={i}
                                  onClick={() => setActiveTab('audit')}
                                  className="hover:bg-[#F5F7FA] cursor-pointer transition-colors"
                                >
                                  <td className="py-3 px-4">
                                    <span className={`inline-flex items-center justify-center w-9 h-7 rounded-md border text-[10px] font-bold font-mono ${badge.cls}`}>
                                      {badge.label}
                                    </span>
                                  </td>
                                  <td className="py-3 px-4">
                                    <div className="font-semibold text-[#14243A]">{f.type}</div>
                                    <div className="text-[11px] text-[#233E5D]/75 truncate max-w-md">{f.cve && f.cve !== 'N/A' ? f.cve : f.description}</div>
                                  </td>
                                  <td className="py-3 px-4">{renderSeverityPill(f.severity)}</td>
                                  <td className="py-3 px-4 font-mono text-[11px] text-[#233E5D] truncate max-w-[200px]">
                                    {f.file}{f.line ? `:${f.line}` : ''}
                                  </td>
                                  <td className="py-3 px-4 text-right">
                                    {f.fixed ? (
                                      f.pr_url && String(f.pr_url).startsWith('http') ? (
                                        <a
                                          href={f.pr_url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          onClick={(e) => e.stopPropagation()}
                                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#DCE7F3]/60 hover:bg-[#DCE7F3] text-[#233E5D] border border-[#527DA5]/30"
                                        >
                                          PR Open →
                                        </a>
                                      ) : (
                                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#DCE7F3]/60 text-[#233E5D] border border-[#527DA5]/30">
                                          PR Open →
                                        </span>
                                      )
                                    ) : f.is_ignored ? (
                                      <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#F5F7FA] text-[#233E5D] border border-[#DCE7F3]">
                                        Ignored
                                      </span>
                                    ) : f.auto_fixable ? (
                                      <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                                        AutoFix →
                                      </span>
                                    ) : (
                                      <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-50 text-sky-700 border border-sky-200">
                                        Inspect →
                                      </span>
                                    )}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </>
              )}

              {activeTab === 'audit' && (
                <div className="space-y-4">
                  {/* Toolbar: Search + Segmented View Pill + Severity Filter + PR Policy */}
                  <div className="flex flex-col lg:flex-row justify-between items-stretch lg:items-center gap-3">
                    <div className="flex flex-wrap items-center gap-2.5 flex-1">
                      <div className="relative flex-1 min-w-[200px] max-w-xs">
                        <Search className="w-3.5 h-3.5 text-[#527DA5] absolute left-3 top-1/2 -translate-y-1/2" />
                        <input
                          type="text"
                          value={auditSearch}
                          onChange={(e) => setAuditSearch(e.target.value)}
                          placeholder="Search rule, CVE, file..."
                          className="w-full bg-white border border-[#DCE7F3] rounded-full pl-8 pr-4 py-1.5 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none focus:border-[#527DA5] shadow-sm"
                        />
                      </div>

                      {/* Segmented View Pill */}
                      <div className="inline-flex bg-[#DCE7F3]/45 border border-[#DCE7F3] p-0.5 rounded-full text-xs font-medium">
                        {[
                          { id: 'all', label: 'All findings' },
                          { id: 'autofix', label: 'AutoFixable' },
                          { id: 'fixed', label: 'Solved' },
                          { id: 'ignored', label: 'Ignored' },
                        ].map(tab => (
                          <button
                            key={tab.id}
                            type="button"
                            onClick={() => setAuditViewFilter(tab.id)}
                            className={`px-3 py-1 rounded-full transition-all cursor-pointer ${
                              auditViewFilter === tab.id
                                ? 'bg-white text-[#14243A] font-semibold shadow-sm'
                                : 'text-[#233E5D] hover:text-[#14243A]'
                            }`}
                          >
                            {tab.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {/* Severity Dropdown Pill */}
                      <div className="flex items-center gap-1 bg-white border border-[#DCE7F3] rounded-full px-3 py-1.5 shadow-sm text-xs">
                        <span className="text-[#233E5D]/75 font-medium">Severity:</span>
                        <select
                          value={severityFilter}
                          onChange={(e) => setSeverityFilter(e.target.value)}
                          className="bg-transparent font-semibold text-[#14243A] focus:outline-none cursor-pointer"
                        >
                          {['All', 'Critical', 'High', 'Medium', 'Low'].map(sev => (
                            <option key={sev} value={sev}>{sev}</option>
                          ))}
                        </select>
                      </div>

                      {/* PR Severity Policy Selector */}
                      <div className="flex items-center gap-1.5 bg-white border border-[#DCE7F3] rounded-full px-3 py-1.5 shadow-sm text-xs">
                        <Lock className="w-3.5 h-3.5 text-[#527DA5]" />
                        <span className="text-[#233E5D]/75 font-medium">PR Policy:</span>
                        <select
                          value={prPolicy}
                          onChange={(e) => setPrPolicy(e.target.value)}
                          className="bg-transparent font-semibold text-[#14243A] focus:outline-none cursor-pointer"
                        >
                          <option value="all">All Allowed</option>
                          <option value="medium">Medium &amp; Above</option>
                          <option value="high">High &amp; Critical</option>
                          <option value="critical">Critical Only</option>
                        </select>
                      </div>
                    </div>
                  </div>

                  {/* Clean White Table (Reference Layout) */}
                  <div className="bg-white border border-[#DCE7F3] rounded-xl shadow-sm overflow-hidden">
                    {filteredFindings.length === 0 ? (
                      <p className="text-xs text-[#233E5D]/75 py-12 text-center">No vulnerabilities found matching your filter criteria.</p>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs border-collapse">
                          <thead className="bg-[#F5F7FA] border-b border-[#DCE7F3] text-[#233E5D] font-semibold">
                            <tr>
                              <th className="py-3 px-4 w-16">Type</th>
                              <th className="py-3 px-4">Name</th>
                              <th className="py-3 px-4 w-32">Severity</th>
                              <th className="py-3 px-4">Location</th>
                              <th className="py-3 px-4 w-24">Gain</th>
                              <th className="py-3 px-4 w-44 text-right">Status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#DCE7F3]/60">
                            {filteredFindings.map((finding, idx) => {
                              const badge = getFileTypeBadge(finding);
                              const isExpanded = !!expandedFindings[idx];
                              const originalIndex = activeScan.findings.findIndex(f => f === finding);

                              const severityWeights = { 'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0 };
                              const policyThresholds = { 'all': 0, 'medium': 2, 'high': 3, 'critical': 4 };
                              const findingWeight = severityWeights[finding.severity] ?? 2;
                              const threshold = policyThresholds[prPolicy] ?? 0;
                              const allowed = findingWeight >= threshold;

                              return (
                                <React.Fragment key={idx}>
                                  <tr
                                    onClick={() => toggleExpandFinding(idx)}
                                    className={`cursor-pointer transition-colors ${
                                      isExpanded ? 'bg-[#DCE7F3]/40' : 'hover:bg-[#F5F7FA]'
                                    }`}
                                  >
                                    <td className="py-3.5 px-4 align-top">
                                      <span className={`inline-flex items-center justify-center w-9 h-7 rounded-md border text-[10px] font-bold font-mono ${badge.cls}`}>
                                        {badge.label}
                                      </span>
                                    </td>
                                    <td className="py-3.5 px-4 align-top">
                                      <div className="flex items-center gap-2 flex-wrap">
                                        <span className="font-semibold text-[#14243A] text-[13px]">
                                          {finding.type}
                                        </span>
                                        {finding.cve && finding.cve !== 'N/A' && (
                                          <span className="px-1.5 py-0.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded text-[10px] font-mono text-[#233E5D]">
                                            {finding.cve.split(',')[0]}
                                          </span>
                                        )}
                                      </div>
                                      <p className="text-[11px] text-[#233E5D]/75 mt-0.5 line-clamp-1 max-w-xl">
                                        {finding.fix_suggestion || finding.suggested_fix || finding.description}
                                      </p>
                                    </td>
                                    <td className={`py-3.5 px-4 align-top ${
                                      finding.severity === 'Critical' ? 'bg-red-50/50' : ''
                                    }`}>
                                      {renderSeverityPill(finding.severity)}
                                    </td>
                                    <td className="py-3.5 px-4 align-top">
                                      <div className="font-mono text-[11px] text-[#233E5D] truncate max-w-[200px]" title={finding.file}>
                                        {finding.file}
                                      </div>
                                      <div className="text-[10px] text-[#233E5D]/60 mt-0.5">
                                        Line {finding.line ?? 1} · {finding.tool?.toUpperCase()}
                                      </div>
                                    </td>
                                    <td className="py-3.5 px-4 align-top">
                                      {finding.score_gain > 0 ? (
                                        <span className="px-2 py-0.5 rounded-full bg-[#DCE7F3]/60 text-[#14243A] border border-[#527DA5]/30 font-semibold text-[10px]">
                                          +{finding.score_gain} pts
                                        </span>
                                      ) : (
                                        <span className="text-[#233E5D]/40">—</span>
                                      )}
                                    </td>
                                    <td className="py-3.5 px-4 align-top text-right" onClick={(e) => e.stopPropagation()}>
                                      <div className="inline-flex flex-col items-end gap-1">
                                        {finding.fixed ? (
                                          <>
                                            {finding.pr_url && String(finding.pr_url).startsWith('http') ? (
                                              <a
                                                href={finding.pr_url}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#DCE7F3]/60 hover:bg-[#DCE7F3] text-[#233E5D] border border-[#527DA5]/30 transition-colors"
                                              >
                                                PR Open →
                                              </a>
                                            ) : (
                                              <button
                                                type="button"
                                                onClick={() => toggleExpandFinding(idx)}
                                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#DCE7F3]/60 text-[#233E5D] border border-[#527DA5]/30 cursor-pointer"
                                              >
                                                PR Open →
                                              </button>
                                            )}
                                            <GitHubBranchStatus
                                              repoUrl={activeScan?.repo_url}
                                              branchName={finding.branch_name}
                                              githubToken={githubToken}
                                            />
                                          </>
                                        ) : finding.is_ignored ? (
                                          <button
                                            onClick={() => handleUnignoreFinding(finding.fingerprint || finding.id)}
                                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-[#F5F7FA] text-[#233E5D] border border-[#DCE7F3] hover:bg-[#DCE7F3]/50 cursor-pointer"
                                            title="Click to restore finding"
                                          >
                                            Ignored · Revert
                                          </button>
                                        ) : allowed && Boolean(finding.patched_block) && finding.tool !== 'gitleaks' && finding.fix_class !== 'manual_only' && !/(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock)$/i.test(finding.file || '') ? (
                                          <button
                                            onClick={() => applySecurityFix(originalIndex)}
                                            disabled={applyingFix !== null}
                                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-100 transition-colors cursor-pointer disabled:opacity-50"
                                          >
                                            {applyingFix === originalIndex ? 'Fixing...' : 'AutoFix →'}
                                          </button>
                                        ) : (
                                          <button
                                            onClick={() => toggleExpandFinding(idx)}
                                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-50 text-sky-700 border border-sky-200 hover:bg-sky-100 cursor-pointer"
                                          >
                                            View Fix →
                                          </button>
                                        )}
                                      </div>
                                    </td>
                                  </tr>

                                  {/* Expanded Technical Inspection Drawer Row */}
                                  {isExpanded && (
                                    <tr className="bg-[#F5F7FA]/80">
                                      <td colSpan={6} className="p-5 border-t border-[#DCE7F3]">
                                        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                                          <div className="lg:col-span-2 space-y-3">
                                            <div className="flex items-center gap-2 flex-wrap">
                                              {finding.cvss_score && (
                                                <span className="px-2 py-0.5 bg-[#DCE7F3]/60 border border-[#527DA5]/30 text-[#14243A] rounded-full text-[10px] font-mono font-semibold">
                                                  CVSS {finding.cvss_score}
                                                </span>
                                              )}
                                              {finding.cve_link && finding.cve && finding.cve !== 'N/A' && (
                                                <a
                                                  href={finding.cve_link}
                                                  target="_blank"
                                                  rel="noopener noreferrer"
                                                  className="text-[#527DA5] hover:text-[#233E5D] hover:underline flex items-center gap-1 font-mono text-[11px] font-semibold"
                                                >
                                                  <ExternalLink className="w-3 h-3" />
                                                  {finding.cve}
                                                </a>
                                              )}
                                              {finding.cwe && (
                                                <span className="text-[#233E5D] font-mono text-[11px]">{finding.cwe}</span>
                                              )}
                                              {!finding.is_ignored && (
                                                <button
                                                  onClick={() => handleOpenIgnoreModal(finding)}
                                                  className="ml-auto px-2.5 py-1 text-[11px] font-medium text-[#233E5D] hover:text-[#14243A] bg-white border border-[#DCE7F3] hover:border-[#527DA5] rounded-lg transition-colors cursor-pointer"
                                                >
                                                  Mark False Positive
                                                </button>
                                              )}
                                            </div>

                                            {finding.code_snippet && (
                                              <div className="bg-[#14243A] p-3 rounded-lg text-[#F5F7FA] font-mono text-[11px] overflow-x-auto border border-[#233E5D]">
                                                <span className="text-[#DCE7F3] font-sans font-semibold block mb-1 text-[10px] uppercase tracking-wider">Affected Code Line</span>
                                                <code>{finding.code_snippet}</code>
                                              </div>
                                            )}

                                            <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 text-xs text-[#233E5D]">
                                              <MarkdownRenderer content={capitalizeSentences(finding.description)} marginClass="my-1" />
                                            </div>

                                            {finding.why_it_matters && (
                                              <div className="bg-white border border-[#DCE7F3] rounded-xl p-3.5 text-xs space-y-1">
                                                <span className="font-bold text-[#527DA5] block text-[10px] uppercase tracking-wider">Why This Matters</span>
                                                <p className="text-[#233E5D] leading-relaxed">{finding.why_it_matters}</p>
                                              </div>
                                            )}

                                            {finding.how_to_fix_manually && (
                                              <div className="bg-white border border-[#DCE7F3] rounded-xl p-3.5 text-xs space-y-1">
                                                <span className="font-bold text-emerald-700 block text-[10px] uppercase tracking-wider">Manual Remediation</span>
                                                <p className="text-[#233E5D] leading-relaxed">{finding.how_to_fix_manually}</p>
                                              </div>
                                            )}
                                          </div>

                                          {/* Right Column: Recommendation, Diff & PR Actions */}
                                          <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 space-y-3 flex flex-col justify-between">
                                            <div className="space-y-3">
                                              <span className="font-bold text-xs text-[#527DA5] uppercase tracking-wider block">
                                                Remediation &amp; Patch
                                              </span>
                                              <MarkdownRenderer
                                                content={capitalizeSentences(finding.fix_suggestion || finding.suggested_fix || finding.how_to_fix_manually || "Automated fix available.")}
                                                className="text-slate-700 text-xs"
                                                marginClass="my-0.5"
                                              />

                                              {finding.original_block && finding.patched_block && (
                                                <div className="bg-[#F5F7FA] border border-[#DCE7F3] p-2.5 rounded-lg font-mono text-[11px] space-y-1 break-all">
                                                  <div className="text-red-700 bg-red-50 px-1.5 py-0.5 rounded font-semibold">- {finding.original_block}</div>
                                                  <div className="text-emerald-700 bg-emerald-50 px-1.5 py-0.5 rounded font-semibold">+ {finding.patched_block}</div>
                                                </div>
                                              )}

                                              {finding.ci_safety && !finding.fixed && (
                                                <div className={`p-2.5 rounded-lg border text-[11px] ${
                                                  finding.ci_safety.risk_level === 'HIGH_RISK'
                                                    ? 'bg-red-50 border-red-200 text-red-800'
                                                    : finding.ci_safety.risk_level === 'MODERATE_RISK'
                                                    ? 'bg-amber-50 border-amber-200 text-amber-800'
                                                    : 'bg-emerald-50 border-emerald-200 text-emerald-800'
                                                }`}>
                                                  <div className="flex items-center justify-between font-bold">
                                                    <span className="flex items-center gap-1">
                                                      <Cpu className="w-3 h-3" /> ML CI Safety
                                                    </span>
                                                    <span className="font-mono">
                                                      {(finding.ci_safety.ci_pass_probability * 100).toFixed(0)}% Pass
                                                    </span>
                                                  </div>
                                                  <p className="text-[10px] mt-1 leading-snug opacity-90">
                                                    {finding.ci_safety.recommendation}
                                                  </p>
                                                </div>
                                              )}
                                            </div>

                                            <div className="pt-3 border-t border-[#DCE7F3] space-y-2">
                                              {!finding.fixed && finding.patched_block && (
                                                <div className="space-y-1.5">
                                                  <div className="flex items-center justify-between">
                                                    <span className="text-[10px] font-semibold text-[#527DA5] uppercase tracking-wider">
                                                      {finding.remediation_strategy === 'deterministic' ? 'Deterministic Patch' : 'Proposed Patch'}
                                                    </span>
                                                    <button
                                                      type="button"
                                                      onClick={() => {
                                                        if (editingPatchIdx === originalIndex) {
                                                          setEditingPatchIdx(null);
                                                        } else {
                                                          setEditedPatches(prev => ({
                                                            ...prev,
                                                            [originalIndex]: prev[originalIndex] ?? finding.patched_block
                                                          }));
                                                          setEditingPatchIdx(originalIndex);
                                                        }
                                                      }}
                                                      className="text-[10px] font-semibold text-[#527DA5] hover:text-[#233E5D] underline cursor-pointer"
                                                    >
                                                      {editingPatchIdx === originalIndex ? 'Done Editing' : 'Edit Diff'}
                                                    </button>
                                                  </div>
                                                  {editingPatchIdx === originalIndex && (
                                                    <textarea
                                                      value={editedPatches[originalIndex] ?? finding.patched_block}
                                                      onChange={(e) => setEditedPatches(prev => ({ ...prev, [originalIndex]: e.target.value }))}
                                                      rows={4}
                                                      className="w-full p-2 rounded-lg border border-[#DCE7F3] bg-[#F8FAFD] font-mono text-[11px] text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                                                    />
                                                  )}
                                                </div>
                                              )}
                                              {finding.verification_report && (
                                                <div className="p-2 rounded-lg bg-[#F4F8FC] border border-[#DCE7F3] text-[10px] space-y-1">
                                                  <div className="flex items-center justify-between font-semibold text-[#14243A]">
                                                    <span>6-Stage Verification</span>
                                                    <span className={finding.verification_report.decision === 'pass' ? 'text-emerald-700' : 'text-amber-700'}>
                                                      {String(finding.verification_report.decision || '').toUpperCase()}
                                                    </span>
                                                  </div>
                                                  <div className="grid grid-cols-2 gap-1 text-[#527DA5]">
                                                    <span>Integrity: {finding.verification_report.patch_integrity?.status}</span>
                                                    <span>Syntax: {finding.verification_report.syntax_validation?.status}</span>
                                                    <span>Static: {finding.verification_report.static_validation?.status}</span>
                                                    <span>Security: {finding.verification_report.security_validation?.status}</span>
                                                  </div>
                                                </div>
                                              )}
                                              {finding.fixed ? (
                                                <>
                                                  {finding.pr_url ? (
                                                    <a
                                                      href={finding.pr_url}
                                                      target="_blank"
                                                      rel="noopener noreferrer"
                                                      className="w-full py-2 px-3 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
                                                    >
                                                      <ExternalLink className="w-3.5 h-3.5" />
                                                      View Pull Request #{finding.pr_number || ''}
                                                    </a>
                                                  ) : activeScan?.repo_url ? (
                                                    <a
                                                      href={`${activeScan.repo_url.replace(/\.git$/, '')}/pulls`}
                                                      target="_blank"
                                                      rel="noopener noreferrer"
                                                      className="w-full py-2 px-3 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors"
                                                    >
                                                      <ExternalLink className="w-3.5 h-3.5" />
                                                      View Pull Requests on GitHub
                                                    </a>
                                                  ) : null}
                                                  {finding.pr_number && (
                                                    finding.pr_merged || prMergeStatus[finding.pr_number]?.merged ? (
                                                      <div className="flex items-center gap-1.5 py-1.5 px-3 bg-emerald-50 border border-emerald-200 rounded-lg text-emerald-700 text-xs font-semibold justify-center">
                                                        <CheckCircle2 className="w-3.5 h-3.5" />
                                                        Merged to Main
                                                      </div>
                                                    ) : (
                                                      <div className="space-y-1.5">
                                                        <button
                                                          onClick={() => handleMergePr(finding.pr_number)}
                                                          disabled={mergingPr === finding.pr_number}
                                                          className="w-full py-2 px-3 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                                                        >
                                                          <GitBranch className="w-3.5 h-3.5" />
                                                          {mergingPr === finding.pr_number ? `Merging PR #${finding.pr_number}...` : `Merge PR #${finding.pr_number} (Squash)`}
                                                        </button>
                                                        {prMergeStatus[finding.pr_number]?.error && (
                                                          <div className="bg-red-50 border border-red-200 p-2 rounded-lg text-[10px] text-red-700 space-y-1">
                                                            <p>{prMergeStatus[finding.pr_number].error}</p>
                                                            <button
                                                              onClick={() => handleSyncPrBranch(finding.pr_number)}
                                                              disabled={syncingPr === finding.pr_number}
                                                              className="py-1 px-2 bg-white border border-[#DCE7F3] text-[#14243A] rounded text-[10px] font-semibold flex items-center gap-1"
                                                            >
                                                              <RefreshCw className={`w-2.5 h-2.5 ${syncingPr === finding.pr_number ? 'animate-spin' : ''}`} />
                                                              Sync Branch
                                                            </button>
                                                          </div>
                                                        )}
                                                      </div>
                                                    )
                                                  )}
                                                </>
                                              ) : !allowed ? (
                                                <button
                                                  disabled
                                                  className="w-full py-2 px-3 bg-[#F5F7FA] border border-[#DCE7F3] text-[#233E5D]/60 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 cursor-not-allowed"
                                                >
                                                  <Lock className="w-3.5 h-3.5" />
                                                  Below Policy Threshold
                                                </button>
                                              ) : (
                                                <button
                                                  onClick={() => applySecurityFix(originalIndex)}
                                                  disabled={applyingFix !== null}
                                                  className="w-full py-2 px-3 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                                                >
                                                  <GitBranch className="w-3.5 h-3.5" />
                                                  {applyingFix === originalIndex ? 'Submitting PR...' : 'Create Pull Request'}
                                                </button>
                                              )}
                                            </div>
                                          </div>
                                        </div>
                                      </td>
                                    </tr>
                                  )}
                                </React.Fragment>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'assessments' && (
                <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm min-h-[480px] space-y-6">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#DCE7F3] pb-4">
                    <div>
                      <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                        <ScanSearch className="w-5 h-5 text-[#527DA5]" />
                        CI/CD &amp; Supply Chain Assessments
                      </h2>
                      <p className="text-xs text-[#233E5D]/75 mt-1">
                        Automated GitHub Actions workflow optimization and Software Composition Analysis (SCA).
                      </p>
                    </div>
                    <div className="inline-flex bg-[#F5F7FA] border border-[#DCE7F3] p-1 rounded-xl text-xs font-semibold">
                      <button
                        type="button"
                        onClick={() => setAssessmentSubTab('workflows')}
                        className={`px-3.5 py-1.5 rounded-lg transition-colors cursor-pointer ${
                          assessmentSubTab === 'workflows' ? 'bg-[#527DA5] text-white shadow-sm' : 'text-[#233E5D] hover:text-[#14243A]'
                        }`}
                      >
                        CI/CD Workflows
                      </button>
                      <button
                        type="button"
                        onClick={() => setAssessmentSubTab('dependencies')}
                        className={`px-3.5 py-1.5 rounded-lg transition-colors cursor-pointer ${
                          assessmentSubTab === 'dependencies' ? 'bg-[#527DA5] text-white shadow-sm' : 'text-[#233E5D] hover:text-[#14243A]'
                        }`}
                      >
                        Dependencies ({activeScan?.dependencies?.length || 0})
                      </button>
                    </div>
                  </div>
                  {assessmentSubTab === 'workflows' ? (
                    (!activeScan?.optimized_workflows || activeScan.optimized_workflows.length === 0) && activeScan?.health_scores?.pipeline_score == null ? (
                    <div className="flex flex-col items-center justify-center text-center py-16">
                      <div className="w-14 h-14 bg-[#F5F7FA] rounded-full flex items-center justify-center mb-4 border border-[#DCE7F3]">
                        <GitBranch className="w-6 h-6 text-[#527DA5]" />
                      </div>
                      <h3 className="font-bold text-sm text-[#14243A]">No CI/CD Workflows in this Repository</h3>
                      <p className="text-xs text-[#233E5D] max-w-md mt-2 leading-relaxed">
                        This repository does not contain GitHub Actions workflow files (<code className="font-mono bg-[#F5F7FA] px-1 rounded text-[#14243A] border border-[#DCE7F3]">.github/workflows/</code> was not found).
                      </p>
                      <p className="text-xs text-[#233E5D]/75 max-w-md mt-1.5 leading-relaxed">
                        Workflow YAML files are only needed if your project uses GitHub Actions for automated builds or tests.
                      </p>
                    </div>
                  ) : activeScan?.optimized_workflows && activeScan.optimized_workflows.length > 0 ? (
                    <YAMLDiff 
                      workflowData={activeScan.optimized_workflows[0]} 
                      scanId={activeScan.id}
                      githubToken={githubToken}
                    />
                  ) : (
                    <div className="bg-emerald-50 border border-emerald-200 rounded-xl p-8 text-center flex flex-col items-center gap-4 my-2">
                      <div className="w-12 h-12 bg-emerald-100 border border-emerald-200 text-emerald-700 rounded-full flex items-center justify-center">
                        <CheckCircle2 className="w-6 h-6" />
                      </div>
                      <div>
                        <h3 className="text-base font-bold text-emerald-900">CI/CD Workflows Fully Secure</h3>
                        <p className="text-xs text-emerald-700 mt-1.5 max-w-lg mx-auto leading-relaxed">
                          Your active GitHub Actions workflows use pinned commit SHAs and least-privilege permissions.
                        </p>
                      </div>
                    </div>
                  )
                  ) : (
                  activeScan?.dependencies && activeScan.dependencies.length > 0 ? (
                    (() => {
                      const filteredDeps = activeScan.dependencies.filter(dep => {
                        if (depFilter === 'vulnerable' && !dep.is_vulnerable) return false;
                        if (depFilter === 'secure' && dep.is_vulnerable) return false;
                        if (depSearch.trim() !== '') {
                          const q = depSearch.toLowerCase();
                          return (dep.name || '').toLowerCase().includes(q) || 
                                 (dep.version || '').toLowerCase().includes(q) || 
                                 (dep.ecosystem || '').toLowerCase().includes(q) || 
                                 (dep.cve || '').toLowerCase().includes(q);
                        }
                        return true;
                      });

                      return (
                        <>
                          {/* Dependency Stats */}
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                            <div className="bg-[#F5F7FA] border border-[#DCE7F3] p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-[#233E5D]/75 uppercase font-bold tracking-wider">Total Scanned</span>
                              <span className="text-xl font-bold text-[#14243A] mt-1">{activeScan.dependencies.length}</span>
                            </div>
                            <div className="bg-emerald-50/70 border border-emerald-200 p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-emerald-700 uppercase font-bold tracking-wider">Secure Packages</span>
                              <span className="text-xl font-bold text-emerald-700 mt-1">{activeScan.dependencies.filter(d => !d.is_vulnerable).length}</span>
                            </div>
                            <div className="bg-red-50/70 border border-red-200 p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-red-700 uppercase font-bold tracking-wider">Vulnerable Packages</span>
                              <span className="text-xl font-bold text-red-700 mt-1">{activeScan.dependencies.filter(d => d.is_vulnerable).length}</span>
                            </div>
                          </div>

                          {/* Control Bar */}
                          <div className="flex flex-col sm:flex-row justify-between items-center gap-4 mb-5 pb-4 border-b border-[#DCE7F3] no-print w-full">
                            <div className="inline-flex bg-[#DCE7F3]/45 border border-[#DCE7F3] p-0.5 rounded-full text-xs">
                              {[
                                { value: 'all', label: 'All' },
                                { value: 'vulnerable', label: 'Vulnerable' },
                                { value: 'secure', label: 'Secure' }
                              ].map(f => (
                                <button
                                  key={f.value}
                                  type="button"
                                  onClick={() => setDepFilter(f.value)}
                                  className={`px-3.5 py-1 rounded-full font-medium transition-all cursor-pointer ${
                                    depFilter === f.value
                                      ? 'bg-white text-[#14243A] font-semibold shadow-sm'
                                      : 'text-[#233E5D] hover:text-[#14243A]'
                                  }`}
                                >
                                  {f.label}
                                </button>
                              ))}
                            </div>
                            <div className="relative w-full sm:max-w-xs">
                              <Search className="w-3.5 h-3.5 text-[#527DA5] absolute left-3 top-1/2 -translate-y-1/2" />
                              <input
                                type="text"
                                placeholder="Search packages..."
                                className="w-full text-xs text-[#14243A] bg-white border border-[#DCE7F3] focus:border-[#527DA5] rounded-full pl-8 pr-4 py-1.5 focus:outline-none"
                                value={depSearch}
                                onChange={(e) => setDepSearch(e.target.value)}
                              />
                            </div>
                          </div>

                          {filteredDeps.length === 0 ? (
                            <p className="text-xs text-[#233E5D]/75 py-12 text-center">No dependencies found matching filter criteria.</p>
                          ) : (
                            <div className="overflow-x-auto border border-[#DCE7F3] rounded-xl">
                              <table className="w-full text-left text-xs border-collapse">
                                <thead>
                                  <tr className="border-b border-[#DCE7F3] text-[#233E5D] font-semibold bg-[#F5F7FA]">
                                    <th className="p-3">Package Name</th>
                                    <th className="p-3">Ecosystem</th>
                                    <th className="p-3">Scanned Version</th>
                                    <th className="p-3 text-center">Status</th>
                                    <th className="p-3">Advisory / CVE</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[#DCE7F3]/60">
                                  {filteredDeps.map((dep, idx) => (
                                    <tr key={idx} className="hover:bg-[#F5F7FA] transition-colors">
                                      <td className="p-3 font-semibold text-[#14243A]">{dep.name}</td>
                                      <td className="p-3">
                                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                                          dep.ecosystem === 'npm' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-[#DCE7F3]/60 text-[#233E5D] border-[#527DA5]/30'
                                        }`}>
                                          {dep.ecosystem}
                                        </span>
                                      </td>
                                      <td className="p-3 font-mono text-[#233E5D]">{dep.version}</td>
                                      <td className="p-3 text-center">
                                        {dep.is_vulnerable ? (
                                          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-red-50 text-red-700 border border-red-200">
                                            <XCircle className="w-3 h-3" />
                                            Vulnerable
                                          </span>
                                        ) : (
                                          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                                            <CheckCircle2 className="w-3 h-3" />
                                            Secure
                                          </span>
                                        )}
                                      </td>
                                      <td className="p-3 text-[#233E5D]">
                                        {dep.is_vulnerable ? (
                                          <span className="text-red-700 font-mono font-semibold">{dep.cve || 'Alert'}</span>
                                        ) : (
                                          <span className="text-[#233E5D]/50">No vulnerabilities</span>
                                        )}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </>
                      );
                    })()
                  ) : (
                    <div className="flex flex-col items-center justify-center py-16 text-center">
                      <div className="w-12 h-12 bg-[#DCE7F3]/60 rounded-full flex items-center justify-center mb-4 border border-[#527DA5]/30">
                        <Layers className="w-6 h-6 text-[#527DA5]" />
                      </div>
                      <h3 className="font-bold text-sm text-[#14243A]">No Dependency Files Found</h3>
                      <p className="text-xs text-[#233E5D]/75 max-w-sm mt-1 leading-relaxed">
                        Sphere could not locate <code className="font-mono bg-[#F5F7FA] px-1 rounded border border-[#DCE7F3]">requirements.txt</code> or <code className="font-mono bg-[#F5F7FA] px-1 rounded border border-[#DCE7F3]">package.json</code> in this scan.
                      </p>
                    </div>
                  )
                  )}
                </div>
              )}

              {activeTab === 'attack-surface' && (
                <div className="space-y-6">
                  <AttackSurfaceGraph
                    graphData={attackSurfaceData}
                    loading={attackSurfaceLoading}
                    onNavigateVulnerabilities={() => setActiveTab('audit')}
                  />
                  <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-5">
                    <div className="flex items-center justify-between border-b border-[#DCE7F3] pb-4">
                      <div>
                        <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                          <Share2 className="w-5 h-5 text-[#527DA5]" />
                          Repository Attack Surface
                        </h2>
                        <p className="text-xs text-[#233E5D]/75 mt-1">
                          Exposure breakdown across secrets, containers, CI/CD pipelines, source code, and dependencies.
                        </p>
                      </div>
                      <button
                        onClick={() => setActiveTab('audit')}
                        className="px-3 py-1.5 bg-[#F5F7FA] hover:bg-[#DCE7F3]/50 border border-[#DCE7F3] text-xs font-semibold text-[#14243A] rounded-lg cursor-pointer"
                      >
                        Inspect All ({openFindings.length})
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
                      {[
                        { label: 'Secrets & Keys', count: openFindings.filter(f => (f.tool || '').toLowerCase() === 'gitleaks').length, desc: 'Exposed tokens & credentials' },
                        { label: 'Source Code (SAST)', count: openFindings.filter(f => (f.tool || '').toLowerCase() === 'semgrep').length, desc: 'Static security patterns' },
                        { label: 'Dependencies (SCA)', count: vulnDepsCount, desc: 'Vulnerable third-party libs' },
                        { label: 'Containers', count: openFindings.filter(f => (f.tool || '').toLowerCase() === 'hadolint').length, desc: 'Dockerfile hardening issues' },
                        { label: 'CI/CD Pipelines', count: openFindings.filter(f => (f.tool || '').toLowerCase() === 'actionlint').length, desc: 'Workflow permissions & triggers' },
                      ].map((surface, i) => (
                        <div key={i} className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4 flex flex-col justify-between gap-2">
                          <span className="text-[11px] font-bold text-[#233E5D] uppercase tracking-wider">{surface.label}</span>
                          <span className={`text-2xl font-bold font-mono ${surface.count > 0 ? 'text-red-600' : 'text-emerald-600'}`}>
                            {surface.count}
                          </span>
                          <span className="text-[11px] text-[#233E5D]/75">{surface.desc}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {activeScan.risk_assessment && (
                    <div className="bg-white border border-[#DCE7F3] p-6 rounded-xl shadow-sm space-y-4">
                      <h3 className="text-sm font-bold text-[#14243A] flex items-center gap-2 border-b border-[#DCE7F3] pb-3">
                        <Flame className="w-4 h-4 text-red-500" />
                        Threat Exposure &amp; Exploitation Vectors
                      </h3>
                      <MarkdownRenderer content={activeScan.risk_assessment.threat_scenario || activeScan.risk_assessment.summary} />
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'reports' && (
                <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-6">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#DCE7F3] pb-4">
                    <div>
                      <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                        <FileText className="w-5 h-5 text-[#527DA5]" />
                        Security Reports &amp; Exports
                      </h2>
                      <p className="text-xs text-[#233E5D]/75 mt-1">
                        Download executive audit reports or compare findings across historical scans.
                      </p>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <button
                        onClick={() => selectedReportMode === 'web' ? window.print() : handleDownloadExport('pdf')}
                        className="px-4 py-2 bg-[#527DA5] hover:bg-[#233E5D] text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                      >
                        <Download className="w-4 h-4" />
                        Download PDF
                      </button>
                    </div>
                  </div>

                  {/* Scanned Targets Selector (GitHub Repositories + Web Applications) */}
                  <div className="space-y-2">
                    <div className="text-[11px] font-bold uppercase tracking-wider text-[#527DA5]">
                      Select Scanned Report
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {history.map((s) => (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() => {
                            setSelectedReportMode('repo');
                            fetchScanDetail(s.id);
                          }}
                          className={`px-3 py-2 rounded-xl border text-left text-xs transition-all cursor-pointer ${
                            selectedReportMode === 'repo' && activeScan?.id === s.id
                              ? 'bg-[#DCE7F3]/70 border-[#527DA5] text-[#14243A] font-bold'
                              : 'bg-[#F5F7FA] border-[#DCE7F3] text-[#233E5D] hover:border-[#527DA5]/50'
                          }`}
                        >
                          <div className="flex items-center gap-1.5">
                            <GitBranch className="w-3.5 h-3.5 text-[#527DA5]" />
                            <span>{s.repo_name}</span>
                          </div>
                          <div className="text-[10px] opacity-75 mt-0.5">
                            GitHub Repo · Score {s.score ?? 100}/100 · {new Date(s.created_at).toLocaleDateString()}
                          </div>
                        </button>
                      ))}
                      {webScanResult && (
                        <button
                          type="button"
                          onClick={() => setSelectedReportMode('web')}
                          className={`px-3 py-2 rounded-xl border text-left text-xs transition-all cursor-pointer ${
                            selectedReportMode === 'web'
                              ? 'bg-[#DCE7F3]/70 border-[#527DA5] text-[#14243A] font-bold'
                              : 'bg-[#F5F7FA] border-[#DCE7F3] text-[#233E5D] hover:border-[#527DA5]/50'
                          }`}
                        >
                          <div className="flex items-center gap-1.5">
                            <Globe className="w-3.5 h-3.5 text-[#527DA5]" />
                            <span>{webScanResult.hostname || webScanResult.target_url}</span>
                          </div>
                          <div className="text-[10px] opacity-75 mt-0.5">
                            Web Application · Score {webScanResult.score}/100
                          </div>
                        </button>
                      )}
                    </div>
                  </div>

                  {selectedReportMode === 'web' && webScanResult ? (
                    <div className="space-y-4 border-t border-[#DCE7F3] pt-4">
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                        <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                          <div className="text-[10px] font-bold uppercase text-[#233E5D]/70">Web Posture Score</div>
                          <div className="text-2xl font-bold text-[#14243A] mt-1">{webScanResult.score}/100</div>
                        </div>
                        <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                          <div className="text-[10px] font-bold uppercase text-[#233E5D]/70">HTTP Status</div>
                          <div className="text-2xl font-bold text-[#14243A] mt-1">{webScanResult.status_code}</div>
                        </div>
                        <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                          <div className="text-[10px] font-bold uppercase text-[#233E5D]/70">TLS Protocol</div>
                          <div className="text-sm font-bold text-[#14243A] mt-2">{webScanResult.tls?.valid ? webScanResult.tls.protocol : 'Invalid / HTTP'}</div>
                        </div>
                        <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                          <div className="text-[10px] font-bold uppercase text-[#233E5D]/70">Total Findings</div>
                          <div className="text-2xl font-bold text-[#14243A] mt-1">{webScanResult.findings?.length || 0}</div>
                        </div>
                      </div>
                      <div className="space-y-2.5">
                        <h3 className="text-xs font-bold text-[#14243A] uppercase tracking-wider">Detailed Web Findings</h3>
                        {(webScanResult.findings || []).map((wf, i) => (
                          <div key={i} className="p-3.5 bg-[#F8FAFD] border border-[#DCE7F3] rounded-xl space-y-1.5 text-xs">
                            <div className="flex items-center justify-between">
                              <span className="font-bold text-[#14243A]">{wf.category}: {wf.title}</span>
                              {renderSeverityPill(wf.severity)}
                            </div>
                            <div className="font-mono text-[11px] text-[#233E5D]">Evidence: {wf.evidence}</div>
                            <div className="text-[#233E5D]"><span className="font-semibold">Remediation:</span> {wf.recommendation}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : activeScan ? (
                    <>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4">
                      <span className="text-[10px] font-bold uppercase tracking-wider text-[#233E5D]/75">Repository Score</span>
                      <div className="text-2xl font-bold text-[#14243A] mt-1">{activeScan.health_scores?.repo_score ?? 100} / 100</div>
                    </div>
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4">
                      <span className="text-[10px] font-bold uppercase tracking-wider text-[#233E5D]/75">Resolved / Remediated</span>
                      <div className="text-2xl font-bold text-emerald-700 mt-1">{fixedCount} finding{fixedCount === 1 ? '' : 's'}</div>
                    </div>
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4">
                      <span className="text-[10px] font-bold uppercase tracking-wider text-[#233E5D]/75">Accepted Risk / Ignored</span>
                      <div className="text-2xl font-bold text-[#233E5D] mt-1">{ignoredCount} finding{ignoredCount === 1 ? '' : 's'}</div>
                    </div>
                  </div>

                      {activeScan.risk_assessment?.summary && (
                        <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-5 space-y-2">
                          <span className="text-xs font-bold uppercase tracking-wider text-[#527DA5] block">Executive Summary</span>
                          <MarkdownRenderer content={activeScan.risk_assessment.summary} />
                        </div>
                      )}
                    </>
                  ) : null}
                </div>
              )}

            </div>
          )}

          {!loading && activeTab === 'workflows' && (
            <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-5">
              <div className="border-b border-[#DCE7F3] pb-4">
                <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                  <GitBranch className="w-5 h-5 text-[#527DA5]" />
                  Suggest CI/CD Workflow
                </h2>
                <p className="text-xs text-[#233E5D]/75 mt-1">
                  Automated GitHub Actions workflow recommendations validated against repository structure and scanner findings.
                </p>
              </div>
              {workflowPrBanner && (
                <div className="p-4 bg-emerald-50 border border-emerald-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                    <div>
                      <div className="text-xs font-bold text-[#14243A]">
                        Pull Request #{workflowPrBanner.pr_number} Created
                      </div>
                      <div className="text-[11px] text-[#233E5D]/80 mt-0.5">
                        Committed <code className="px-1 rounded bg-white border border-emerald-200 font-mono">{workflowPrBanner.filename}</code> on a dedicated feature branch.
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <a
                      href={workflowPrBanner.pr_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-colors"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      View Pull Request
                    </a>
                    <button
                      type="button"
                      onClick={() => setWorkflowPrBanner(null)}
                      className="p-1.5 text-[#233E5D]/60 hover:text-[#14243A] cursor-pointer"
                      title="Dismiss"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              )}
              {!activeScan ? (
                <div className="py-10 text-center text-xs text-[#233E5D]/75">
                  Scan a GitHub repository or ZIP archive first to analyze its CI/CD workflow requirements.
                </div>
              ) : (activeScan.optimized_workflows || []).length > 0 ? (
                <div className="space-y-4">
                  {activeScan.optimized_workflows.map((wf, idx) => (
                    <div key={idx} className="border border-[#DCE7F3] rounded-xl overflow-hidden">
                      <div className="px-4 py-2.5 bg-[#F5F7FA] border-b border-[#DCE7F3] flex items-center justify-between gap-2">
                        <span className="text-xs font-mono font-bold text-[#14243A]">{wf.filename || '.github/workflows/security.yml'}</span>
                        <div className="flex items-center gap-2">
                          <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                            Validated YAML
                          </span>
                          {activeScan.repo_url && (
                            <button
                              type="button"
                              onClick={async () => {
                                if (!githubAppConfigured && (!githubToken || !githubToken.trim())) {
                                  alert('Please save your GitHub PAT in Settings first.');
                                  return;
                                }
                                try {
                                  const res = await axios.post(
                                    `${API_BASE_URL}/api/scans/${activeScan.id}/push-workflow`,
                                    { filename: wf.filename || '.github/workflows/security.yml', content: wf.content },
                                    { headers: { ...headers, ...(githubToken?.trim() ? { 'X-GitHub-Token': githubToken.trim() } : {}) } }
                                  );
                                  setWorkflowPrBanner({
                                    pr_number: res.data.pr_number,
                                    pr_url: res.data.pr_url,
                                    filename: wf.filename || '.github/workflows/security.yml',
                                  });
                                } catch (err) {
                                  alert(err.response?.data?.detail || err.message || 'Failed to push workflow PR.');
                                }
                              }}
                              className="px-3 py-1 bg-[#527DA5] hover:bg-[#233E5D] text-white text-[11px] font-semibold rounded-lg cursor-pointer"
                            >
                              Create PR on GitHub
                            </button>
                          )}
                        </div>
                      </div>
                      <pre className="p-4 text-[11px] font-mono bg-[#F8FAFD] text-[#14243A] overflow-x-auto leading-relaxed">
                        {wf.content}
                      </pre>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="p-6 bg-emerald-50/60 border border-emerald-200 rounded-xl flex items-start gap-3">
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                  <div>
                    <div className="text-sm font-bold text-[#14243A]">No Additional Workflow Needed</div>
                    <p className="text-xs text-[#233E5D]/80 mt-1">
                      This project does not require a new CI/CD workflow generation, or its existing workflow configuration is already sufficient for the detected stack.
                    </p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Global Always-Available Views */}
          {!loading && activeTab === 'ml-studio' && (
            <MLStudio />
          )}

          {!loading && activeTab === 'ai-assistant' && (
            <div className="space-y-4">
              {verificationData && (
                <div className="bg-white border border-[#DCE7F3] rounded-xl p-4 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="w-9 h-9 rounded-lg bg-[#DCE7F3]/60 border border-[#527DA5]/30 flex items-center justify-center text-[#527DA5]">
                      <Workflow className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-bold text-[#14243A]">
                        Sandbox Verification Agent · {verificationData.verification_label || verificationData.status || 'IDLE'}
                      </div>
                      <div className="text-[11px] text-[#233E5D]/75">
                        {verificationData.total_applied || 0} verified patches • {verificationData.total_reverted || 0} reverted • {verificationData.published_prs?.length || 0} PR(s) published
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setIsVerificationModalOpen(true)}
                    className="px-3 py-1.5 bg-[#527DA5] hover:bg-[#233E5D] text-white text-xs font-semibold rounded-lg cursor-pointer shrink-0"
                  >
                    Inspect Agent Logs
                  </button>
                </div>
              )}
              <AIAssistantTab
                scanId={activeScan?.id}
                findingsContext={activeScan?.findings || []}
                repoName={activeScan?.repo_name}
                verificationContext={verificationData}
              />
            </div>
          )}

          {!loading && activeTab === 'repositories' && (
            <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#DCE7F3] pb-4">
                <div>
                  <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                    <GitBranch className="w-5 h-5 text-[#527DA5]" />
                    Audited Repositories ({history.length})
                  </h2>
                  <p className="text-xs text-[#233E5D]/75 mt-1">
                    Select any repository scan to inspect findings or start a new repository audit.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setIsNewScanModalOpen(true)}
                  className="px-3.5 py-2 bg-[#527DA5] hover:bg-[#233E5D] text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 cursor-pointer self-start sm:self-auto"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add Repository
                </button>
              </div>

              {history.length === 0 ? (
                <div className="py-12 text-center space-y-2">
                  <p className="text-sm font-semibold text-[#14243A]">No repositories scanned yet</p>
                  <p className="text-xs text-[#233E5D]/75">Click Add Repository to scan a public GitHub URL or ZIP archive.</p>
                </div>
              ) : (
                <div className="overflow-x-auto border border-[#DCE7F3] rounded-xl">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead className="bg-[#F5F7FA] border-b border-[#DCE7F3] text-[#233E5D] font-semibold">
                      <tr>
                        <th className="py-3 px-4">Repository</th>
                        <th className="py-3 px-4">Source</th>
                        <th className="py-3 px-4">Health Score</th>
                        <th className="py-3 px-4">Last Scanned</th>
                        <th className="py-3 px-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DCE7F3]/60">
                      {history.map((s) => (
                        <tr key={s.id} className={`transition-colors ${activeScan?.id === s.id ? 'bg-[#DCE7F3]/35' : 'hover:bg-[#F5F7FA]'}`}>
                          <td className="py-3 px-4 font-semibold text-[#14243A]">{s.repo_name}</td>
                          <td className="py-3 px-4 font-mono text-[11px] text-[#233E5D]/80 truncate max-w-[260px]">
                            {s.repo_url || 'ZIP Archive'}
                          </td>
                          <td className="py-3 px-4">
                            <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${
                              (s.score ?? 100) >= 80
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-amber-50 text-amber-700 border-amber-200'
                            }`}>
                              {s.score ?? 100} / 100
                            </span>
                          </td>
                          <td className="py-3 px-4 text-[#233E5D]/75">{new Date(s.created_at).toLocaleDateString()}</td>
                          <td className="py-3 px-4 text-right space-x-2">
                            <button
                              type="button"
                              onClick={() => { fetchScanDetail(s.id); setActiveTab('dashboard'); }}
                              className="px-2.5 py-1 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-[11px] font-semibold cursor-pointer"
                            >
                              Open
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDeleteScan(s.id)}
                              className="px-2.5 py-1 bg-white hover:bg-red-50 border border-[#DCE7F3] hover:border-red-200 text-[#233E5D] hover:text-red-600 rounded-lg text-[11px] font-semibold cursor-pointer"
                            >
                              Delete
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {!loading && activeTab === 'web-apps' && (
            <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#DCE7F3] pb-4">
                <div>
                  <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                    <Globe className="w-5 h-5 text-[#527DA5]" />
                    Web Application Vulnerability Assessment
                  </h2>
                  <p className="text-xs text-[#233E5D]/75 mt-1">
                    Black-box security testing for live websites: TLS, security headers, CORS, info disclosure, sensitive files, and asset discovery.
                  </p>
                </div>
              </div>

              <form onSubmit={runWebAssessment} className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4 space-y-3">
                <div className="flex flex-col sm:flex-row gap-3">
                  <input
                    type="text"
                    value={webScanUrl}
                    onChange={(e) => setWebScanUrl(e.target.value)}
                    placeholder="https://example.com"
                    className="flex-1 px-3.5 py-2 bg-white border border-[#DCE7F3] rounded-lg text-xs font-mono text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                  />
                  <button
                    type="submit"
                    disabled={webScanning || !webScanUrl.trim()}
                    className="px-4 py-2 bg-[#527DA5] hover:bg-[#233E5D] text-white text-xs font-semibold rounded-lg cursor-pointer disabled:opacity-50 shrink-0"
                  >
                    {webScanning ? 'Assessing Target...' : 'Start Assessment'}
                  </button>
                </div>
                <label className="flex items-center gap-2 text-[11px] text-[#233E5D] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={webScanAuth}
                    onChange={(e) => setWebScanAuth(e.target.checked)}
                    className="rounded border-[#DCE7F3]"
                  />
                  I confirm I own or am explicitly authorized to run passive security checks against this target URL.
                </label>
                {webScanError && (
                  <div className="p-2.5 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700">
                    {webScanError}
                  </div>
                )}
              </form>

              {!webScanResult ? (
                <div className="py-10 text-center space-y-2 border border-dashed border-[#DCE7F3] rounded-xl">
                  <p className="text-sm font-semibold text-[#14243A]">Enter any public website URL above to start a black-box assessment</p>
                  <p className="text-xs text-[#233E5D]/75">No source code or GitHub repository required. Private/internal IPs and metadata endpoints are blocked.</p>
                </div>
              ) : (
                <div className="space-y-5">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                      <div className="text-[10px] font-semibold text-[#233E5D]/70 uppercase">Posture Score</div>
                      <div className="text-xl font-bold font-mono text-[#14243A] mt-1">{webScanResult.score}/100</div>
                    </div>
                    <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                      <div className="text-[10px] font-semibold text-[#233E5D]/70 uppercase">HTTP Status</div>
                      <div className="text-xl font-bold font-mono text-[#14243A] mt-1">{webScanResult.status_code}</div>
                    </div>
                    <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                      <div className="text-[10px] font-semibold text-[#233E5D]/70 uppercase">TLS / SSL</div>
                      <div className="text-sm font-bold text-[#14243A] mt-1.5">{webScanResult.tls?.valid ? webScanResult.tls.protocol : 'Invalid / HTTP'}</div>
                    </div>
                    <div className="p-3.5 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl">
                      <div className="text-[10px] font-semibold text-[#233E5D]/70 uppercase">Findings</div>
                      <div className="text-xl font-bold font-mono text-[#14243A] mt-1">{webScanResult.findings?.length || 0}</div>
                    </div>
                  </div>

                  {webScanResult.assets && (
                    <div className="p-4 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl space-y-2">
                      <div className="text-xs font-bold text-[#14243A]">Discovered Assets &amp; Technologies</div>
                      <div className="flex flex-wrap gap-1.5">
                        {(webScanResult.assets.technologies || []).length > 0 ? (
                          webScanResult.assets.technologies.map((t, i) => (
                            <span key={i} className="px-2 py-0.5 bg-white border border-[#DCE7F3] rounded text-[11px] font-mono text-[#233E5D]">{t}</span>
                          ))
                        ) : (
                          <span className="text-[11px] text-[#233E5D]/70">No explicit server/framework banners exposed.</span>
                        )}
                      </div>
                      <div className="text-[11px] text-[#233E5D]/80">
                        Endpoints discovered: <span className="font-mono font-semibold">{webScanResult.assets.endpoints?.length || 0}</span> · Forms detected: <span className="font-mono font-semibold">{webScanResult.assets.forms?.length || 0}</span>
                      </div>
                    </div>
                  )}

                  {/* Cybersecurity Visual Analytics (First) */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
                    <div className="p-5 bg-[#F8FAFD] border border-[#DCE7F3] rounded-xl space-y-3">
                      <div className="text-xs font-bold text-[#14243A]">Severity Distribution</div>
                      {(() => {
                        const sevs = ['Critical', 'High', 'Medium', 'Low'];
                        const colors = { Critical: 'bg-red-500', High: 'bg-orange-500', Medium: 'bg-amber-500', Low: 'bg-sky-500' };
                        const counts = sevs.map((s) => ({
                          name: s,
                          count: (webScanResult.findings || []).filter((f) => f.severity === s).length,
                        }));
                        const maxC = Math.max(1, ...counts.map((c) => c.count));
                        return (
                          <div className="space-y-2.5">
                            {counts.map((c) => (
                              <div key={c.name} className="flex items-center gap-3 text-xs">
                                <span className="w-16 font-semibold text-[#233E5D]">{c.name}</span>
                                <div className="flex-1 h-2.5 bg-white rounded-full overflow-hidden border border-[#DCE7F3]">
                                  <div
                                    className={`h-full ${colors[c.name]}`}
                                    style={{ width: `${Math.round((c.count / maxC) * 100)}%` }}
                                  />
                                </div>
                                <span className="w-6 text-right font-mono font-bold text-[#14243A]">{c.count}</span>
                              </div>
                            ))}
                          </div>
                        );
                      })()}
                    </div>

                    <div className="p-5 bg-[#F8FAFD] border border-[#DCE7F3] rounded-xl space-y-3">
                      <div className="text-xs font-bold text-[#14243A]">Security Control Coverage</div>
                      {(() => {
                        const cats = ['SSL/TLS', 'Security Headers', 'CORS', 'Information Disclosure', 'Sensitive Exposure'];
                        return (
                          <div className="space-y-2">
                            {cats.map((cat) => {
                              const hits = (webScanResult.findings || []).filter((f) => f.category === cat).length;
                              return (
                                <div key={cat} className="flex items-center justify-between text-xs py-1 border-b border-[#DCE7F3]/60 last:border-0">
                                  <span className="text-[#233E5D] font-medium">{cat}</span>
                                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                                    hits === 0
                                      ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                      : 'bg-amber-50 text-amber-700 border border-amber-200'
                                  }`}>
                                    {hits === 0 ? 'Passed' : `${hits} Finding${hits > 1 ? 's' : ''}`}
                                  </span>
                                </div>
                              );
                            })}
                          </div>
                        );
                      })()}
                    </div>
                  </div>

                  {/* Web Vulnerability Intelligence Graph (Radial / Node-Edge SVG) */}
                  <div className="p-5 bg-[#0F172A] border border-[#1E293B] rounded-xl space-y-3 overflow-x-auto">
                    <div className="flex items-center justify-between">
                      <div className="text-xs font-bold text-white flex items-center gap-2">
                        <Share2 className="w-4 h-4 text-sky-400" />
                        Web Vulnerability Intelligence Graph
                      </div>
                      <span className="text-[10px] font-mono text-slate-400">
                        {webScanResult.hostname} · {(webScanResult.findings || []).length} findings mapped
                      </span>
                    </div>
                    {(() => {
                      const findings = (webScanResult.findings || []).slice(0, 6);
                      const cx = 360;
                      const cy = Math.max(150, findings.length * 28 + 40);
                      const svgH = cy * 2;
                      const sevStroke = { Critical: '#ef4444', High: '#f97316', Medium: '#f59e0b', Low: '#38bdf8' };
                      const leftNodes = [
                        { label: `HTTP ${webScanResult.status_code}`, sub: 'Status' },
                        { label: webScanResult.tls?.valid ? webScanResult.tls.protocol : 'No TLS', sub: 'Transport' },
                        { label: `${webScanResult.assets?.endpoints?.length || 0} Endpoints`, sub: 'Surface' },
                      ];
                      return (
                        <svg width="740" height={svgH} className="mx-auto block">
                          {leftNodes.map((ln, i) => {
                            const lx = 110;
                            const ly = cy + (i - 1) * 76;
                            return (
                              <g key={i}>
                                <path d={`M ${lx + 24} ${ly} C ${lx + 110} ${ly}, ${cx - 110} ${cy}, ${cx - 28} ${cy}`} fill="none" stroke="#334155" strokeWidth="1.5" />
                                <circle cx={lx} cy={ly} r="20" fill="#1E293B" stroke="#38BDF8" strokeWidth="2" />
                                <text x={lx} y={ly + 3} textAnchor="middle" fill="#E2E8F0" fontSize="9" fontWeight="bold">{ln.sub}</text>
                                <text x={lx} y={ly + 34} textAnchor="middle" fill="#94A3B8" fontSize="10">{ln.label}</text>
                              </g>
                            );
                          })}
                          {findings.map((wf, i) => {
                            const rx = 610;
                            const ry = 48 + i * ((svgH - 96) / Math.max(1, findings.length - 1 || 1));
                            const stroke = sevStroke[wf.severity] || '#38bdf8';
                            return (
                              <g key={i}>
                                <path d={`M ${cx + 28} ${cy} C ${cx + 120} ${cy}, ${rx - 120} ${ry}, ${rx - 24} ${ry}`} fill="none" stroke={stroke} strokeOpacity="0.55" strokeWidth="1.6" />
                                <circle cx={rx} cy={ry} r="18" fill="#1E293B" stroke={stroke} strokeWidth="2.2" />
                                <text x={rx} y={ry + 3} textAnchor="middle" fill="#F8FAFC" fontSize="8" fontWeight="bold">{wf.severity.toUpperCase()}</text>
                                <text x={rx + 28} y={ry + 3} textAnchor="start" fill="#CBD5E1" fontSize="10">{String(wf.title).slice(0, 26)}</text>
                              </g>
                            );
                          })}
                          <circle cx={cx} cy={cy} r="28" fill="#1E293B" stroke="#60A5FA" strokeWidth="3" />
                          <text x={cx} y={cy + 3} textAnchor="middle" fill="#FFFFFF" fontSize="10" fontWeight="bold">TARGET</text>
                          <text x={cx} y={cy + 44} textAnchor="middle" fill="#E2E8F0" fontSize="11" fontWeight="bold">{webScanResult.hostname}</text>
                        </svg>
                      );
                    })()}
                  </div>

                  {/* Web Vulnerability Findings (Below Graphs) */}
                  <div className="space-y-3">
                    <div className="text-xs font-bold text-[#14243A]">Web Vulnerability Findings ({webScanResult.findings?.length || 0})</div>
                    {(webScanResult.findings || []).map((wf, idx) => (
                      <div key={idx} className="p-4 bg-white border border-[#DCE7F3] rounded-xl space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="px-2 py-0.5 rounded bg-[#F5F7FA] border border-[#DCE7F3] text-[10px] font-semibold text-[#527DA5]">{wf.category}</span>
                            <span className="text-xs font-bold text-[#14243A]">{wf.title}</span>
                          </div>
                          {renderSeverityPill(wf.severity)}
                        </div>
                        <div className="text-[11px] font-mono bg-[#F8FAFD] border border-[#DCE7F3] rounded-lg p-2 text-[#233E5D] break-all">
                          Evidence: {wf.evidence}
                        </div>
                        <div className="text-xs text-[#233E5D]">
                          <span className="font-semibold text-[#14243A]">Recommendation: </span>{wf.recommendation}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {!loading && activeTab === 'settings' && (
            <div className="bg-white border border-[#DCE7F3] rounded-xl p-6 shadow-sm space-y-6">
              <div className="border-b border-[#DCE7F3] pb-4">
                <h2 className="text-base font-bold text-[#14243A] flex items-center gap-2">
                  <Settings className="w-5 h-5 text-[#527DA5]" />
                  Workspace Settings &amp; Integrations
                </h2>
                <p className="text-xs text-[#233E5D]/75 mt-1">
                  Configure GitHub automation tokens, Pull Request severity thresholds, and inspect local scanner binaries.
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-[#14243A] flex items-center gap-1.5">
                      <Lock className="w-4 h-4 text-[#527DA5]" />
                      GitHub Auto-Fix PAT
                    </span>
                    {githubToken && (
                      <button
                        type="button"
                        onClick={() => setGithubToken('')}
                        className="text-xs text-red-600 hover:text-red-700 font-semibold cursor-pointer"
                      >
                        Clear Token
                      </button>
                    )}
                  </div>
                  <input
                    type="password"
                    placeholder="ghp_xxxxxxxxxxxx"
                    className="w-full text-xs text-[#14243A] bg-white border border-[#DCE7F3] focus:border-[#527DA5] rounded-lg px-3 py-2 focus:outline-none placeholder-[#233E5D]/45 font-mono"
                    value={githubToken}
                    onChange={(e) => {
                      const val = e.target.value;
                      setGithubToken(val);
                      if (val.trim()) {
                        localStorage.setItem('sphere_github_pat', val.trim());
                      } else {
                        localStorage.removeItem('sphere_github_pat');
                      }
                    }}
                  />
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-[11px] text-[#233E5D]/75 leading-relaxed">
                      Saved locally in your browser so you don&apos;t have to re-enter it. Required for PR creation (<code className="px-1 rounded bg-white border border-[#DCE7F3]">Contents</code> &amp; <code className="px-1 rounded bg-white border border-[#DCE7F3]">Pull Requests</code> Read/Write). If your GitHub PAT rate limit is exceeded, wait for the hourly reset or use a fresh PAT.
                    </p>
                  </div>
                </div>

                <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-5 space-y-3">
                  <span className="text-xs font-bold text-[#14243A] flex items-center gap-1.5">
                    <Shield className="w-4 h-4 text-[#527DA5]" />
                    Pull Request Severity Policy
                  </span>
                  <select
                    value={prPolicy}
                    onChange={(e) => setPrPolicy(e.target.value)}
                    className="w-full bg-white border border-[#DCE7F3] rounded-lg px-3 py-2 text-xs font-semibold text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                  >
                    <option value="all">All Allowed</option>
                    <option value="medium">Medium &amp; Above</option>
                    <option value="high">High &amp; Critical</option>
                    <option value="critical">Critical Only</option>
                  </select>
                  <p className="text-[11px] text-[#233E5D]/75 leading-relaxed">
                    Controls which severity levels allow automated Pull Request generation.
                  </p>
                </div>
              </div>

              <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-[#14243A] flex items-center gap-1.5">
                    <Terminal className="w-4 h-4 text-emerald-600" />
                    Host CLI Scanner Tools ({activeToolsCount}/{activeToolsList.length || 8} Active)
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  {activeToolsList.map(([scanner, active]) => (
                    <div
                      key={scanner}
                      className="bg-white border border-[#DCE7F3] px-3 py-2 rounded-lg flex items-center justify-between text-xs"
                    >
                      <span className="capitalize text-[#14243A] font-semibold">{scanner}</span>
                      <span className={`w-2 h-2 rounded-full shrink-0 ${active ? 'bg-emerald-500' : 'bg-amber-500'}`} title={active ? 'Active' : 'Missing'} />
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-between border-t border-[#DCE7F3] pt-4 text-xs">
                <span className="text-[#233E5D] font-medium">{history.length} historical scan{history.length === 1 ? '' : 's'} stored in database</span>
                {history.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearAllScans}
                    className="px-3.5 py-2 bg-red-50 hover:bg-red-100 border border-red-200 text-red-700 font-semibold rounded-lg cursor-pointer transition-colors"
                  >
                    Clear All Scan History
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Null state when no active scan selected on scan-dependent tabs */}
          {!loading && !activeScan && !isGlobalTab && (
            <div className="bg-white border border-[#DCE7F3] rounded-2xl p-10 flex flex-col items-center justify-center text-center shadow-sm max-w-2xl mx-auto my-8 space-y-6">
                <div className="w-14 h-14 bg-[#DCE7F3]/60 rounded-full flex items-center justify-center border border-[#527DA5]/30">
                  <Shield className="w-7 h-7 text-[#527DA5]" />
                </div>
                <div>
                  <h3 className="font-bold text-xl text-[#14243A]">Ready to Scan Your Codebase</h3>
                  <p className="text-xs text-[#233E5D]/75 max-w-md mt-2 leading-relaxed">
                    Paste a public GitHub repository URL or upload a <code className="font-mono bg-[#F5F7FA] px-1 rounded border border-[#DCE7F3]">.zip</code> archive to run your security audit.
                  </p>
                </div>

                {/* Inline Onboarding Scan Launcher */}
                <div className="w-full max-w-lg bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4 space-y-3 text-left">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-[#233E5D]">
                      Start Security Audit
                    </span>
                    <div className="flex bg-white p-0.5 rounded-lg border border-[#DCE7F3] text-[11px]">
                      <button
                        type="button"
                        onClick={() => setScanInputMode('url')}
                        className={`px-2.5 py-1 rounded-md font-semibold transition-colors cursor-pointer ${
                          scanInputMode === 'url' ? 'bg-[#527DA5] text-white' : 'text-[#233E5D] hover:text-[#14243A]'
                        }`}
                      >
                        GitHub URL
                      </button>
                      <button
                        type="button"
                        onClick={() => setScanInputMode('zip')}
                        className={`px-2.5 py-1 rounded-md font-semibold transition-colors cursor-pointer ${
                          scanInputMode === 'zip' ? 'bg-[#527DA5] text-white' : 'text-[#233E5D] hover:text-[#14243A]'
                        }`}
                      >
                        ZIP Archive
                      </button>
                    </div>
                  </div>

                  {scanInputMode === 'url' ? (
                    <form onSubmit={handleUrlScan} className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="text"
                        className="flex-1 bg-white border border-[#DCE7F3] rounded-lg px-3 py-2 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none focus:border-[#527DA5]"
                        placeholder="https://github.com/user/repo"
                        value={repoUrl}
                        onChange={(e) => setRepoUrl(e.target.value)}
                      />
                      <button
                        type="submit"
                        disabled={loading || !repoUrl.trim()}
                        className="px-4 py-2 bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white font-semibold text-xs rounded-lg flex items-center justify-center gap-1.5 transition-all cursor-pointer shrink-0"
                      >
                        <Globe className="w-3.5 h-3.5" />
                        Scan Repo
                      </button>
                    </form>
                  ) : (
                    <form onSubmit={handleZipScan} className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="file"
                        accept=".zip"
                        className="flex-1 text-xs text-[#14243A] bg-white border border-[#DCE7F3] rounded-lg px-2.5 py-1.5 file:mr-2.5 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-[11px] file:font-semibold file:bg-[#527DA5] file:text-white hover:file:bg-[#233E5D]"
                        onChange={(e) => setZipFile(e.target.files[0])}
                      />
                      <button
                        type="submit"
                        disabled={loading || !zipFile}
                        className="px-4 py-2 bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white font-semibold text-xs rounded-lg flex items-center justify-center gap-1.5 transition-all cursor-pointer shrink-0"
                      >
                        <UploadCloud className="w-3.5 h-3.5" />
                        Scan ZIP
                      </button>
                    </form>
                  )}
                </div>
              </div>
          )}
        </main>
      </div>

      {/* New Security Audit Modal (Launched from Topbar + New Scan) */}
      {isNewScanModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#14243A]/60 backdrop-blur-sm">
          <div className="bg-white border border-[#DCE7F3] rounded-2xl w-full max-w-md overflow-hidden shadow-xl">
            <div className="p-5 border-b border-[#DCE7F3] flex items-center justify-between bg-[#F5F7FA]">
              <div className="flex items-center gap-2">
                <Plus className="w-5 h-5 text-[#527DA5]" />
                <h3 className="text-base font-bold text-[#14243A]">New Security Audit</h3>
              </div>
              <button
                onClick={() => setIsNewScanModalOpen(false)}
                className="text-[#233E5D]/60 hover:text-[#14243A] p-1 rounded-lg focus:outline-none cursor-pointer"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-5">
              {/* URL / ZIP Switcher */}
              <div className="flex bg-[#F5F7FA] p-1 rounded-xl border border-[#DCE7F3] text-xs">
                <button
                  type="button"
                  onClick={() => setScanInputMode('url')}
                  className={`flex-1 py-2 rounded-lg font-semibold transition-colors cursor-pointer ${
                    scanInputMode === 'url' ? 'bg-[#527DA5] text-white shadow-sm' : 'text-[#233E5D] hover:text-[#14243A]'
                  }`}
                >
                  GitHub URL
                </button>
                <button
                  type="button"
                  onClick={() => setScanInputMode('zip')}
                  className={`flex-1 py-2 rounded-lg font-semibold transition-colors cursor-pointer ${
                    scanInputMode === 'zip' ? 'bg-[#527DA5] text-white shadow-sm' : 'text-[#233E5D] hover:text-[#14243A]'
                  }`}
                >
                  ZIP Archive
                </button>
              </div>

              {scanInputMode === 'url' ? (
                <form onSubmit={handleUrlScan} className="space-y-4">
                  <div>
                    <label className="text-xs font-semibold text-[#14243A] block mb-1.5">
                      Public GitHub Repository URL
                    </label>
                    <input
                      type="text"
                      className="w-full bg-white border border-[#DCE7F3] rounded-xl px-3.5 py-2.5 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none focus:border-[#527DA5]"
                      placeholder="https://github.com/user/repo"
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loading || !repoUrl.trim()}
                    className="w-full bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white font-semibold text-xs py-2.5 rounded-xl flex items-center justify-center gap-2 transition-all cursor-pointer"
                  >
                    <Globe className="w-4 h-4" />
                    Scan Repository
                  </button>
                </form>
              ) : (
                <form onSubmit={handleZipScan} className="space-y-4">
                  <div>
                    <label className="text-xs font-semibold text-[#14243A] block mb-1.5">
                      Project Archive (.zip)
                    </label>
                    <input
                      type="file"
                      accept=".zip"
                      className="w-full text-xs text-[#14243A] bg-white border border-[#DCE7F3] rounded-xl px-3 py-2 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-[#527DA5] file:text-white hover:file:bg-[#233E5D]"
                      onChange={(e) => setZipFile(e.target.files[0])}
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loading || !zipFile}
                    className="w-full bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-white font-semibold text-xs py-2.5 rounded-xl flex items-center justify-center gap-2 transition-all cursor-pointer"
                  >
                    <UploadCloud className="w-4 h-4" />
                    Scan ZIP Archive
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      )}

      {/* M4: Verification Modal */}
      <VerificationModal
        isOpen={isVerificationModalOpen}
        onClose={() => setIsVerificationModalOpen(false)}
        verificationData={verificationData}
        onDownloadPatch={handleDownloadPatch}
        scanId={activeScan?.id}
        selectedFixIds={selectedFixIds}
        onToggleSelectFix={handleToggleSelectFix}
        onSelectAllFixes={handleSelectAllFixes}
      />

      {/* Module P2: Scan Comparison / Diff Modal */}
      {isDiffModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#14243A]/60 backdrop-blur-sm">
          <div className="bg-white border border-[#DCE7F3] rounded-2xl w-full max-w-2xl max-h-[90vh] overflow-hidden flex flex-col shadow-xl">
            <div className="p-5 border-b border-[#DCE7F3] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <GitCompare className="w-5 h-5 text-[#527DA5]" />
                <h3 className="text-base font-bold text-[#14243A]">Compare Scan Reports</h3>
              </div>
              <button
                onClick={() => setIsDiffModalOpen(false)}
                className="text-[#233E5D]/60 hover:text-[#14243A] p-1 rounded-lg focus:outline-none"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="text-xs font-semibold text-[#14243A] block mb-1">Base Scan (Earlier)</label>
                  <select
                    value={diffBaseScanId}
                    onChange={(e) => setDiffBaseScanId(e.target.value)}
                    className="w-full bg-white border border-[#DCE7F3] rounded-xl px-3 py-2 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                  >
                    {history.map((s) => (
                      <option key={s.id} value={s.id}>
                        #{s.id} - Score: {s.score} ({new Date(s.created_at).toLocaleDateString()})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-xs font-semibold text-[#14243A] block mb-1">Target Scan (Later)</label>
                  <select
                    value={diffTargetScanId}
                    onChange={(e) => setDiffTargetScanId(e.target.value)}
                    className="w-full bg-white border border-[#DCE7F3] rounded-xl px-3 py-2 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                  >
                    {history.map((s) => (
                      <option key={s.id} value={s.id}>
                        #{s.id} - Score: {s.score} ({new Date(s.created_at).toLocaleDateString()})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <button
                onClick={handleFetchDiff}
                disabled={diffLoading || !diffBaseScanId || !diffTargetScanId}
                className="w-full py-2.5 px-4 bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-50 text-xs font-semibold text-white rounded-xl transition-all flex items-center justify-center gap-2 cursor-pointer"
              >
                {diffLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <GitCompare className="w-4 h-4" />}
                Run Scan Comparison
              </button>

              {diffError && (
                <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs">
                  {diffError}
                </div>
              )}

              {diffResult && (
                <div className="space-y-4 pt-2">
                  <div className="grid grid-cols-3 gap-3 text-center">
                    <div className="bg-[#F5F7FA] border border-[#DCE7F3] p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-[#233E5D]/75 block">Score Progression</span>
                      <span className="text-sm font-bold font-mono text-[#14243A]">
                        {diffResult.score_comparison.base_score} → {diffResult.score_comparison.target_score}
                      </span>
                      <span className={`text-[10px] font-bold block ${diffResult.score_comparison.score_delta >= 0 ? 'text-emerald-600' : 'text-red-600'}`}>
                        {diffResult.score_comparison.score_delta >= 0 ? '+' : ''}{diffResult.score_comparison.score_delta} pts
                      </span>
                    </div>

                    <div className="bg-emerald-50 border border-emerald-200 p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-emerald-700 block">Fixed Findings</span>
                      <span className="text-xl font-bold font-mono text-emerald-700">
                        {diffResult.summary.fixed_count}
                      </span>
                      <span className="text-[10px] text-emerald-600 block">Remediated</span>
                    </div>

                    <div className="bg-red-50 border border-red-200 p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-red-700 block">New Findings</span>
                      <span className="text-xl font-bold font-mono text-red-700">
                        {diffResult.summary.new_count}
                      </span>
                      <span className="text-[10px] text-red-600 block">Introduced</span>
                    </div>
                  </div>

                  {diffResult.fixed_findings?.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="text-xs font-bold text-emerald-700 uppercase tracking-wider">Fixed Findings ({diffResult.fixed_findings.length})</h4>
                      <div className="max-h-40 overflow-y-auto space-y-1 pr-1">
                        {diffResult.fixed_findings.map((f, i) => (
                          <div key={i} className="text-[11px] p-2 rounded-lg bg-emerald-50 border border-emerald-200 flex items-center justify-between text-[#14243A]">
                            <span className="truncate pr-2">{f.file} - {f.rule_id || f.type}</span>
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-emerald-100 text-emerald-700 shrink-0">FIXED</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {diffResult.new_findings?.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="text-xs font-bold text-red-700 uppercase tracking-wider">New Findings ({diffResult.new_findings.length})</h4>
                      <div className="max-h-40 overflow-y-auto space-y-1 pr-1">
                        {diffResult.new_findings.map((f, i) => (
                          <div key={i} className="text-[11px] p-2 rounded-lg bg-red-50 border border-red-200 flex items-center justify-between text-[#14243A]">
                            <span className="truncate pr-2">{f.file} - {f.rule_id || f.type}</span>
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-red-100 text-red-700 shrink-0">NEW</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Module P2: False Positive / Accepted Risk Reason Modal */}
      {ignoreModalFinding && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#14243A]/60 backdrop-blur-sm">
          <div className="bg-white border border-[#DCE7F3] rounded-2xl w-full max-w-md overflow-hidden shadow-xl">
            <div className="p-5 border-b border-[#DCE7F3] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-amber-500" />
                <h3 className="text-base font-bold text-[#14243A]">Document Accepted Risk</h3>
              </div>
              <button
                onClick={() => setIgnoreModalFinding(null)}
                className="text-[#233E5D]/60 hover:text-[#14243A] p-1 rounded-lg focus:outline-none"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSubmitIgnore} className="p-6 space-y-4">
              <div className="text-xs text-[#233E5D] space-y-1">
                <p><strong>Rule:</strong> {ignoreModalFinding.rule_id || ignoreModalFinding.type}</p>
                <p><strong>Target:</strong> {ignoreModalFinding.file} (Line {ignoreModalFinding.line ?? 1})</p>
                <p className="text-[#233E5D]/70 italic">Excluded findings are omitted from health deductions and can be reverted at any time.</p>
              </div>

              <div>
                <label className="text-xs font-semibold text-[#14243A] block mb-1">Classification</label>
                <select
                  value={ignoreStatus}
                  onChange={(e) => setIgnoreStatus(e.target.value)}
                  className="w-full bg-white border border-[#DCE7F3] rounded-xl px-3 py-2 text-xs text-[#14243A] focus:outline-none focus:border-[#527DA5]"
                >
                  <option value="accepted_risk">Accepted Business / Operational Risk</option>
                  <option value="false_positive">Confirmed Scanner False Positive</option>
                </select>
              </div>

              <div>
                <label className="text-xs font-semibold text-[#14243A] block mb-1">Audit Justification / Reason</label>
                <textarea
                  required
                  rows={3}
                  value={ignoreReason}
                  onChange={(e) => setIgnoreReason(e.target.value)}
                  placeholder="e.g. Internal utility script with no internet exposure; credential rotation scheduled in Q3."
                  className="w-full bg-white border border-[#DCE7F3] rounded-xl p-3 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none focus:border-[#527DA5]"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setIgnoreModalFinding(null)}
                  className="px-4 py-2 rounded-xl border border-[#DCE7F3] text-xs font-semibold text-[#233E5D] hover:text-[#14243A] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isIgnoreSubmitting}
                  className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-600 text-xs font-bold text-white transition-colors flex items-center gap-1.5 cursor-pointer"
                >
                  {isIgnoreSubmitting ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : null}
                  Confirm Exclude
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
