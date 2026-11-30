import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { 
  ShieldAlert, LogOut, Terminal, UploadCloud, Globe, RefreshCw, 
  CheckCircle2, XCircle, Info, ExternalLink, Calendar, ChevronRight, MessageSquare, GitBranch,
  Trash2, FileText, Layers, Sun, Moon, Lock, Sparkles, Flame,
  Download, GitCompare, History, AlertTriangle, Cpu
} from 'lucide-react';
import YAMLDiff from './YAMLDiff';
import AIAssistantTab from './AIAssistantTab';
import MarkdownRenderer from './MarkdownRenderer';
import PlanStepper from './PlanStepper';
import VerificationModal from './VerificationModal';
import MLStudio from './MLStudio';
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
      <span className="inline-flex items-center gap-1 text-[9px] text-slate-500 font-mono">
        <span className="w-1 h-1 bg-slate-500 rounded-full animate-ping" />
        Checking CI...
      </span>
    );
  }
  
  if (status === 'success') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 font-mono text-[9px] font-bold">
        ✓ Build Passing
      </span>
    );
  }
  
  if (status === 'failure') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-500/10 border border-red-500/20 text-red-400 font-mono text-[9px] font-bold">
        ✗ Build Failing
      </span>
    );
  }
  
  if (status === 'pending') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-yellow-500/10 border border-yellow-500/20 text-yellow-400 font-mono text-[9px] font-bold">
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

  const applySecurityFix = async (originalIndex) => {
    if (!activeScan) return;
    if (!githubToken || !githubToken.trim()) {
      alert("Please provide your GitHub Personal Access Token in the sidebar first to commit codebase fixes!");
      return;
    }
    setApplyingFix(originalIndex);
    try {
      const response = await axios.post(
        `${API_BASE_URL}/api/scans/${activeScan.id}/apply-fix`,
        { 
          finding_index: originalIndex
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
      if (err.response?.status === 403 || detailMsg.toLowerCase().includes("permission") || detailMsg.toLowerCase().includes("token access required") || detailMsg.includes("403")) {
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

  // Filter findings by severity
  const filteredFindings = activeScan?.findings?.filter(f => 
    severityFilter === 'All' ? true : f.severity === severityFilter
  ) || [];

  return (
    <div className="min-h-screen bg-[#070b15] text-slate-100 flex flex-col">
      {/* Top Navbar */}
      <header className="bg-[#0f172a]/80 backdrop-blur-md border-b border-slate-800 py-4 px-6 sticky top-0 z-40 flex items-center justify-between">
        <div className="flex items-center gap-8">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 bg-gradient-to-tr from-indigo-500 to-purple-500 rounded-xl flex items-center justify-center shadow-lg shadow-indigo-500/25">
              <Terminal className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-bold text-lg leading-none">Sphere</h1>
              <p className="text-[10px] text-slate-400 mt-1">Logged in as {username}</p>
            </div>
          </div>

          {/* Navigation Tabs */}
          <nav className="flex items-center gap-1 bg-slate-950/40 p-1 border border-slate-800/80 rounded-xl">
            <button
              onClick={() => setActiveTab('dashboard')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'dashboard'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <Terminal className="w-4 h-4" />
              Security Overview
            </button>
            <button
              onClick={() => setActiveTab('remediation')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'remediation'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <Sparkles className="w-4 h-4" />
              Remediation Pipeline
            </button>
            <button
              onClick={() => setActiveTab('audit')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'audit'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <ShieldAlert className="w-4 h-4" />
              Vulnerability Audit
            </button>
            <button
              onClick={() => setActiveTab('workflows')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'workflows'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <GitBranch className="w-4 h-4" />
              Workflow Optimizer
            </button>
            <button
              onClick={() => setActiveTab('dependencies')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'dependencies'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <Layers className="w-4 h-4" />
              Dependency Audit
            </button>
            <button
              onClick={() => setActiveTab('ml-studio')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'ml-studio'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <Cpu className="w-4 h-4" />
              ML Intelligence
            </button>
            <button
              onClick={() => setActiveTab('ai-assistant')}
              className={`px-4 py-2 rounded-lg text-xs sm:text-sm font-bold flex items-center gap-1.5 transition-all ${
                activeTab === 'ai-assistant'
                  ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                  : 'text-slate-200 hover:text-white font-semibold'
              }`}
            >
              <MessageSquare className="w-4 h-4" />
              AI Security Assistant
            </button>
          </nav>
        </div>

         <div className="flex items-center gap-3">
           <button
             type="button"
             onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
             className="p-2 bg-slate-900 border border-slate-800 text-indigo-400 hover:text-indigo-300 rounded-xl flex items-center justify-center transition-all cursor-pointer focus:outline-none no-print"
           >
             {theme === 'light' ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
           </button>
           <button 
             onClick={onLogout}
             className="px-4 py-2 text-xs bg-slate-900 border border-slate-800 hover:border-red-900/40 text-slate-400 hover:text-red-300 rounded-xl flex items-center gap-1.5 transition-all focus:outline-none no-print"
           >
             <LogOut className="w-4 h-4" />
             Logout
           </button>
         </div>
       </header>

      {/* Reconnecting / Service Transition Banner */}
      {!backendHealthy && (
        <div className="bg-amber-500/15 border-b border-amber-500/30 px-6 py-2.5 flex items-center justify-between text-amber-300 text-xs sm:text-sm">
          <div className="flex items-center gap-2">
            <RefreshCw className="w-4 h-4 text-amber-400 flex-shrink-0 animate-spin" />
            <span>
              <strong>Connecting to Sphere Server:</strong> Reconnecting to backend at{' '}
              <code className="bg-amber-950/60 px-1.5 py-0.5 rounded text-amber-200">{API_BASE_URL}</code>.
              During automated redeployments or disk re-attachment, services experience a brief transition gap (~15–30s).
            </span>
          </div>
          <button
            onClick={checkBackendHealth}
            className="px-2.5 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded text-xs font-semibold transition"
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 max-w-[1600px] w-full mx-auto p-6">
        <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        
        {/* Left Column: Repository Submission & Scanner Configs */}
        <div className="space-y-6 xl:col-span-1 no-print">
          {/* URL Scan Form */}
          <div className="bg-[#0f172a] border border-slate-800/80 rounded-2xl p-5 shadow-xl">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400 mb-4 flex items-center gap-2">
              <Globe className="w-4 h-4 text-indigo-400" />
              Scan Repository URL
            </h3>
            <form onSubmit={handleUrlScan} className="space-y-3">
              <input
                type="text"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-indigo-500 transition-colors"
                placeholder="https://github.com/user/repo"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
              />
              <button
                type="submit"
                disabled={loading || !repoUrl.trim()}
                className="w-full bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold text-xs py-2.5 rounded-xl shadow-lg shadow-indigo-600/10 flex items-center justify-center gap-2 active:scale-95 transition-all"
              >
                Scan URL
              </button>
            </form>
          </div>

          {/* ZIP File Scan Form */}
          <div className="bg-[#0f172a] border border-slate-800/80 rounded-2xl p-5 shadow-xl">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-400 mb-4 flex items-center gap-2">
              <UploadCloud className="w-4 h-4 text-purple-400" />
              Upload Code ZIP
            </h3>
            <form onSubmit={handleZipScan} className="space-y-3">
              <input
                type="file"
                accept=".zip"
                className="w-full text-xs text-slate-400 bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 file:mr-3 file:py-1 file:px-2.5 file:rounded-md file:border-0 file:text-[10px] file:font-semibold file:bg-slate-800 file:text-slate-200 file:hover:bg-slate-700"
                onChange={(e) => setZipFile(e.target.files[0])}
              />
              <button
                type="submit"
                disabled={loading || !zipFile}
                className="w-full bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-xs py-2.5 rounded-xl shadow-lg shadow-purple-600/10 flex items-center justify-center gap-2 active:scale-95 transition-all"
              >
                Scan ZIP Package
              </button>
            </form>
          </div>

          {/* GitHub Auto-Fix Integration Widget */}
          <div className="bg-gradient-to-b from-slate-900/60 to-[#0f172a] border border-slate-800/80 rounded-2xl p-5 shadow-xl relative overflow-hidden shadow-indigo-950/5">
            <div className="absolute top-0 right-0 w-16 h-16 bg-indigo-500/5 rounded-full blur-lg pointer-events-none" />
            
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
              <Globe className="w-4 h-4 text-indigo-400 animate-pulse" />
              GitHub Auto-Fix
            </h3>
            
            <p className="text-[11px] text-slate-300 mb-3.5 leading-relaxed">
              Provide a Personal Access Token (PAT) to commit patches. Fine-grained tokens require: click <strong className="text-white font-semibold">Edit</strong> ➔ <strong className="text-white font-semibold">Repository permissions</strong> ➔ enable <code className="px-1 py-0.5 bg-indigo-500/15 border border-indigo-500/25 text-indigo-200 text-[10px] rounded font-mono font-semibold">Contents (Read/Write)</code> and <code className="px-1 py-0.5 bg-indigo-500/15 border border-indigo-500/25 text-indigo-200 text-[10px] rounded font-mono font-semibold">Workflows (Read/Write)</code>.
            </p>
            
            <div className="space-y-3">
              <div className="relative">
                <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                <input
                  type="password"
                  placeholder="ghp_xxxxxxxxxxxx"
                  className="w-full text-xs text-white bg-slate-950/80 border border-slate-750 focus:border-indigo-500 rounded-xl pl-10 pr-4 py-2 focus:outline-none placeholder-slate-500 font-mono"
                  value={githubToken}
                  onChange={(e) => setGithubToken(e.target.value)}
                />
              </div>
              {githubToken && (
                <button
                  type="button"
                  onClick={() => setGithubToken('')}
                  className="w-full text-[11px] font-bold text-red-300 hover:text-red-200 bg-red-950/30 hover:bg-red-950/40 border border-red-900/40 hover:border-red-900/60 py-1.5 rounded-xl transition-all focus:outline-none cursor-pointer flex items-center justify-center gap-1.5 active:scale-98"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Clear Access Token
                </button>
              )}
            </div>
          </div>

          {/* Scanner Host Status Dashboard */}
          <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-5 shadow-xl">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200 mb-3 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-400" />
              Host CLI Tools Check
            </h3>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(scannerStatus).map(([scanner, active]) => (
                <div key={scanner} className="bg-slate-950/50 p-2 border border-slate-800 rounded-xl flex items-center justify-between">
                  <span className="font-semibold capitalize text-slate-200 text-xs">{scanner}</span>
                  {active ? (
                    <span className="flex items-center gap-1 text-[10px] font-bold text-emerald-300 bg-emerald-500/15 px-2 py-0.5 rounded-full border border-emerald-500/25">
                      Active
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 text-[10px] font-bold text-amber-300 bg-amber-500/15 px-2 py-0.5 rounded-full border border-amber-500/25">
                      Missing
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* History Lists */}
          <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-5 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Audit Logs
              </h3>
              {history.length > 0 && (
                <button
                  onClick={handleClearAllScans}
                  className="text-xs text-red-400 hover:text-red-300 font-bold hover:underline transition-colors focus:outline-none cursor-pointer"
                >
                  Clear All
                </button>
              )}
            </div>
            {loadingHistory ? (
              <p className="text-xs sm:text-sm text-slate-300 font-medium">Loading audit history...</p>
            ) : history.length === 0 ? (
              <p className="text-xs sm:text-sm text-slate-300 italic font-medium">No repositories scanned yet.</p>
            ) : (
              <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
                {history.map((scan) => (
                  <div
                    key={scan.id}
                    className="w-full bg-slate-950/60 hover:bg-slate-900 border border-slate-750 hover:border-slate-650 rounded-xl p-3 flex items-center justify-between transition-all group no-print"
                  >
                    <button
                      onClick={() => fetchScanDetail(scan.id)}
                      className="text-left flex-1 min-w-0 focus:outline-none cursor-pointer"
                    >
                      <h4 className="text-xs sm:text-sm font-bold text-white truncate pr-2 hover:text-indigo-400 transition-colors">
                        {scan.repo_name}
                      </h4>
                      <p className="text-xs text-slate-300 mt-1 flex items-center gap-1 font-medium">
                        <Calendar className="w-3.5 h-3.5" />
                        {new Date(scan.created_at).toLocaleDateString()}
                      </p>
                    </button>
                    <div className="flex items-center gap-2 shrink-0">
                      <div className="flex gap-1 items-center bg-slate-900 px-2.5 py-1 rounded-lg border border-slate-700 text-xs">
                        <span className="font-bold text-indigo-300">{scan.score}</span>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteScan(scan.id);
                        }}
                        className="p-1 hover:bg-red-500/10 text-slate-500 hover:text-red-400 rounded-lg transition-all focus:outline-none"
                        title="Delete log entry"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Active Presentation Dashboard */}
        <div className="xl:col-span-3 space-y-6">
          
          {/* Scan Loader State */}
          {loading && (
            <div className="bg-indigo-600/5 border border-indigo-500/20 rounded-2xl p-6 flex flex-col items-center justify-center gap-4">
              <RefreshCw className="w-8 h-8 text-indigo-500 animate-spin" />
              <div className="text-center">
                <p className="text-sm font-semibold text-indigo-300">Scanning in progress</p>
                <p className="text-[10px] text-indigo-400 font-mono mt-0.5">Progress: {progressPercent}%</p>
              </div>
              
              {/* Progress Bar Container */}
              <div className="w-full max-w-md bg-slate-800/80 rounded-full h-1.5 overflow-hidden border border-slate-700/30">
                <div 
                  className="bg-indigo-500 h-1.5 rounded-full transition-all duration-500 ease-out"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>

              <p className="text-xs text-slate-400 italic text-center max-w-md">{statusMsg || "Triggering orchestrator pipeline..."}</p>
            </div>
          )}

          {error && (
            <div className="bg-red-950/40 border border-red-800 text-red-300 text-xs rounded-2xl p-4">
              {error}
            </div>
          )}

          {/* Active Scan Detail Display */}
          {!loading && activeScan && (
            <div className="space-y-6">
              
              {/* Print-Only Header: Visible only during browser printing */}
              <div className="print-block border-b border-slate-300 pb-4 mb-6">
                <h1 className="text-xl font-bold text-slate-900">Sphere - DevSecOps Security Audit</h1>
                <p className="text-xs text-slate-600 mt-2 leading-relaxed">
                  <strong>Audited Target:</strong> {activeScan.repo_url || activeScan.repo_name}
                </p>
                <p className="text-[10px] text-slate-400 mt-1">
                  Report generated on {activeScan.created_at ? new Date(activeScan.created_at).toLocaleString() : new Date().toLocaleString()}
                </p>
              </div>
              
              {/* Premium Printable Header Bar */}
              <div className="flex justify-between items-center bg-slate-900/60 border border-slate-800 p-5 rounded-2xl shadow-lg no-print">
                <div className="flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h2 className="text-lg sm:text-xl font-bold text-white flex items-center gap-2.5">
                      <Terminal className="w-5 h-5 text-indigo-400" />
                      Security Report
                    </h2>
                    {activeScan.repo_name && (
                      <span className="px-3 py-1 bg-indigo-500/20 border border-indigo-500/30 text-indigo-200 text-xs font-bold rounded-lg font-mono truncate max-w-[280px]">
                        {activeScan.repo_name}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-300 mt-1.5 font-medium">
                    Generated on {activeScan.created_at ? new Date(activeScan.created_at).toLocaleString() : new Date().toLocaleString()}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2.5 no-print-btn">
                  {history.length > 1 && (
                    <button
                      onClick={handleOpenDiffModal}
                      className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 hover:border-slate-600 text-xs font-bold text-white rounded-xl flex items-center gap-1.5 transition-all shadow-sm focus:outline-none cursor-pointer"
                      title="Compare scan findings against previous runs"
                    >
                      <GitCompare className="w-3.5 h-3.5 text-indigo-400" />
                      Diff Scans
                    </button>
                  )}
                  <button
                    onClick={() => handleDownloadExport('pdf')}
                    className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 hover:border-slate-600 text-xs font-bold text-white rounded-xl flex items-center gap-1.5 transition-all shadow-sm focus:outline-none cursor-pointer"
                    title="Export PDF Report"
                  >
                    <Download className="w-3.5 h-3.5 text-emerald-400" />
                    PDF
                  </button>
                </div>
              </div>

              {/* Module: Dedicated Remediation Pipeline Tab */}
              {activeTab === 'remediation' && (
                <div className="space-y-6">
                  {/* M4: Plan Stepper (Phases 1-6) */}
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

              {/* M4: Published PRs & GitHub CI Status Tracking Card */}
              {verificationData?.published_prs?.length > 0 && (
                <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
                  <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between border-b border-slate-800/80 pb-4 gap-3">
                    <div className="flex items-center gap-2.5">
                      <GitBranch className="w-4 h-4 text-indigo-400" />
                      <h3 className="text-sm font-semibold text-slate-100">
                        Published Pull Requests & GitHub Actions CI Status
                      </h3>
                      <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-indigo-500/10 border border-indigo-500/20 text-indigo-300 font-mono">
                        {verificationData.published_prs.length} PR{verificationData.published_prs.length !== 1 ? 's' : ''}
                      </span>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="text-[11px] text-slate-500 hidden sm:inline">
                        Polling active during session
                      </span>
                      <button
                        onClick={handleManualRefreshCI}
                        disabled={isRefreshingCI}
                        className="px-3 py-1.5 bg-slate-900 hover:bg-slate-850 border border-slate-750 text-slate-200 text-xs font-medium rounded-xl flex items-center gap-1.5 transition-all shadow-sm"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${isRefreshingCI ? 'animate-spin text-indigo-400' : 'text-slate-400'}`} />
                        Refresh CI
                      </button>
                    </div>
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
                        <div key={idx} className="bg-slate-950/70 border border-slate-850 p-4 rounded-xl flex flex-col justify-between gap-3">
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="px-2 py-0.5 bg-slate-900 border border-slate-800 rounded text-[10px] font-mono text-indigo-300 font-semibold uppercase">
                                {pr.group}
                              </span>
                              <span className={`px-2 py-0.5 rounded text-[10px] font-medium border ${
                                pr.draft
                                  ? 'bg-amber-500/10 text-amber-300 border-amber-500/20'
                                  : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                              }`}>
                                {pr.draft ? 'Draft PR' : 'Ready for Review'}
                              </span>
                            </div>
                            <h4 className="text-xs font-semibold text-slate-200 font-mono truncate">
                              Branch: {pr.branch}
                            </h4>
                            <p className="text-[11px] text-slate-400">
                              {pr.commit_count || 1} verified commit(s) chained via Git Data API
                            </p>
                          </div>

                          <div className="flex items-center justify-between border-t border-slate-900 pt-3">
                            <div>
                              {isPassing && (
                                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-[10px] font-semibold">
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  CI Passing
                                </span>
                              )}
                              {isFailing && (
                                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-red-500/10 border border-red-500/30 text-red-400 font-mono text-[10px] font-semibold">
                                  <XCircle className="w-3.5 h-3.5" />
                                  CI Failing
                                </span>
                              )}
                              {isRunning && (
                                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-blue-400 font-mono text-[10px] font-semibold animate-pulse">
                                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                  CI Running
                                </span>
                              )}
                              {isPending && (
                                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-yellow-500/10 border border-yellow-500/30 text-yellow-400 font-mono text-[10px] font-semibold">
                                  Queued / Pending
                                </span>
                              )}
                              {isNeverStarted && (
                                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400 font-mono text-[10px] font-medium">
                                  Not Started
                                </span>
                              )}
                            </div>

                            {pr.pr_url && (
                              <a
                                href={pr.pr_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="px-3 py-1 bg-indigo-600 hover:bg-indigo-550 text-white rounded-lg text-xs font-medium flex items-center gap-1 shadow-sm transition-all"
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
                  <div className="bg-gradient-to-r from-indigo-950/40 via-purple-950/30 to-slate-900 border border-indigo-500/20 rounded-2xl p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 shadow-lg">
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 rounded-xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400 shrink-0">
                        <Sparkles className="w-5 h-5" />
                      </div>
                      <div>
                        <h4 className="text-sm font-bold text-slate-100">6-Phase Automated Remediation Pipeline</h4>
                        <p className="text-xs text-slate-400">Step-by-step fix orchestration, sandboxed verification, diff inspection, and draft PR publishing.</p>
                      </div>
                    </div>
                    <button
                      onClick={() => setActiveTab('remediation')}
                      className="px-4 py-2 bg-indigo-650 hover:bg-indigo-600 text-white rounded-xl text-xs font-bold transition-all shadow-md flex items-center gap-1.5 shrink-0 cursor-pointer focus:outline-none"
                    >
                      Open Remediation Page <ChevronRight className="w-4 h-4" />
                    </button>
                  </div>

                  {/* Health Score Summary Row */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                    {/* Repository score */}
                    <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl flex items-center gap-4 shadow-lg">
                      <div className="w-16 h-16 rounded-full border-4 border-indigo-500 flex items-center justify-center shrink-0">
                        <span className="text-xl font-bold text-slate-100">{activeScan.health_scores?.repo_score ?? 100}</span>
                      </div>
                      <div>
                        <h3 className="font-bold text-slate-100">Repository Health</h3>
                        <p className="text-xs text-slate-400 mt-1">Consolidated security risk grading</p>
                      </div>
                    </div>

                    {/* Pipeline Score */}
                    {activeScan.health_scores?.pipeline_score != null ? (
                      <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl flex items-center gap-4 shadow-lg">
                        <div className="w-16 h-16 rounded-full border-4 border-purple-500 flex items-center justify-center shrink-0">
                          <span className="text-xl font-bold text-slate-100">{activeScan.health_scores.pipeline_score}</span>
                        </div>
                        <div>
                          <h3 className="font-bold text-slate-100">Pipeline Health</h3>
                          <p className="text-xs text-slate-400 mt-1">CI/CD YAML configuration score</p>
                        </div>
                      </div>
                    ) : (
                      <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl flex items-center gap-4 shadow-lg">
                        <div className="w-16 h-16 rounded-full border-4 border-slate-800 flex items-center justify-center shrink-0">
                          <span className="text-sm font-bold text-slate-500 font-mono">N/A</span>
                        </div>
                        <div>
                          <h3 className="font-bold text-slate-100">Pipeline Health</h3>
                          <p className="text-xs text-slate-400 mt-1">No CI/CD workflows detected</p>
                        </div>
                      </div>
                    )}

                    {/* Total Alerts Count */}
                    <div className="bg-slate-900/60 border border-slate-800 p-5 rounded-2xl flex items-center gap-4 shadow-lg">
                      <div className="w-16 h-16 bg-red-500/10 border border-red-500/20 text-red-500 rounded-full flex items-center justify-center shrink-0">
                        <ShieldAlert className="w-8 h-8" />
                      </div>
                      <div>
                        <h3 className="font-bold text-slate-100">{activeScan.findings?.length ?? 0} Alerts</h3>
                        <p className="text-xs text-slate-400 mt-1">Vulnerabilities detected across manifests</p>
                      </div>
                    </div>
                  </div>



                  {/* Module P2: Scan History & Score-Over-Time Timeline */}
                  {history.length > 1 && (
                    <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-5 shadow-lg space-y-3">
                      <div className="flex items-center justify-between border-b border-slate-850 pb-2">
                        <div className="flex items-center gap-2">
                          <History className="w-4 h-4 text-indigo-400" />
                          <h4 className="text-sm font-bold text-slate-200">Repository Health Score Over Time</h4>
                        </div>
                        <span className="text-[10px] text-slate-400 font-mono">
                          {history.length} scans tracked
                        </span>
                      </div>
                      <div className="flex items-center gap-3 overflow-x-auto py-2">
                        {[...history].reverse().map((s) => (
                          <div
                            key={s.id}
                            onClick={() => fetchScanDetail(s.id)}
                            className={`cursor-pointer px-3.5 py-2.5 rounded-xl border text-center transition-all min-w-[100px] flex-shrink-0 ${
                              s.id === activeScan.id
                                ? 'bg-indigo-950/40 border-indigo-500/50 text-indigo-200 shadow-md'
                                : 'bg-slate-950/40 border-slate-800 hover:border-slate-700 text-slate-400'
                            }`}
                          >
                            <span className="text-lg font-bold font-mono block text-slate-100">{s.score ?? 100}</span>
                            <span className="text-[9px] text-slate-500 block truncate mt-0.5">
                              {new Date(s.created_at).toLocaleDateString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* AI Explanation & Attack Scenario Section */}
                  {activeScan.health_scores?.repo_score === 100 ? (
                    <div className="bg-emerald-950/15 border border-emerald-900/30 p-8 rounded-2xl text-center flex flex-col items-center gap-4 my-2 shadow-lg shadow-emerald-950/5">
                      <div className="w-14 h-14 bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 rounded-full flex items-center justify-center shadow-lg shadow-emerald-500/5 animate-pulse">
                        <CheckCircle2 className="w-8 h-8" />
                      </div>
                      <div>
                        <h3 className="text-base font-bold text-emerald-400">Repository Security Fully Hardened!</h3>
                        <p className="text-xs text-slate-400 mt-1.5 max-w-lg mx-auto leading-relaxed">
                          Great job! No package vulnerabilities, static code issues, or leaked secret credentials were found in your codebase. Your repository is in excellent condition!
                        </p>
                      </div>
                    </div>
                  ) : activeScan.risk_assessment ? (
                    <div className="bg-gradient-to-br from-[#0f172a]/90 via-[#070b15]/95 to-[#0f172a]/95 border border-slate-800/80 p-6 rounded-2xl shadow-xl relative overflow-hidden">
                      {/* Red glow highlight spot */}
                      <div className="absolute top-0 right-0 w-36 h-36 bg-red-500/5 rounded-full blur-[80px] pointer-events-none" />
                      
                      <div className="flex justify-between items-center mb-5 pb-3.5 border-b border-slate-800/60">
                        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-2">
                          <Flame className="w-4 h-4 text-red-500 animate-pulse" />
                          AI Threat Scenario Analysis
                        </h3>
                        <span className="px-2 py-0.5 bg-red-500/10 border border-red-500/20 text-red-400 text-[9px] font-bold rounded font-mono uppercase tracking-wider">
                          Risk Assessment
                        </span>
                      </div>
                      
                      <div className="text-[13px] leading-relaxed text-slate-300">
                        <MarkdownRenderer content={activeScan.risk_assessment.summary} />
                      </div>
                      
                      {activeScan.risk_assessment.threat_scenario && (
                        <div className="mt-6 bg-slate-950/40 border border-red-500/10 hover:border-red-500/20 p-5 rounded-xl transition-all relative">
                          <div className="absolute top-3 right-3 flex items-center gap-1.5 text-[8px] font-mono text-red-500/60 uppercase tracking-widest">
                            <span className="w-1.5 h-1.5 bg-red-500 rounded-full animate-ping" />
                            Attack Vector Simulation
                          </div>
                          
                          <h4 className="text-xs font-bold text-red-400 mb-3 flex items-center gap-1.5">
                            <ShieldAlert className="w-4 h-4 text-red-500" />
                            Attacker Exploitation Lifecycle
                          </h4>
                          
                          <div className="pl-0.5 border-l border-slate-800/40 space-y-4">
                            <MarkdownRenderer 
                              content={activeScan.risk_assessment.threat_scenario} 
                              className="text-slate-400" 
                              badgeColor="red"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  ) : null}
                </>
              )}

              {activeTab === 'audit' && (
                <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-6 shadow-xl">
                  <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center border-b border-slate-800 pb-4 mb-4 gap-3">
                    <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
                      Vulnerability Audit Details
                    </h3>
                    
                    <div className="flex flex-wrap items-center gap-3 w-full sm:w-auto">
                      {/* PR Severity Policy Selector */}
                      <div className="flex items-center gap-1.5 bg-slate-900/90 border border-slate-800 rounded-xl px-2.5 py-1.5 shadow-inner">
                        <Lock className="w-3.5 h-3.5 text-indigo-400" />
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">PR Policy:</span>
                        <select
                          value={prPolicy}
                          onChange={(e) => setPrPolicy(e.target.value)}
                          className="bg-transparent text-xs font-semibold text-slate-200 focus:outline-none cursor-pointer pr-1"
                        >
                          <option value="all" className="bg-[#0f172a] text-slate-200">Manual (User Selected / All Allowed)</option>
                          <option value="medium" className="bg-[#0f172a] text-slate-200">Medium & Above Only</option>
                          <option value="high" className="bg-[#0f172a] text-slate-200">High & Critical Only</option>
                          <option value="critical" className="bg-[#0f172a] text-slate-200">Critical Only</option>
                        </select>
                      </div>

                      {/* Severity Filters */}
                      <div className="flex gap-1">
                        {['All', 'Critical', 'High', 'Medium', 'Low'].map(sev => (
                          <button
                            key={sev}
                            type="button"
                            onClick={() => setSeverityFilter(sev)}
                            className={`px-2.5 py-1.5 text-[10px] font-bold rounded-xl border transition-all ${
                              severityFilter === sev 
                                ? 'bg-indigo-600 text-white border-indigo-500 shadow shadow-indigo-600/10' 
                                : 'bg-slate-900 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
                            }`}
                          >
                            {sev}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  {filteredFindings.length === 0 ? (
                    <p className="text-xs text-slate-500 italic py-6 text-center">No vulnerabilities found matching filter criteria.</p>
                  ) : (
                    <div className="space-y-4">
                      {filteredFindings.map((finding, idx) => (
                        <div 
                          key={idx} 
                          className={`p-4 rounded-xl flex flex-col md:flex-row justify-between items-start md:items-center gap-4 transition-all ${
                            finding.fixed 
                              ? 'bg-emerald-950/10 border border-emerald-500/30' 
                              : 'bg-slate-950/40 border border-slate-850 hover:border-slate-800'
                          }`}
                        >
                          <div className="space-y-2 flex-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className={`px-2 py-0.5 rounded-full text-[9px] font-extrabold uppercase border ${
                                finding.severity === 'Critical' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                                finding.severity === 'High' ? 'bg-orange-500/10 text-orange-400 border-orange-500/20' :
                                finding.severity === 'Medium' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                                'bg-blue-500/10 text-blue-400 border-blue-500/20'
                              }`}>
                                {finding.severity}
                              </span>
                              {finding.score_gain !== undefined && finding.score_gain > 0 && (
                                <span className="px-2 py-0.5 bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 rounded-full text-[9px] font-bold">
                                  Up to +{finding.score_gain} Score Gain
                                </span>
                              )}
                              {finding.cvss_score && (
                                <span className="px-2 py-0.5 bg-purple-500/15 border border-purple-500/30 text-purple-300 rounded-full text-[9px] font-mono font-bold">
                                  CVSS {finding.cvss_score}
                                </span>
                              )}
                              <span className="px-2 py-0.5 bg-slate-900 border border-slate-800 text-slate-400 rounded-full text-[9px] font-semibold">
                                {finding.tool?.toUpperCase()}
                              </span>
                              <span className="px-2 py-0.5 bg-slate-900 border border-slate-800 text-indigo-400 rounded-full text-[9px] font-bold">
                                Line {finding.line ?? 1}
                              </span>
                              <span className="text-[10px] text-slate-400 font-mono" title={finding.file}>
                                {finding.file}
                              </span>

                              {/* Module P2: False positive / accepted risk badge and action */}
                              {finding.is_ignored ? (
                                <div className="flex items-center gap-1.5">
                                  <span className="px-2 py-0.5 bg-amber-500/15 border border-amber-500/30 text-amber-300 rounded-full text-[9px] font-bold">
                                    Accepted Risk ({finding.ignore_reason || 'Documented'})
                                  </span>
                                  <button
                                    onClick={() => handleUnignoreFinding(finding.fingerprint || finding.id)}
                                    className="text-[10px] text-amber-400 hover:text-amber-300 underline font-semibold focus:outline-none cursor-pointer"
                                    title="Restore finding to scoring"
                                  >
                                    Revert
                                  </button>
                                </div>
                              ) : (
                                <button
                                  onClick={() => handleOpenIgnoreModal(finding)}
                                  className="px-2 py-0.5 text-[9px] font-medium text-slate-400 hover:text-slate-200 bg-slate-900 border border-slate-700 hover:border-slate-600 rounded-full transition-colors focus:outline-none cursor-pointer"
                                  title="Mark this finding as accepted risk or false positive"
                                >
                                  Mark False Positive
                                </button>
                              )}
                            </div>
                            
                            <h4 className="font-bold text-sm text-slate-200">
                              {finding.type} {finding.cve !== "N/A" && `(${finding.cve})`}
                            </h4>

                            {/* CWE / CVE Links */}
                            <div className="flex items-center gap-3 flex-wrap text-[10px]">
                              {finding.cve_link && finding.cve && finding.cve !== "N/A" && (
                                <a
                                  href={finding.cve_link}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-indigo-400 hover:text-indigo-300 underline flex items-center gap-1 font-mono font-semibold"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  {finding.cve}
                                </a>
                              )}
                              {finding.cwe && (
                                finding.cwe_link ? (
                                  <a
                                    href={finding.cwe_link}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-indigo-400 hover:text-indigo-300 underline flex items-center gap-1 font-mono font-semibold"
                                  >
                                    <ExternalLink className="w-3 h-3" />
                                    {finding.cwe}
                                  </a>
                                ) : (
                                  <span className="text-slate-400 font-mono">{finding.cwe}</span>
                                )
                              )}
                            </div>
                            
                            {finding.code_snippet && (
                              <div className="mt-2 bg-slate-950 p-2.5 rounded-lg border border-slate-900 font-mono text-[10px] text-slate-300 break-all leading-normal no-print">
                                <span className="text-slate-500 font-sans font-bold block mb-1 uppercase tracking-wider text-[9px]">Affected Code Line:</span>
                                <code>{finding.code_snippet}</code>
                              </div>
                            )}
                            
                            <div className="relative text-sm text-slate-400 leading-relaxed">
                              <div className={`transition-all duration-300 overflow-hidden relative ${
                                expandedFindings[idx] ? 'max-h-none' : 'max-h-24 pb-6'
                              }`}>
                                <MarkdownRenderer 
                                  content={capitalizeSentences(finding.description)} 
                                  className="text-slate-400" 
                                  marginClass="my-0.5" 
                                />
                                {!expandedFindings[idx] && finding.description && finding.description.length > 250 && (
                                  <div className="absolute bottom-0 left-0 right-0 h-10 bg-gradient-to-t from-[#0b1222] via-[#0b1222]/80 to-transparent pointer-events-none" />
                                )}
                              </div>
                              {finding.description && finding.description.length > 250 && (
                                <button
                                  onClick={() => toggleExpandFinding(idx)}
                                  className="text-indigo-400 hover:text-indigo-300 font-bold text-xs mt-1.5 focus:outline-none transition-colors"
                                >
                                  {expandedFindings[idx] ? 'See Less' : 'See More'}
                                </button>
                              )}
                            </div>

                            {/* Scanner metadata guidance */}
                            {finding.why_it_matters && (
                              <div className="bg-slate-900/60 border border-slate-800/80 rounded-lg p-2.5 text-[11px] space-y-0.5">
                                <span className="font-bold text-indigo-400 block text-[10px] uppercase tracking-wide">
                                  Why this matters (Scanner metadata):
                                </span>
                                <p className="leading-relaxed text-slate-300">{finding.why_it_matters}</p>
                              </div>
                            )}

                            {finding.how_to_fix_manually && (
                              <div className="bg-slate-900/60 border border-slate-800/80 rounded-lg p-2.5 text-[11px] space-y-0.5">
                                <span className="font-bold text-emerald-400 block text-[10px] uppercase tracking-wide">
                                  How to fix manually (Scanner remediation):
                                </span>
                                <p className="leading-relaxed text-slate-300">{finding.how_to_fix_manually}</p>
                              </div>
                            )}
                          </div>

                          {(finding.fix_suggestion || finding.suggested_fix || finding.how_to_fix_manually || finding.auto_fixable) && (
                            <div className="md:max-w-xs w-full bg-slate-900/60 p-3 rounded-lg border border-slate-800/80 text-xs text-indigo-200 shrink-0 flex flex-col justify-between">
                              <div>
                                <span className="font-bold block text-indigo-400 mb-1">Recommendation:</span>
                                <MarkdownRenderer content={capitalizeSentences(finding.fix_suggestion || finding.suggested_fix || finding.how_to_fix_manually || "Automated fix available.")} className="text-indigo-200" marginClass="my-0.5" />
                              </div>
                              <div className="mt-3 border-t border-slate-800/40 pt-2.5">
                                {finding.fixed ? (
                                  <>
                                    <span className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-950/40 border border-emerald-900/40 text-emerald-400 rounded-lg text-xs font-bold w-full justify-center mb-2.5">
                                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                                      PR Created
                                    </span>
                                    <div className="bg-emerald-950/15 border border-emerald-900/30 p-2.5 rounded-lg text-[10px] text-emerald-300 leading-normal">
                                      <span className="font-bold block text-emerald-400 mb-1 uppercase tracking-wider text-[9px]">Fix Details:</span>
                                      <p className="mb-1.5 text-slate-400">Patched in codebase and Pull Request submitted to GitHub:</p>
                                      {finding.pr_url && (
                                        <div className="flex flex-col gap-1.5 mb-2">
                                          <a
                                            href={finding.pr_url}
                                            target="_blank"
                                            rel="noopener noreferrer"
                                            className="inline-flex items-center gap-1.5 px-3 py-1 bg-indigo-600 hover:bg-indigo-550 border border-indigo-500/20 hover:border-indigo-500/40 text-[10px] font-bold text-slate-100 rounded-lg transition-all shadow focus:outline-none w-full justify-center"
                                          >
                                            <ExternalLink className="w-3 h-3" />
                                            View Pull Request
                                          </a>
                                          <div className="flex justify-center">
                                            <GitHubBranchStatus 
                                              repoUrl={activeScan?.repo_url} 
                                              branchName={finding.branch_name} 
                                              githubToken={githubToken} 
                                            />
                                          </div>
                                        </div>
                                      )}
                                      <div className="bg-slate-950/60 p-2 rounded font-mono text-[9px] text-slate-400 border border-emerald-950/50 mb-1.5 break-all">
                                        <span className="text-red-400/90 font-bold">- {finding.original_block}</span>
                                        <div className="h-px bg-slate-800/20 my-1" />
                                        <span className="text-emerald-400 font-bold">+ {finding.patched_block}</span>
                                      </div>
                                      <p className="text-slate-400 leading-relaxed italic">
                                        {finding.fix_suggestion || finding.suggested_fix || "Code hardened to resolve vulnerability."}
                                      </p>
                                    </div>

                                    {finding.pr_number && (
                                      <div className="mt-2.5 pt-2 border-t border-slate-800/80 space-y-2">
                                        {finding.pr_merged || prMergeStatus[finding.pr_number]?.merged ? (
                                          <div className="flex items-center gap-1.5 py-1.5 px-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-emerald-400 text-[10px] font-bold justify-center">
                                            <CheckCircle2 className="w-3.5 h-3.5" />
                                            <span>Merged to Main (Squash)</span>
                                          </div>
                                        ) : (
                                          <div className="flex flex-col gap-1.5">
                                            <button
                                              onClick={() => handleMergePr(finding.pr_number)}
                                              disabled={mergingPr === finding.pr_number}
                                              className="w-full py-1.5 px-3 bg-emerald-600 hover:bg-emerald-550 border border-emerald-500/30 text-white rounded-lg text-[10px] font-bold flex items-center justify-center gap-1.5 transition-all active:scale-95 cursor-pointer shadow-sm disabled:opacity-50"
                                            >
                                              {mergingPr === finding.pr_number ? (
                                                <>
                                                  <RefreshCw className="w-3 h-3 animate-spin text-white" />
                                                  <span>Merging PR #{finding.pr_number}...</span>
                                                </>
                                              ) : (
                                                <>
                                                  <GitBranch className="w-3 h-3 text-emerald-200" />
                                                  <span>Merge PR #{finding.pr_number} (Squash)</span>
                                                </>
                                              )}
                                            </button>

                                            {prMergeStatus[finding.pr_number]?.error && (
                                              <div className="bg-red-950/20 border border-red-500/30 p-2 rounded-lg text-[9px] text-red-300 space-y-1.5">
                                                <p className="leading-tight">{prMergeStatus[finding.pr_number].error}</p>
                                                <button
                                                  onClick={() => handleSyncPrBranch(finding.pr_number)}
                                                  disabled={syncingPr === finding.pr_number}
                                                  className="py-1 px-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded text-[9px] font-bold flex items-center gap-1 transition-all"
                                                >
                                                  <RefreshCw className={`w-2.5 h-2.5 ${syncingPr === finding.pr_number ? 'animate-spin' : ''}`} />
                                                  Sync Branch with Main
                                                </button>
                                              </div>
                                            )}
                                          </div>
                                        )}
                                      </div>
                                    )}
                                  </>
                                ) : (
                                  (() => {
                                    const severityWeights = { 'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0 };
                                    const policyThresholds = { 'all': 0, 'medium': 2, 'high': 3, 'critical': 4 };
                                    const findingWeight = severityWeights[finding.severity] ?? 2;
                                    const threshold = policyThresholds[prPolicy] ?? 0;
                                    const allowed = findingWeight >= threshold;

                                    if (!allowed) {
                                      return (
                                        <button
                                          disabled
                                          title={`Auto-fix restricted: severity (${finding.severity}) is below current PR Policy (${prPolicy.toUpperCase()}).`}
                                          className="w-full py-1.5 px-3 bg-slate-950/80 border border-slate-800 text-slate-500 rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 cursor-not-allowed focus:outline-none"
                                        >
                                          <Lock className="w-3.5 h-3.5 text-slate-600" />
                                          Below Policy Threshold
                                        </button>
                                      );
                                    }

                                    return (
                                      <div className="space-y-2 w-full">
                                        {finding.ci_safety && (
                                          <div className={`p-2 rounded-lg border text-[10px] ${
                                            finding.ci_safety.risk_level === 'HIGH_RISK'
                                              ? 'bg-red-950/25 border-red-500/40 text-red-300'
                                              : finding.ci_safety.risk_level === 'MODERATE_RISK'
                                              ? 'bg-yellow-950/25 border-yellow-500/40 text-yellow-300'
                                              : 'bg-emerald-950/25 border-emerald-500/40 text-emerald-300'
                                          }`}>
                                            <div className="flex items-center justify-between font-bold">
                                              <span className="flex items-center gap-1">
                                                <Cpu className="w-3 h-3 text-indigo-400" />
                                                ML CI Safety:
                                              </span>
                                              <span className="font-mono">
                                                {(finding.ci_safety.ci_pass_probability * 100).toFixed(0)}% Pass Likelihood
                                              </span>
                                            </div>
                                            <p className="text-[9px] text-slate-400 mt-1 leading-tight font-sans">
                                              {finding.ci_safety.recommendation}
                                            </p>
                                          </div>
                                        )}
                                        <button
                                          onClick={() => {
                                            const originalIndex = activeScan.findings.findIndex(f => f === finding);
                                            applySecurityFix(originalIndex);
                                          }}
                                          disabled={applyingFix !== null}
                                          title="Create a feature branch and submit a GitHub Pull Request for this fix"
                                          className="w-full py-2 px-3 bg-indigo-600 hover:bg-indigo-550 border border-indigo-500/30 text-white rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 transition-all active:scale-95 cursor-pointer focus:outline-none shadow-sm"
                                        >
                                          {applyingFix === activeScan.findings.findIndex(f => f === finding) ? (
                                            <>
                                              <RefreshCw className="w-3.5 h-3.5 animate-spin text-white" />
                                              Submitting PR...
                                            </>
                                          ) : (
                                            <>
                                              <GitBranch className="w-3.5 h-3.5 text-indigo-200" />
                                              <span>Create Pull Request</span>
                                            </>
                                          )}
                                        </button>
                                      </div>
                                    );
                                  })()
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'workflows' && (
                <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-6 shadow-xl min-h-[500px]">
                  <h2 className="text-base font-bold text-slate-100 mb-6 flex items-center gap-2 border-b border-slate-800 pb-3">
                    <GitBranch className="w-5 h-5 text-indigo-400" />
                    AI GitHub Actions Workflow Optimizer
                  </h2>
                  {(!activeScan?.optimized_workflows || activeScan.optimized_workflows.length === 0) && activeScan?.health_scores?.pipeline_score == null ? (
                    <div className="flex flex-col items-center justify-center text-center py-16">
                      <div className="w-14 h-14 bg-slate-900 rounded-full flex items-center justify-center mb-4 border border-slate-800">
                        <GitBranch className="w-6 h-6 text-slate-500" />
                      </div>
                      <h3 className="font-bold text-sm text-slate-200">No CI/CD Workflows in this Repository</h3>
                      <p className="text-xs text-slate-400 max-w-md mt-2 leading-relaxed">
                        This repository does not contain GitHub Actions workflow files (<code className="font-mono text-slate-300">.github/workflows/</code> was not found).
                      </p>
                      <p className="text-xs text-slate-500 max-w-md mt-1.5 leading-relaxed">
                        CI/CD workflow YAML files are only needed if your project actively uses GitHub Actions to run automated tests or builds on push/PR. Sphere does not enforce or require workflows for repositories that do not need them.
                      </p>
                    </div>
                  ) : activeScan?.optimized_workflows && activeScan.optimized_workflows.length > 0 ? (
                    <YAMLDiff 
                      workflowData={activeScan.optimized_workflows[0]} 
                      scanId={activeScan.id}
                      githubToken={githubToken}
                    />
                  ) : (
                    <div className="bg-emerald-950/15 border border-emerald-900/30 rounded-2xl p-8 text-center flex flex-col items-center gap-4 my-2 shadow-lg shadow-emerald-950/5">
                      <div className="w-14 h-14 bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 rounded-full flex items-center justify-center shadow-lg shadow-emerald-500/5">
                        <CheckCircle2 className="w-8 h-8" />
                      </div>
                      <div>
                        <h3 className="text-base font-bold text-emerald-400">CI/CD Workflows Fully Secure!</h3>
                        <p className="text-xs text-slate-400 mt-1.5 max-w-lg mx-auto leading-relaxed">
                          Your active GitHub Actions workflows in <code className="font-mono text-slate-300">.github/workflows/</code> are fully secure and optimized! They use secure 40-character commit SHAs and least-privilege permissions.
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'ai-assistant' && (
                <AIAssistantTab 
                  scanId={activeScan?.id}
                  findingsContext={activeScan?.findings || []} 
                  repoName={activeScan?.repo_name}
                  verificationContext={verificationData}
                />
              )}

              {activeTab === 'ml-studio' && (
                <MLStudio />
              )}

              {activeTab === 'dependencies' && (
                <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-6 shadow-xl min-h-[500px]">
                  <h2 className="text-base font-bold text-slate-100 mb-6 flex items-center gap-2 border-b border-slate-800 pb-3">
                    <Layers className="w-5 h-5 text-indigo-400" />
                    Software Composition Analysis (SCA) - Dependency Audit
                  </h2>
                  
                  {activeScan?.dependencies && activeScan.dependencies.length > 0 ? (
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
                          {/* Dependency Audit Stats Header */}
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                            <div className="bg-slate-950/40 border border-slate-850 p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Total Scanned</span>
                              <span className="text-lg font-bold text-slate-200 mt-1">{activeScan.dependencies.length}</span>
                            </div>
                            <div className="bg-emerald-950/10 border border-emerald-900/20 p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Secure Packages</span>
                              <span className="text-lg font-bold text-emerald-400 mt-1">{activeScan.dependencies.filter(d => !d.is_vulnerable).length}</span>
                            </div>
                            <div className="bg-red-950/10 border border-red-900/20 p-4 rounded-xl flex flex-col">
                              <span className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Vulnerable Packages</span>
                              <span className="text-lg font-bold text-red-400 mt-1">{activeScan.dependencies.filter(d => d.is_vulnerable).length}</span>
                            </div>
                          </div>

                          {/* Control Bar (Search & Filter) */}
                          <div className="flex flex-col sm:flex-row justify-between items-center gap-4 mb-5 pb-5 border-b border-slate-800/60 no-print w-full">
                            <div className="flex gap-2 w-full sm:w-auto">
                              {[
                                { value: 'all', label: 'All' },
                                { value: 'vulnerable', label: 'Vulnerable' },
                                { value: 'secure', label: 'Secure' }
                              ].map(f => (
                                <button
                                  key={f.value}
                                  type="button"
                                  onClick={() => setDepFilter(f.value)}
                                  className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all focus:outline-none flex-1 sm:flex-initial text-center cursor-pointer ${
                                    depFilter === f.value
                                      ? 'bg-indigo-600 text-white border border-indigo-500 shadow shadow-indigo-650/10'
                                      : 'bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200'
                                  }`}
                                >
                                  {f.label}
                                </button>
                              ))}
                            </div>
                            <div className="relative w-full sm:max-w-xs">
                              <input
                                type="text"
                                placeholder="Search packages..."
                                className="w-full text-xs text-slate-300 bg-slate-950/60 border border-slate-800 focus:border-indigo-500 rounded-xl px-4 py-2 focus:outline-none"
                                value={depSearch}
                                onChange={(e) => setDepSearch(e.target.value)}
                              />
                            </div>
                          </div>

                          {filteredDeps.length === 0 ? (
                            <p className="text-xs text-slate-500 italic py-12 text-center">No dependencies found matching filter criteria.</p>
                          ) : (
                            <div className="overflow-x-auto">
                              <table className="w-full text-left text-xs border-collapse">
                                <thead>
                                  <tr className="border-b border-slate-800 text-slate-400 font-semibold bg-slate-900/40">
                                    <th className="p-3">Package Name</th>
                                    <th className="p-3">Ecosystem</th>
                                    <th className="p-3">Scanned Version</th>
                                    <th className="p-3 text-center">Status</th>
                                    <th className="p-3">Advisory / CVE</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {filteredDeps.map((dep, idx) => (
                                    <tr key={idx} className="border-b border-slate-800/60 hover:bg-slate-900/30 transition-colors">
                                      <td className="p-3 font-semibold text-slate-200">{dep.name}</td>
                                      <td className="p-3">
                                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                          dep.ecosystem === 'npm' ? 'bg-green-950/40 text-green-400 border border-green-900/30' : 'bg-blue-950/40 text-blue-400 border border-blue-900/30'
                                        }`}>
                                          {dep.ecosystem}
                                        </span>
                                      </td>
                                      <td className="p-3 font-mono text-slate-400">{dep.version}</td>
                                      <td className="p-3 text-center">
                                        {dep.is_vulnerable ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-red-950/40 text-red-400 border border-red-900/30">
                                            <XCircle className="w-3 h-3" />
                                            Vulnerable
                                          </span>
                                        ) : (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-950/40 text-emerald-400 border border-emerald-900/30">
                                            <CheckCircle2 className="w-3 h-3" />
                                            Secure
                                          </span>
                                        )}
                                      </td>
                                      <td className="p-3 text-slate-300">
                                        {dep.is_vulnerable ? (
                                          <span className="text-red-400 font-mono font-semibold">{dep.cve || 'Alert'}</span>
                                        ) : (
                                          <span className="text-slate-500 italic">No vulnerabilities</span>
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
                      <div className="w-14 h-14 bg-slate-900 rounded-full flex items-center justify-center mb-4 border border-slate-800">
                        <Layers className="w-6 h-6 text-indigo-400" />
                      </div>
                      <h3 className="font-bold text-sm text-slate-200">No Dependency Files Found</h3>
                      <p className="text-xs text-slate-500 max-w-sm mt-1 leading-relaxed">
                        Sphere could not locate package manifests (`requirements.txt` or `package.json`) in this scan. Ensure they are present at the root or nested folders.
                      </p>
                    </div>
                  )}
                </div>
              )}

            </div>
          )}

          {/* Null state when no active scan selected */}
          {!loading && !activeScan && (
            activeTab === 'ml-studio' ? (
              <MLStudio />
            ) : (
              <div className="bg-[#0f172a] border border-slate-800 rounded-2xl p-12 flex flex-col items-center justify-center text-center shadow-xl">
                <div className="w-16 h-16 bg-slate-900 rounded-full flex items-center justify-center mb-4 border border-slate-800">
                  <Terminal className="w-8 h-8 text-indigo-400/80 animate-pulse" />
                </div>
                <h3 className="font-bold text-lg text-slate-200">Ready to Scan</h3>
                <p className="text-xs text-slate-500 max-w-sm mt-2">
                  Log into the dashboard, paste a public repository link or upload a directory zip package to initiate the agent security audit loop.
                </p>
              </div>
            )
          )}

        </div>
      </div>
    </div>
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
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div className="bg-[#0f172a] border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[90vh] overflow-hidden flex flex-col shadow-2xl">
            <div className="p-5 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <GitCompare className="w-5 h-5 text-indigo-400" />
                <h3 className="text-base font-bold text-slate-100">Compare Scan Reports</h3>
              </div>
              <button
                onClick={() => setIsDiffModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 p-1 rounded-lg focus:outline-none"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1">Base Scan (Earlier)</label>
                  <select
                    value={diffBaseScanId}
                    onChange={(e) => setDiffBaseScanId(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
                  >
                    {history.map((s) => (
                      <option key={s.id} value={s.id}>
                        #{s.id} - Score: {s.score} ({new Date(s.created_at).toLocaleDateString()})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1">Target Scan (Later)</label>
                  <select
                    value={diffTargetScanId}
                    onChange={(e) => setDiffTargetScanId(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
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
                className="w-full py-2.5 px-4 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-xs font-bold text-slate-100 rounded-xl transition-all shadow-md flex items-center justify-center gap-2 cursor-pointer"
              >
                {diffLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <GitCompare className="w-4 h-4" />}
                Run Scan Comparison
              </button>

              {diffError && (
                <div className="p-3 rounded-xl bg-red-950/40 border border-red-800 text-red-300 text-xs">
                  {diffError}
                </div>
              )}

              {diffResult && (
                <div className="space-y-4 pt-2">
                  <div className="grid grid-cols-3 gap-3 text-center">
                    <div className="bg-slate-950/60 border border-slate-800 p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-slate-400 block">Score Progression</span>
                      <span className="text-sm font-bold font-mono text-slate-200">
                        {diffResult.score_comparison.base_score} → {diffResult.score_comparison.target_score}
                      </span>
                      <span className={`text-[10px] font-bold block ${diffResult.score_comparison.score_delta >= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
                        {diffResult.score_comparison.score_delta >= 0 ? '+' : ''}{diffResult.score_comparison.score_delta} pts
                      </span>
                    </div>

                    <div className="bg-slate-950/60 border border-emerald-500/20 p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-emerald-400 block">Fixed Findings</span>
                      <span className="text-xl font-bold font-mono text-emerald-400">
                        {diffResult.summary.fixed_count}
                      </span>
                      <span className="text-[10px] text-emerald-400/80 block">Remediated</span>
                    </div>

                    <div className="bg-slate-950/60 border border-red-500/20 p-3 rounded-xl">
                      <span className="text-[10px] font-bold uppercase text-red-400 block">New Findings</span>
                      <span className="text-xl font-bold font-mono text-red-400">
                        {diffResult.summary.new_count}
                      </span>
                      <span className="text-[10px] text-red-400/80 block">Introduced</span>
                    </div>
                  </div>

                  {diffResult.fixed_findings?.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="text-xs font-bold text-emerald-400 uppercase tracking-wider">Fixed Findings ({diffResult.fixed_findings.length})</h4>
                      <div className="max-h-40 overflow-y-auto space-y-1 pr-1">
                        {diffResult.fixed_findings.map((f, i) => (
                          <div key={i} className="text-[11px] p-2 rounded-lg bg-emerald-950/20 border border-emerald-900/30 flex items-center justify-between text-slate-300">
                            <span className="truncate pr-2">{f.file} - {f.rule_id || f.type}</span>
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-emerald-500/20 text-emerald-300 shrink-0">FIXED</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {diffResult.new_findings?.length > 0 && (
                    <div className="space-y-1.5">
                      <h4 className="text-xs font-bold text-red-400 uppercase tracking-wider">New Findings ({diffResult.new_findings.length})</h4>
                      <div className="max-h-40 overflow-y-auto space-y-1 pr-1">
                        {diffResult.new_findings.map((f, i) => (
                          <div key={i} className="text-[11px] p-2 rounded-lg bg-red-950/20 border border-red-900/30 flex items-center justify-between text-slate-300">
                            <span className="truncate pr-2">{f.file} - {f.rule_id || f.type}</span>
                            <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-red-500/20 text-red-300 shrink-0">NEW</span>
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
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div className="bg-[#0f172a] border border-slate-800 rounded-2xl w-full max-w-md overflow-hidden shadow-2xl">
            <div className="p-5 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-amber-400" />
                <h3 className="text-base font-bold text-slate-100">Document Accepted Risk</h3>
              </div>
              <button
                onClick={() => setIgnoreModalFinding(null)}
                className="text-slate-400 hover:text-slate-200 p-1 rounded-lg focus:outline-none"
              >
                <XCircle className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSubmitIgnore} className="p-6 space-y-4">
              <div className="text-xs text-slate-400 space-y-1">
                <p><strong>Rule:</strong> {ignoreModalFinding.rule_id || ignoreModalFinding.type}</p>
                <p><strong>Target:</strong> {ignoreModalFinding.file} (Line {ignoreModalFinding.line ?? 1})</p>
                <p className="text-slate-500 italic">Excluded findings are omitted from health deductions and can be reverted at any time.</p>
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Classification</label>
                <select
                  value={ignoreStatus}
                  onChange={(e) => setIgnoreStatus(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
                >
                  <option value="accepted_risk">Accepted Business / Operational Risk</option>
                  <option value="false_positive">Confirmed Scanner False Positive</option>
                </select>
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Audit Justification / Reason</label>
                <textarea
                  required
                  rows={3}
                  value={ignoreReason}
                  onChange={(e) => setIgnoreReason(e.target.value)}
                  placeholder="e.g. Internal utility script with no internet exposure; credential rotation scheduled in Q3."
                  className="w-full bg-slate-900 border border-slate-700 rounded-xl p-3 text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setIgnoreModalFinding(null)}
                  className="px-4 py-2 rounded-xl border border-slate-700 text-xs font-semibold text-slate-400 hover:text-slate-200 transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isIgnoreSubmitting}
                  className="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-xs font-bold text-slate-900 transition-colors flex items-center gap-1.5 cursor-pointer"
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
