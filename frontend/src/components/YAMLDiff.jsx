import React, { useState } from 'react';
import { Copy, Download, Check, AlertTriangle, GitPullRequest, RefreshCw } from 'lucide-react';
import axios from 'axios';
import MarkdownRenderer from './MarkdownRenderer';
import { API_BASE_URL } from '../config';

export default function YAMLDiff({ workflowData, scanId, githubToken }) {
  if (!workflowData) return null;

  const {
    original_filename = "original-pipeline.yml",
    new_filename = "secure-pipeline.yml",
    content = "",
    improvements = [],
  } = workflowData;

  const [committing, setCommitting] = useState(false);
  const [commitSuccess, setCommitSuccess] = useState(false);

  const token = localStorage.getItem('token');
  const headers = { Authorization: `Bearer ${token}` };

  const handleCommitWorkflow = async () => {
    if (!githubToken) {
      alert("Please provide your GitHub Personal Access Token in the sidebar first!");
      return;
    }
    setCommitting(true);
    setCommitSuccess(false);
    try {
      await axios.post(
        `${API_BASE_URL}/api/scans/${scanId}/commit-workflow`,
        {},
        { 
          headers: {
            ...headers,
            'X-GitHub-Token': githubToken ? githubToken.trim() : ''
          }
        }
      );
      setCommitSuccess(true);
      alert(`Secure workflow committed successfully to your GitHub repository under .github/workflows/${new_filename}!`);
    } catch (err) {
      console.error("Failed to commit workflow:", err);
      alert("Error committing workflow: " + (err.response?.data?.detail || err.message));
    } finally {
      setCommitting(false);
    }
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(content);
    alert('YAML copied to clipboard!');
  };

  const handleDownload = () => {
    const element = document.createElement("a");
    const file = new Blob([content], { type: 'text/plain' });
    element.href = URL.createObjectURL(file);
    element.download = new_filename;
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  return (
    <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-6">
      
      {/* Title */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center border-b border-[#DCE7F3] pb-4 mb-6 gap-4">
        <div>
          <h2 className="text-lg font-bold text-[#14243A] flex items-center gap-2">
            <span className="w-2.5 h-2.5 bg-amber-500 rounded-full" />
            AI GitHub Workflow Engineering
          </h2>
          <p className="text-xs text-[#233E5D] mt-1">
            Optimized pipeline generator &amp; security configurations
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            onClick={handleCopy}
            className="px-3.5 py-2 text-xs bg-white hover:bg-[#DCE7F3]/40 text-[#14243A] font-semibold border border-[#DCE7F3] rounded-lg inline-flex items-center gap-1.5 transition-all cursor-pointer"
          >
            <Copy className="w-3.5 h-3.5" />
            Copy YAML
          </button>
          <button
            onClick={handleDownload}
            className="px-3.5 py-2 text-xs bg-white hover:bg-[#DCE7F3]/40 text-[#14243A] font-semibold border border-[#DCE7F3] rounded-lg inline-flex items-center gap-1.5 transition-all cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Download YAML
          </button>
          <button
            onClick={handleCommitWorkflow}
            disabled={committing}
            className={`px-3.5 py-2 text-xs font-semibold rounded-lg inline-flex items-center gap-1.5 transition-all cursor-pointer ${
              commitSuccess
                ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
                : 'bg-[#527DA5] hover:bg-[#233E5D] text-white disabled:opacity-50'
            }`}
          >
            {committing ? (
              <>
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                Deploying...
              </>
            ) : commitSuccess ? (
              <>
                <Check className="w-3.5 h-3.5" />
                Deployed Successfully!
              </>
            ) : (
              <>
                <GitPullRequest className="w-3.5 h-3.5" />
                Auto-Deploy to GitHub
              </>
            )}
          </button>
        </div>
      </div>
      {improvements.length === 0 && original_filename !== "None" ? (
        <div className="bg-emerald-50 border border-emerald-200 rounded-xl p-8 text-center flex flex-col items-center gap-4 my-2">
          <div className="w-12 h-12 bg-emerald-100 border border-emerald-200 text-emerald-700 rounded-full flex items-center justify-center">
            <Check className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-base font-bold text-emerald-900">CI/CD Workflows Fully Hardened</h3>
            <p className="text-xs text-emerald-700 mt-1.5 max-w-lg mx-auto leading-relaxed">
              Your repository's active GitHub Actions workflows already use pinned commit SHAs, least-privilege permissions, and DevSecOps safety guidelines.
            </p>
          </div>
        </div>
      ) : (
        <>
          {/* Improvements List */}
          <div className="mb-6">
            <h4 className="text-xs font-bold text-[#233E5D] uppercase tracking-wider mb-3">
              Optimization Highlights:
            </h4>
            {improvements.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 bg-white border border-[#DCE7F3] p-4 rounded-xl">
                {improvements.map((imp, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 text-xs text-[#233E5D]">
                    <Check className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                    <div className="flex-1 min-w-0">
                      <MarkdownRenderer content={imp} className="text-[#233E5D]" marginClass="my-0" />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[#233E5D]/70 italic bg-white p-4 rounded-xl border border-[#DCE7F3]">
                No workflow adjustments needed or secure YAML generated from scratch.
              </p>
            )}
          </div>

          {/* Code Editor Panel */}
          <div className="flex flex-col">
            {/* Generated secure YAML */}
            <div className="bg-emerald-50 border border-emerald-200 rounded-t-xl px-4 py-2 text-xs font-semibold text-emerald-800 uppercase flex justify-between items-center">
              <span>Secure Workflow ({new_filename})</span>
              <span className="px-2 py-0.5 bg-emerald-100 text-[10px] text-emerald-700 rounded-full font-sans uppercase">
                Secure
              </span>
            </div>
            <pre className="flex-1 bg-[#14243A] p-4 rounded-b-xl border-x border-b border-[#233E5D] font-mono text-xs text-[#F5F7FA] overflow-auto min-h-[300px] max-h-[550px]">
              <code>{content || "# Scaffolding secure YAML workflow..."}</code>
            </pre>
          </div>
        </>
      )}
    </div>
  );
}
