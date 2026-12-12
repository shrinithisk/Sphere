import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';
import { 
  Bot, User, Send, ShieldAlert, Sparkles, AlertCircle, HelpCircle, 
  Terminal, ShieldCheck, Key, Container, Layers, Copy
} from 'lucide-react';
import MarkdownRenderer from './MarkdownRenderer';
import { API_BASE_URL } from '../config';

export default function AIAssistantTab({ scanId, findingsContext, repoName, verificationContext }) {
  const [messages, setMessages] = useState([
    { 
      sender: 'bot', 
      text: `Welcome to the Sphere Security Assistant! 🤖\n\nI have loaded the context from your latest repository audit (**${repoName || 'No repository scanned yet'}**).\n\nYou can ask me detailed questions about any findings, or get advice on securing your Dockerfiles, GitHub Actions workflows, secrets management, or third-party dependencies.\n\nHere are some topics we can explore:`
    }
  ]);
  const [inputText, setInputText] = useState('');
  const [loading, setLoading] = useState(false);
  const messagesEndRef = useRef(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  // Generate suggested questions dynamically based on scanning results
  const getSuggestions = () => {
    const suggestions = [];
    
    if (!findingsContext || findingsContext.length === 0) {
      suggestions.push({
        label: "How to achieve 100% pipeline health?",
        query: "What is pipeline health score and how can I achieve a perfect 100% score for my repository?"
      });
      suggestions.push({
        label: "General CI/CD security advice",
        query: "Provide a checklist of best practices to secure GitHub Actions pipelines."
      });
      suggestions.push({
        label: "Securing container images",
        query: "What are the most critical steps to secure a Docker container configuration?"
      });
    } else {
      // Analyze findings to offer tailored queries
      const hasGitleaks = findingsContext.some(f => f.tool === 'gitleaks');
      const hasHadolint = findingsContext.some(f => f.tool === 'hadolint');
      const hasActionlint = findingsContext.some(f => f.tool === 'actionlint');
      const hasOsv = findingsContext.some(f => f.tool === 'osv');

      if (hasGitleaks) {
        suggestions.push({
          label: "How to rotate leaked secrets?",
          query: "I have secrets detected in my codebase history. How do I properly rotate them and remove them from Git history?"
        });
      }
      if (hasHadolint) {
        suggestions.push({
          label: "Dockerfile non-root user fix",
          query: "Explain why running Docker as non-root is secure, and show me how to update a Dockerfile to use a dedicated USER directive."
        });
      }
      if (hasActionlint) {
        suggestions.push({
          label: "Workflow floating tag mitigation",
          query: "How do I secure GitHub Actions that use floating version tags (like @v4 or @main)? Show me how to use immutable SHA hashes."
        });
      }
      if (hasOsv) {
        suggestions.push({
          label: "Remediation for vulnerable packages",
          query: "My dependencies have active CVE alerts. What is the process for auditing, pinning, and patching third-party packages in Python/Node?"
        });
      }

      if (verificationContext?.reverted_fixes?.length > 0) {
        const firstReverted = verificationContext.reverted_fixes[0];
        suggestions.unshift({
          label: "Why was my fix reverted?",
          query: `Why did the sandboxed verification revert the fix for ${firstReverted.file} (${firstReverted.rule_id})? Explain the regression error.`
        });
      }

      if (verificationContext?.published_prs?.length > 0) {
        suggestions.unshift({
          label: "What is the CI status of PRs?",
          query: "What is the status of my published pull requests and GitHub Actions CI checks? Why are certain PRs kept in draft mode?"
        });
      }
      
      suggestions.push({
        label: "Explain all active vulnerabilities",
        query: "Summarize all the findings detected in the latest scan, explaining the risk of each and prioritizing which ones I should fix first."
      });
    }

    return suggestions.slice(0, 4); // Return top suggestions
  };

  const handleSend = async (textToSend) => {
    const text = textToSend || inputText.trim();
    if (!text) return;
    
    if (!textToSend) setInputText('');
    
    setMessages(prev => [...prev, { sender: 'user', text }]);
    setLoading(true);

    try {
      const token = localStorage.getItem('token');
      // Requirement 4: Client sends strictly question and scan_id.
      // Verified findings and PR/verification context are loaded securely server-side.
      const response = await axios.post(
        `${API_BASE_URL}/api/chat`,
        {
          question: text,
          scan_id: scanId || null,
        },
        {
          headers: { Authorization: `Bearer ${token}` }
        }
      );
      
      setMessages(prev => [...prev, { sender: 'bot', text: response.data.response }]);
    } catch (err) {
      setMessages(prev => [...prev, { sender: 'bot', text: 'Sorry, I failed to process your request. Please ensure the backend server is running and your API key is configured.' }]);
    } finally {
      setLoading(false);
    }
  };

  const handleSuggestionClick = (query) => {
    handleSend(query);
  };

  return (
    <div className="bg-white border border-[#DCE7F3] rounded-xl overflow-hidden shadow-sm flex flex-col md:flex-row min-h-[620px] h-[calc(100vh-160px)]">
      
      {/* Context Sidebar */}
      <div className="w-full md:w-80 bg-[#F5F7FA] border-b md:border-b-0 md:border-r border-[#DCE7F3] p-5 flex flex-col justify-between shrink-0 gap-6">
        <div className="space-y-6">
          <div>
            <h3 className="text-xs font-bold text-[#233E5D]/75 uppercase tracking-wider mb-3 flex items-center gap-1.5">
              <Sparkles className="w-4 h-4 text-[#527DA5]" />
              AI Context Profile
            </h3>
            <div className="bg-white border border-[#DCE7F3] p-4 rounded-xl space-y-3">
              <div>
                <span className="text-[10px] text-[#233E5D]/70 uppercase block font-semibold">Active Repository</span>
                <span className="text-xs text-[#14243A] font-bold font-mono truncate block mt-0.5">
                  {repoName || 'None Loaded'}
                </span>
              </div>
              <div>
                <span className="text-[10px] text-[#233E5D]/70 uppercase block font-semibold">Loaded Findings</span>
                <span className="text-xs text-[#14243A] font-bold mt-0.5 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-[#527DA5]" />
                  {findingsContext?.length || 0} Alerts Active
                </span>
              </div>
              {verificationContext && (
                <>
                  <div className="border-t border-[#DCE7F3]/70 pt-2.5">
                    <span className="text-[10px] text-[#233E5D]/70 uppercase block font-semibold">Verification State</span>
                    <span className="text-xs font-bold block mt-0.5 text-emerald-700">
                      {verificationContext.verification_label || verificationContext.status || 'UNVERIFIED'}
                    </span>
                    <span className="text-[10px] text-[#233E5D]/70 block mt-0.5">
                      {verificationContext.total_applied || 0} verified • {verificationContext.total_reverted || 0} reverted
                    </span>
                  </div>
                  {verificationContext.published_prs?.length > 0 && (
                    <div className="border-t border-[#DCE7F3]/70 pt-2.5">
                      <span className="text-[10px] text-[#233E5D]/70 uppercase block font-semibold">Published PRs</span>
                      <span className="text-xs font-bold block mt-0.5 text-[#527DA5]">
                        {verificationContext.published_prs.length} PR(s) active
                      </span>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>

          <div>
            <h3 className="text-xs font-bold text-[#233E5D]/75 uppercase tracking-wider mb-3">
              Quick Reference Prompts
            </h3>
            <div className="space-y-2 text-xs">
              <button 
                onClick={() => handleSuggestionClick("Generate a complete, fully secured template for GitHub Actions CI/CD workflows.")}
                className="w-full text-left bg-white hover:bg-[#DCE7F3]/40 border border-[#DCE7F3] hover:border-[#527DA5] px-3.5 py-2.5 rounded-xl text-[#233E5D] hover:text-[#14243A] flex items-center gap-2 transition-all cursor-pointer"
              >
                <Terminal className="w-4 h-4 text-emerald-600 shrink-0" />
                <span>Generate Secure YAML</span>
              </button>
              <button 
                onClick={() => handleSuggestionClick("Explain how secrets leakage happens in Git history and how to prevent it.")}
                className="w-full text-left bg-white hover:bg-[#DCE7F3]/40 border border-[#DCE7F3] hover:border-[#527DA5] px-3.5 py-2.5 rounded-xl text-[#233E5D] hover:text-[#14243A] flex items-center gap-2 transition-all cursor-pointer"
              >
                <Key className="w-4 h-4 text-amber-600 shrink-0" />
                <span>Secret Leak Mitigation</span>
              </button>
              <button 
                onClick={() => handleSuggestionClick("What are Docker best practices regarding user execution permissions?")}
                className="w-full text-left bg-white hover:bg-[#DCE7F3]/40 border border-[#DCE7F3] hover:border-[#527DA5] px-3.5 py-2.5 rounded-xl text-[#233E5D] hover:text-[#14243A] flex items-center gap-2 transition-all cursor-pointer"
              >
                <Container className="w-4 h-4 text-[#527DA5] shrink-0" />
                <span>Dockerfile Hardening</span>
              </button>
              <button 
                onClick={() => handleSuggestionClick("How can I audit third-party dependency vulnerabilities (SCA)?")}
                className="w-full text-left bg-white hover:bg-[#DCE7F3]/40 border border-[#DCE7F3] hover:border-[#527DA5] px-3.5 py-2.5 rounded-xl text-[#233E5D] hover:text-[#14243A] flex items-center gap-2 transition-all cursor-pointer"
              >
                <Layers className="w-4 h-4 text-sky-600 shrink-0" />
                <span>Dependency Audits</span>
              </button>
            </div>
          </div>
        </div>

        <div className="bg-[#DCE7F3]/50 border border-[#527DA5]/35 p-3 rounded-xl flex gap-2.5 items-start">
          <HelpCircle className="w-4 h-4 text-[#527DA5] shrink-0 mt-0.5" />
          <p className="text-[11px] text-[#14243A] leading-relaxed">
            The AI automatically consumes Gitleaks, Hadolint, Actionlint, Semgrep, and OSV linter logs to provide precise remediations.
          </p>
        </div>
      </div>

      {/* Main Messaging Interface */}
      <div className="flex-1 flex flex-col justify-between bg-white min-w-0">
        
        {/* Messages Feed */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {messages.map((msg, idx) => (
            <div 
              key={idx} 
              className={`flex items-start gap-3.5 max-w-4xl ${
                msg.sender === 'user' ? 'flex-row-reverse ml-auto' : ''
              }`}
            >
              {/* Avatar */}
              <div className={`w-8 h-8 rounded-lg flex items-center justify-center text-white shrink-0 ${
                msg.sender === 'user' 
                  ? 'bg-[#14243A]' 
                  : 'bg-[#527DA5]'
              }`}>
                {msg.sender === 'user' ? <User className="w-4 h-4" /> : <Bot className="w-4 h-4" />}
              </div>

              {/* Message Bubble */}
              <div className={`flex-1 min-w-0 rounded-xl p-4 border ${
                msg.sender === 'user' 
                  ? 'bg-[#DCE7F3]/55 border-[#527DA5]/35 text-[#14243A] max-w-xl' 
                  : 'bg-[#F5F7FA] border-[#DCE7F3] text-[#14243A]'
              }`}>
                {msg.sender === 'user' ? (
                  <p className="text-xs sm:text-sm whitespace-pre-wrap leading-relaxed font-medium">{msg.text}</p>
                ) : (
                  <MarkdownRenderer content={msg.text} />
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="flex items-start gap-3.5 max-w-2xl">
              <div className="w-8 h-8 rounded-lg bg-[#527DA5] flex items-center justify-center text-white shrink-0 animate-pulse">
                <Bot className="w-4 h-4" />
              </div>
              <div className="bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl p-4 text-[#233E5D] flex items-center gap-3">
                <div className="flex space-x-1.5">
                  <div className="w-2 h-2 bg-[#527DA5] rounded-full animate-bounce" style={{ animationDelay: '0ms' }}></div>
                  <div className="w-2 h-2 bg-[#233E5D] rounded-full animate-bounce" style={{ animationDelay: '150ms' }}></div>
                  <div className="w-2 h-2 bg-[#527DA5] rounded-full animate-bounce" style={{ animationDelay: '300ms' }}></div>
                </div>
                <span className="text-xs text-[#527DA5] font-medium">Sphere is writing a response...</span>
              </div>
            </div>
          )}

          <div ref={messagesEndRef} />
        </div>

        {/* Input area & dynamic recommendations */}
        <div className="p-5 border-t border-[#DCE7F3] bg-[#F5F7FA]">
          
          {!loading && (
            <div className="mb-3.5">
              <div className="flex items-center gap-1.5 text-[10px] text-[#233E5D]/75 uppercase tracking-wider font-bold mb-2">
                <Sparkles className="w-3.5 h-3.5 text-[#527DA5]" />
                Recommended queries
              </div>
              <div className="flex flex-wrap gap-2">
                {getSuggestions().map((sug, i) => (
                  <button
                    key={i}
                    onClick={() => handleSuggestionClick(sug.query)}
                    className="text-[11px] font-medium bg-white hover:bg-[#DCE7F3]/50 border border-[#DCE7F3] hover:border-[#527DA5] text-[#233E5D] hover:text-[#14243A] px-3 py-1.5 rounded-full transition-all text-left cursor-pointer"
                  >
                    {sug.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Form Input */}
          <form 
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }} 
            className="flex gap-2.5 bg-white border border-[#DCE7F3] p-2 rounded-xl focus-within:border-[#527DA5] transition-colors"
          >
            <input
              type="text"
              className="flex-1 bg-transparent px-3 py-2 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none"
              placeholder="Ask a question about your scan, code, or secure pipelines..."
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              disabled={loading}
            />
            <button
              type="submit"
              disabled={loading || !inputText.trim()}
              className="bg-[#527DA5] hover:bg-[#233E5D] disabled:opacity-40 text-white rounded-lg px-4 py-2 flex items-center justify-center gap-1.5 transition-all cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" />
              <span className="text-xs font-semibold hidden sm:inline">Ask AI</span>
            </button>
          </form>
        </div>

      </div>

    </div>
  );
}
