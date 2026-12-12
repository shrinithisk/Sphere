import React from 'react';
import { Copy, Check } from 'lucide-react';

export default function MarkdownRenderer({ content, className = "text-[#233E5D]", marginClass = "my-2.5", badgeColor = "indigo" }) {
  if (!content) return null;

  const formatObjectItem = (item, idx) => {
    if (!item) return "";
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
        try {
          const parsed = JSON.parse(trimmed);
          return formatObjectItem(parsed, idx);
        } catch (e) {
          return trimmed;
        }
      }
      return trimmed;
    }
    if (Array.isArray(item)) {
      return item.map((sub, i) => formatObjectItem(sub, i)).join('\n\n');
    }
    if (typeof item === 'object' && item !== null) {
      if (item.summary || item.threat_scenario) {
        const parts = [];
        if (item.summary) parts.push(formatObjectItem(item.summary));
        if (item.threat_scenario) parts.push(formatObjectItem(item.threat_scenario));
        return parts.join('\n\n');
      }

      const title = item.title || item.heading || item.name || item.category || item.step;
      const detailsVal = item.details || item.content || item.description || item.summary || item.text;
      
      let formattedDetails = "";
      if (Array.isArray(detailsVal)) {
        formattedDetails = detailsVal.map((sub, i) => formatObjectItem(sub, i)).join('\n\n');
      } else if (typeof detailsVal === 'object' && detailsVal !== null) {
        formattedDetails = formatObjectItem(detailsVal);
      } else if (detailsVal) {
        formattedDetails = String(detailsVal);
      }

      if (title && formattedDetails) {
        return `### ${idx !== undefined ? `${idx + 1}. ` : ''}${title}\n${formattedDetails}`;
      } else if (title) {
        return `### ${title}`;
      } else if (formattedDetails) {
        return formattedDetails;
      }
      return Object.entries(item).map(([k, v]) => `**${k.replace(/_/g, ' ').toUpperCase()}**: ${typeof v === 'object' ? formatObjectItem(v) : v}`).join('\n');
    }
    return String(item);
  };

  let stringContent = "";
  if (typeof content === 'string') {
    const trimmedContent = content.trim();
    if ((trimmedContent.startsWith('{') && trimmedContent.endsWith('}')) || (trimmedContent.startsWith('[') && trimmedContent.endsWith(']'))) {
      try {
        const parsed = JSON.parse(trimmedContent);
        stringContent = formatObjectItem(parsed);
      } catch (e) {
        stringContent = content;
      }
    } else {
      stringContent = content;
    }
  } else if (Array.isArray(content)) {
    stringContent = content.map((item, idx) => formatObjectItem(item, idx)).join('\n\n');
  } else if (typeof content === 'object' && content !== null) {
    stringContent = formatObjectItem(content);
  } else {
    stringContent = String(content);
  }

  // Split content into blocks: code blocks and standard text blocks
  const parts = stringContent.split(/(```[\s\S]*?```)/g);

  const copyToClipboard = (text, idx) => {
    navigator.clipboard.writeText(text);
    const btn = document.getElementById(`copy-btn-${idx}`);
    if (btn) {
      btn.innerHTML = `<span class="text-green-400 flex items-center gap-1"><svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg> Copied!</span>`;
      setTimeout(() => {
        btn.innerHTML = `<span class="flex items-center gap-1"><svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg> Copy</span>`;
      }, 2000);
    }
  };

  const renderTextWithFormatting = (text) => {
    // Process line by line
    const lines = text.split('\n');
    let inList = false;
    const elements = [];
    let listItems = [];

    const flushList = (key) => {
      if (listItems.length > 0) {
        elements.push(
          <ul key={`list-${key}`} className={`list-disc pl-5 ${marginClass} space-y-2 ${className}`}>
            {listItems}
          </ul>
        );
        listItems = [];
        inList = false;
      }
    };

    lines.forEach((line, idx) => {
      const trimmed = line.trim();

      // Headings
      if (trimmed.startsWith('#### ')) {
        flushList(idx);
        elements.push(
          <h5 key={idx} className="text-xs font-bold uppercase tracking-wider text-[#233E5D]/75 mt-5 mb-2">
            {parseInlineStyles(trimmed.slice(5))}
          </h5>
        );
      } else if (trimmed.startsWith('### ')) {
        flushList(idx);
        elements.push(
          <h4 key={idx} className="text-sm font-bold text-[#14243A] mt-5 mb-2.5 flex items-center gap-2">
            <span className="w-1.5 h-4 bg-[#527DA5] rounded-full inline-block"></span>
            {parseInlineStyles(trimmed.slice(4))}
          </h4>
        );
      } else if (trimmed.startsWith('## ')) {
        flushList(idx);
        elements.push(
          <h3 key={idx} className="text-base font-bold text-[#14243A] mt-6 mb-3 border-b border-[#DCE7F3] pb-2">
            {parseInlineStyles(trimmed.slice(3))}
          </h3>
        );
      } else if (trimmed.startsWith('# ')) {
        flushList(idx);
        elements.push(
          <h2 key={idx} className="text-lg font-bold text-[#14243A] mt-8 mb-4">
            {parseInlineStyles(trimmed.slice(2))}
          </h2>
        );
      }
      // Horizontal Rules
      else if (trimmed === '---') {
        flushList(idx);
        elements.push(<hr key={idx} className="my-5 border-[#DCE7F3]" />);
      }
      // Numbered lists
      else if (/^\d+\.\s+/.test(trimmed)) {
        flushList(idx);
        const match = trimmed.match(/^(\d+)\.\s+(.*)$/);
        const isRed = badgeColor === 'red';
        elements.push(
          <div key={idx} className="flex gap-3 items-start mt-3 first:mt-1">
            <span className={`shrink-0 flex items-center justify-center w-6 h-6 rounded-lg font-mono font-bold text-[10px] select-none border ${
              isRed 
                ? 'bg-red-50 border-red-200 text-red-700' 
                : 'bg-[#DCE7F3]/60 border-[#527DA5]/35 text-[#14243A]'
            }`}>
              {String(match[1]).padStart(2, '0')}
            </span>
            <div className={`text-xs sm:text-sm leading-relaxed flex-1 mt-0.5 ${className}`}>
              {parseInlineStyles(match[2])}
            </div>
          </div>
        );
      }
      // Bullet lists
      else if (trimmed.startsWith('* ') || trimmed.startsWith('- ')) {
        inList = true;
        listItems.push(
          <li key={idx} className={`text-sm leading-relaxed ${className}`}>
            {parseInlineStyles(trimmed.slice(2))}
          </li>
        );
      }
      // JSON stringified object line
      else if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        flushList(idx);
        let handled = false;
        try {
          const parsed = JSON.parse(trimmed);
          if (typeof parsed === 'object' && parsed !== null) {
            const title = parsed.title || parsed.name || parsed.heading || parsed.category || parsed.step;
            const desc = parsed.description || parsed.details || parsed.summary || parsed.text || parsed.content;
            if (title || desc) {
              handled = true;
              const isRed = badgeColor === 'red';
              elements.push(
                <div key={idx} className="my-3 bg-[#F5F7FA] border border-[#DCE7F3] p-4 rounded-xl space-y-1.5">
                  {title && (
                    <h4 className="text-sm font-bold text-[#14243A] flex items-center gap-2">
                      <span className={`w-1.5 h-3.5 rounded-full inline-block ${isRed ? 'bg-red-500' : 'bg-[#527DA5]'}`}></span>
                      {parseInlineStyles(title)}
                    </h4>
                  )}
                  {desc && (
                    <div className={`text-xs leading-relaxed text-[#233E5D] ${className}`}>
                      {parseInlineStyles(desc)}
                    </div>
                  )}
                </div>
              );
            }
          }
        } catch (e) {
          // Fallback to normal paragraph below
        }
        if (!handled) {
          elements.push(
            <p key={idx} className={`text-sm leading-relaxed ${className} ${marginClass}`}>
              {parseInlineStyles(trimmed)}
            </p>
          );
        }
      }
      // Empty lines
      else if (trimmed === '') {
        flushList(idx);
      }
      // Paragraph lines
      else {
        if (inList) {
          // If we were in a list but this line doesn't start with a bullet, it might be a continuation
          listItems.push(
            <div key={idx} className="pl-4 mt-1 text-slate-600 text-xs leading-relaxed">
              {parseInlineStyles(trimmed)}
            </div>
          );
        } else {
          elements.push(
            <p key={idx} className={`text-sm leading-relaxed ${className} ${marginClass}`}>
              {parseInlineStyles(trimmed)}
            </p>
          );
        }
      }
    });

    flushList('final');
    return elements;
  };

  const parseInlineStyles = (text) => {
    if (!text) return '';

    // Regex for bold **text**, inline `code`, and markdown links [text](url)
    const parts = text.split(/(\*\*.*?\*\*|`.*?`|\[[^\]]+\]\([^)]+\))/g);

    return parts.map((part, idx) => {
      if (part.startsWith('**') && part.endsWith('**')) {
        return <strong key={idx} className="font-semibold text-[#14243A]">{part.slice(2, -2)}</strong>;
      }
      if (part.startsWith('`') && part.endsWith('`')) {
        return <code key={idx} className="px-1.5 py-0.5 bg-[#DCE7F3]/50 border border-[#DCE7F3] rounded text-[#14243A] font-mono text-xs">{part.slice(1, -1)}</code>;
      }
      if (part.startsWith('[') && part.endsWith(')') && part.includes('](')) {
        const mid = part.indexOf('](');
        const linkText = part.slice(1, mid);
        const linkUrl = part.slice(mid + 2, -1);
        return (
          <a 
            key={idx} 
            href={linkUrl} 
            target="_blank" 
            rel="noopener noreferrer" 
            className="text-[#527DA5] hover:text-[#233E5D] hover:underline font-semibold"
          >
            {linkText}
          </a>
        );
      }
      return part;
    });
  };

  return (
    <div className="markdown-body space-y-2">
      {parts.map((part, idx) => {
        if (part.startsWith('```') && part.endsWith('```')) {
          // Extract language and code content
          const match = part.match(/^```(\w*)\n([\s\S]*?)```$/);
          const lang = match ? match[1] : '';
          const code = match ? match[2].trim() : part.slice(3, -3).trim();

          return (
            <div key={idx} className="my-4 bg-[#14243A] border border-[#233E5D] rounded-xl overflow-hidden font-mono text-xs">
              <div className="bg-[#233E5D] px-4 py-2 border-b border-[#527DA5]/30 flex items-center justify-between text-[#DCE7F3] text-xs">
                <span className="font-semibold uppercase tracking-wider">{lang || 'code'}</span>
                <button
                  id={`copy-btn-${idx}`}
                  onClick={() => copyToClipboard(code, idx)}
                  className="hover:text-white transition-colors flex items-center gap-1.5 focus:outline-none"
                >
                  <Copy className="w-3.5 h-3.5" />
                  Copy
                </button>
              </div>
              <pre className="p-4 overflow-x-auto text-[#F5F7FA] leading-relaxed font-mono">
                <code>{code}</code>
              </pre>
            </div>
          );
        } else {
          return <React.Fragment key={idx}>{renderTextWithFormatting(part)}</React.Fragment>;
        }
      })}
    </div>
  );
}
