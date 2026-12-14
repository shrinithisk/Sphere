import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  FileCode2,
  Globe,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  Layers,
} from 'lucide-react';
import MarkdownRenderer from './MarkdownRenderer';

const RISK_COLORS = {
  Critical: 'bg-red-50 text-red-700 border-red-200',
  High: 'bg-orange-50 text-orange-700 border-orange-200',
  Medium: 'bg-amber-50 text-amber-700 border-amber-200',
  Low: 'bg-sky-50 text-sky-700 border-sky-200',
  Info: 'bg-slate-50 text-slate-700 border-slate-200',
};

const NODE_DOT = {
  Critical: '#dc2626',
  High: '#ea580c',
  Medium: '#d97706',
  Low: '#0284c7',
  Info: '#64748b',
};

export default function AttackSurfaceGraph({
  graphData,
  loading = false,
  onNavigateVulnerabilities,
}) {
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [statusFilter, setStatusFilter] = useState('all'); // 'all' | 'open' | 'resolved'
  const [reachableOnly, setReachableOnly] = useState(false);
  const [zoom, setZoom] = useState(1);

  const nodes = graphData?.nodes || [];
  const edges = graphData?.edges || [];

  const filteredNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (n.type !== 'vulnerability') return true;
      if (statusFilter !== 'all') {
        const isFixed = Boolean(n.details?.fixed);
        if (statusFilter === 'resolved' && !isFixed) return false;
        if (statusFilter === 'open' && isFixed) return false;
      }
      if (reachableOnly && n.details?.reachability === 'unreachable') {
        return false;
      }
      return true;
    });
  }, [nodes, statusFilter, reachableOnly]);

  const filteredNodeIds = useMemo(
    () => new Set(filteredNodes.map((n) => n.id)),
    [filteredNodes]
  );

  const filteredEdges = useMemo(
    () =>
      edges.filter(
        (e) => filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target)
      ),
    [edges, filteredNodeIds]
  );

  // Compute clean 3-column hierarchical layout (Targets -> Assets -> Vulnerabilities)
  const layout = useMemo(() => {
    const targets = filteredNodes.filter((n) => n.type === 'target');
    const assets = filteredNodes.filter((n) => n.type === 'asset');
    const vulns = filteredNodes.filter((n) => n.type === 'vulnerability');

    const pos = {};
    const colX = { target: 60, asset: 340, vulnerability: 640 };
    const rowGap = 76;

    const placeCol = (list, x) => {
      const startY = 48;
      list.forEach((n, idx) => {
        pos[n.id] = { x, y: startY + idx * rowGap };
      });
    };

    placeCol(targets, colX.target);
    placeCol(assets, colX.asset);
    placeCol(vulns, colX.vulnerability);

    const maxRows = Math.max(targets.length, assets.length, vulns.length, 4);
    const height = Math.max(420, maxRows * rowGap + 80);
    const width = 940;

    return { pos, width, height };
  }, [filteredNodes]);

  useEffect(() => {
    if (!selectedNodeId && filteredNodes.length > 0) {
      const firstVuln = filteredNodes.find((n) => n.type === 'vulnerability');
      setSelectedNodeId((firstVuln || filteredNodes[0]).id);
    }
  }, [filteredNodes, selectedNodeId]);

  const selectedNode = useMemo(
    () => filteredNodes.find((n) => n.id === selectedNodeId) || filteredNodes[0] || null,
    [filteredNodes, selectedNodeId]
  );

  if (loading) {
    return (
      <div className="bg-white border border-[#DCE7F3] rounded-xl p-10 text-center text-xs text-[#233E5D]">
        Building Attack Surface Intelligence graph...
      </div>
    );
  }

  if (!nodes.length) {
    return (
      <div className="bg-white border border-[#DCE7F3] rounded-xl p-10 text-center space-y-2">
        <Layers className="w-8 h-8 text-[#527DA5] mx-auto" />
        <p className="text-sm font-bold text-[#14243A]">No Attack Surface Data Yet</p>
        <p className="text-xs text-[#233E5D]/75">
          Run a Repository Scan or Web Application Assessment to map assets, endpoints, and vulnerabilities.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-white border border-[#DCE7F3] rounded-xl shadow-sm overflow-hidden">
      {/* Top Filter & Controls Bar */}
      <div className="px-5 py-3.5 border-b border-[#DCE7F3] flex flex-wrap items-center justify-between gap-3 bg-[#F8FAFD]">
        <div className="flex items-center gap-3">
          <h2 className="text-sm font-bold text-[#14243A] flex items-center gap-2">
            <Layers className="w-4 h-4 text-[#527DA5]" />
            Attack Surface Intelligence Graph
          </h2>
          <div className="flex items-center gap-1 bg-white border border-[#DCE7F3] rounded-lg p-0.5 text-[11px]">
            {['all', 'open', 'resolved'].map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-md font-semibold capitalize cursor-pointer transition-colors ${
                  statusFilter === st
                    ? 'bg-[#527DA5] text-white'
                    : 'text-[#233E5D] hover:bg-[#F5F7FA]'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => setReachableOnly((r) => !r)}
            className={`px-2.5 py-1 rounded-lg border text-[11px] font-semibold cursor-pointer transition-colors ${
              reachableOnly
                ? 'bg-emerald-600 text-white border-emerald-600'
                : 'bg-white text-[#233E5D] border-[#DCE7F3] hover:bg-[#F5F7FA]'
            }`}
            title="Hide unreachable test/unused findings"
          >
            {reachableOnly ? 'Reachable Only: ON' : 'Reachable Only'}
          </button>
        </div>

        <div className="flex items-center gap-2 text-[11px] text-[#233E5D]">
          <span className="px-2 py-1 bg-white border border-[#DCE7F3] rounded-md font-mono">
            {filteredNodes.length} nodes · {filteredEdges.length} edges
          </span>
          <div className="flex items-center gap-1 bg-white border border-[#DCE7F3] rounded-lg p-0.5">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.1).toFixed(1)))}
              className="p-1 hover:bg-[#F5F7FA] rounded cursor-pointer"
              title="Zoom out"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <span className="px-1.5 font-mono">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.4, +(z + 0.1).toFixed(1)))}
              className="p-1 hover:bg-[#F5F7FA] rounded cursor-pointer"
              title="Zoom in"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom(1)}
              className="p-1 hover:bg-[#F5F7FA] rounded cursor-pointer"
              title="Reset zoom"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Main Split: Interactive Graph Canvas + Right Node Details Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12">
        {/* Left/Center Graph Canvas */}
        <div className="lg:col-span-8 bg-[#F8FAFD] border-b lg:border-b-0 lg:border-r border-[#DCE7F3] overflow-auto p-4 min-h-[460px]">
          <div
            style={{
              width: layout.width,
              height: layout.height,
              transform: `scale(${zoom})`,
              transformOrigin: 'top left',
            }}
            className="relative"
          >
            {/* Column Headers */}
            <div className="absolute top-1 left-[60px] text-[10px] font-bold uppercase tracking-wider text-[#527DA5]">
              Target
            </div>
            <div className="absolute top-1 left-[340px] text-[10px] font-bold uppercase tracking-wider text-[#527DA5]">
              Assets / Files
            </div>
            <div className="absolute top-1 left-[640px] text-[10px] font-bold uppercase tracking-wider text-[#527DA5]">
              Vulnerabilities
            </div>

            {/* Curved SVG Edges */}
            <svg
              width={layout.width}
              height={layout.height}
              className="absolute inset-0 pointer-events-none"
            >
              {filteredEdges.map((edge) => {
                const s = layout.pos[edge.source];
                const t = layout.pos[edge.target];
                if (!s || !t) return null;
                const x1 = s.x + 210;
                const y1 = s.y + 24;
                const x2 = t.x;
                const y2 = t.y + 24;
                const cx = (x1 + x2) / 2;
                const isHighlighted =
                  selectedNode &&
                  (edge.source === selectedNode.id || edge.target === selectedNode.id);
                return (
                  <path
                    key={edge.id}
                    d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke={isHighlighted ? '#527DA5' : '#CBD5E1'}
                    strokeWidth={isHighlighted ? 2.2 : 1.4}
                  />
                );
              })}
            </svg>

            {/* Interactive Nodes */}
            {filteredNodes.map((node) => {
              const p = layout.pos[node.id];
              if (!p) return null;
              const isSelected = selectedNode?.id === node.id;
              const Icon =
                node.type === 'target'
                  ? Globe
                  : node.type === 'asset'
                  ? FileCode2
                  : ShieldAlert;

              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => setSelectedNodeId(node.id)}
                  style={{ left: p.x, top: p.y, width: 210 }}
                  className={`absolute text-left px-3 py-2.5 rounded-xl border transition-all cursor-pointer flex items-center gap-2.5 shadow-xs ${
                    isSelected
                      ? 'bg-[#DCE7F3]/70 border-[#527DA5] ring-2 ring-[#527DA5]/20'
                      : 'bg-white border-[#DCE7F3] hover:border-[#527DA5]/60'
                  }`}
                >
                  <Icon className="w-4 h-4 text-[#527DA5] shrink-0" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-bold text-[#14243A] truncate">
                      {node.label}
                    </div>
                    <div className="text-[10px] text-[#233E5D]/70 flex items-center gap-1.5 mt-0.5">
                      <span
                        className="w-2 h-2 rounded-full inline-block"
                        style={{ backgroundColor: NODE_DOT[node.risk] || '#64748b' }}
                      />
                      <span>{node.risk}</span>
                      <span>·</span>
                      <span className="truncate">{node.source}</span>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right Node Details Inspector */}
        <div className="lg:col-span-4 p-5 space-y-4 bg-white">
          {selectedNode ? (
            <>
              <div className="flex items-start justify-between gap-2 border-b border-[#DCE7F3] pb-3">
                <div className="min-w-0">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-[#527DA5]">
                    {selectedNode.type} Node
                  </div>
                  <h3 className="text-sm font-bold text-[#14243A] break-all mt-0.5">
                    {selectedNode.label}
                  </h3>
                </div>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border shrink-0 ${
                    RISK_COLORS[selectedNode.risk] || RISK_COLORS.Info
                  }`}
                >
                  {selectedNode.risk}
                </span>
              </div>

              <div className="space-y-2 text-xs text-[#233E5D]">
                <div className="flex justify-between py-1 border-b border-[#DCE7F3]/50">
                  <span className="text-[#233E5D]/70">Discovery Source</span>
                  <span className="font-semibold text-[#14243A]">{selectedNode.source}</span>
                </div>

                {selectedNode.details?.file && (
                  <div className="flex justify-between py-1 border-b border-[#DCE7F3]/50">
                    <span className="text-[#233E5D]/70">Location</span>
                    <span className="font-mono text-[11px] text-[#14243A]">
                      {selectedNode.details.file}
                      {selectedNode.details.line ? `:${selectedNode.details.line}` : ''}
                    </span>
                  </div>
                )}

                {selectedNode.details?.finding_count !== undefined && (
                  <div className="flex justify-between py-1 border-b border-[#DCE7F3]/50">
                    <span className="text-[#233E5D]/70">Associated Findings</span>
                    <span className="font-mono font-bold text-[#14243A]">
                      {selectedNode.details.finding_count}
                    </span>
                  </div>
                )}

                {selectedNode.details?.score !== undefined && (
                  <div className="flex justify-between py-1 border-b border-[#DCE7F3]/50">
                    <span className="text-[#233E5D]/70">Posture Score</span>
                    <span className="font-mono font-bold text-[#14243A]">
                      {selectedNode.details.score}/100
                    </span>
                  </div>
                )}

                {selectedNode.details?.reachability && (
                  <div className="flex justify-between items-center py-1 border-b border-[#DCE7F3]/50">
                    <span className="text-[#233E5D]/70">Reachability</span>
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold capitalize ${
                      selectedNode.details.reachability === 'reachable'
                        ? 'bg-red-50 text-red-700 border border-red-200'
                        : selectedNode.details.reachability === 'unreachable'
                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : 'bg-slate-50 text-slate-700 border border-slate-200'
                    }`}>
                      {selectedNode.details.reachability}
                    </span>
                  </div>
                )}
              </div>

              {selectedNode.details?.reachable_reason && (
                <div className="text-[11px] text-[#233E5D]/80 bg-[#F5F7FA] border border-[#DCE7F3] rounded-lg px-3 py-2">
                  <span className="font-semibold text-[#14243A]">Exploitability: </span>
                  {selectedNode.details.reachable_reason}
                </div>
              )}

              {selectedNode.details?.description && (
                <div className="p-3 bg-[#F8FAFD] border border-[#DCE7F3] rounded-lg text-xs text-[#233E5D] leading-relaxed">
                  <MarkdownRenderer content={selectedNode.details.description} />
                </div>
              )}

              {selectedNode.details?.remediation && (
                <div className="p-3 bg-emerald-50/60 border border-emerald-200 rounded-lg text-xs text-[#14243A] space-y-1">
                  <div className="font-bold text-emerald-800 text-[11px]">
                    Recommended Action
                  </div>
                  <div className="text-[11px] leading-relaxed">
                    <MarkdownRenderer content={selectedNode.details.remediation} />
                  </div>
                </div>
              )}

              {selectedNode.type === 'vulnerability' && (
                <div className="pt-2 space-y-2">
                  {selectedNode.details?.fixed ? (
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
                      <CheckCircle2 className="w-4 h-4" />
                      {selectedNode.details.pr_url ? (
                        <a
                          href={selectedNode.details.pr_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="underline flex items-center gap-1"
                        >
                          Pull Request Created <ExternalLink className="w-3 h-3" />
                        </a>
                      ) : (
                        'Resolved'
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={onNavigateVulnerabilities}
                      className="w-full py-2 px-3 bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
                    >
                      <AlertTriangle className="w-3.5 h-3.5" />
                      Inspect in Vulnerabilities
                    </button>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="text-xs text-[#233E5D]/70 py-8 text-center">
              Click any node in the graph to inspect its details.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
