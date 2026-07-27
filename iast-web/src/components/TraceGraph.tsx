import React, { useState } from 'react';

/**
 * TraceGraph - 污点追踪链路图（step-dot 风格）
 * 参考 TaintRadar SAST 的 dataflow trace 设计：
 *   彩色圆点 + 垂直连接线，每个节点显示类型标签 + 方法签名 + 可展开详情
 *
 * 节点角色配色：
 *   Source    蓝色 #2563eb (accent)
 *   Propagator 紫色 #7c3aed
 *   Sink      红色 #dc2626
 */

export type TraceNodeType = 'SOURCE' | 'PROPAGATOR' | 'SINK';

export interface TraceNode {
  type: TraceNodeType;
  raw: string;
  className?: string;
  methodSig?: string;
  detail?: { label: string; value: React.ReactNode };
}

interface TraceGraphProps {
  propagationPath?: string;
  source?: string;
  sinkMethod?: string;
  vulnType?: string;
  taintedData?: string;
}

const NODE_STYLE: Record<TraceNodeType, { color: string; dim: string; label: string }> = {
  SOURCE: { color: '#2563eb', dim: 'rgba(37,99,235,0.10)', label: 'SOURCE' },
  PROPAGATOR: { color: '#7c3aed', dim: 'rgba(124,58,237,0.10)', label: 'PROPAGATOR' },
  SINK: { color: '#dc2626', dim: 'rgba(220,38,38,0.10)', label: 'SINK' },
};

const DANGER_LABELS: Record<string, string> = {
  CommandInjection: '命令执行',
  SqlInjection: 'SQL注入',
  PathTraversal: '路径穿越',
  XPathInjection: 'XPath注入',
  LDAPInjection: 'LDAP注入',
  XSS: '跨站脚本',
  SSRF: '服务端请求伪造',
  Deserialization: '反序列化',
};

function parseMethod(raw: string): { className?: string; methodSig?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  const dotIdx = trimmed.indexOf('.');
  if (dotIdx <= 0) return { methodSig: trimmed };
  return {
    className: trimmed.substring(0, dotIdx),
    methodSig: trimmed.substring(dotIdx + 1),
  };
}

function buildNodes(props: TraceGraphProps): TraceNode[] {
  const { propagationPath, source, sinkMethod, vulnType, taintedData } = props;
  const danger = vulnType ? DANGER_LABELS[vulnType] || vulnType : '危险操作';

  const parts = propagationPath
    ? propagationPath.split('→').map(s => s.trim()).filter(s => s && s !== '无传播')
    : [];

  if (parts.length === 0) {
    return [
      {
        type: 'SOURCE',
        raw: source || 'Unknown',
        ...parseMethod(source || ''),
        detail: taintedData
          ? { label: '污点值', value: <code style={styles.codeInline}>{taintedData}</code> }
          : undefined,
      },
      {
        type: 'SINK',
        raw: sinkMethod || 'Unknown',
        ...parseMethod(sinkMethod || ''),
        detail: { label: '危险操作', value: <span style={{ color: '#dc2626', fontWeight: 600 }}>{danger}</span> },
      },
    ];
  }

  return parts.map((part, idx) => {
    const parsed = parseMethod(part);
    if (idx === 0) {
      return {
        type: 'SOURCE' as TraceNodeType,
        raw: part,
        ...parsed,
        detail: taintedData
          ? { label: '污点值', value: <code style={styles.codeInline}>{taintedData}</code> }
          : undefined,
      };
    }
    if (idx === parts.length - 1) {
      return {
        type: 'SINK' as TraceNodeType,
        raw: part,
        ...parsed,
        detail: { label: '危险操作', value: <span style={{ color: '#dc2626', fontWeight: 600 }}>{danger}</span> },
      };
    }
    return {
      type: 'PROPAGATOR' as TraceNodeType,
      raw: part,
      ...parsed,
      detail: { label: '传播', value: <span style={{ color: '#7c3aed' }}>数据流传递</span> },
    };
  });
}

const TraceGraph: React.FC<TraceGraphProps> = (props) => {
  const [expandedIdx, setExpandedIdx] = useState<number | null>(0);
  const nodes = buildNodes(props);

  if (nodes.length === 0) {
    return <div style={{ textAlign: 'center', padding: 24, color: '#999' }}>暂无追踪数据</div>;
  }

  return (
    <div>
      <div className="tg-steps">
        {nodes.map((node, idx) => {
          const cfg = NODE_STYLE[node.type];
          const expanded = expandedIdx === idx;
          return (
            <div
              key={idx}
              className={`tg-step${idx === nodes.length - 1 ? ' last' : ''}`}
              onClick={() => node.detail && setExpandedIdx(expanded ? null : idx)}
              style={{ cursor: node.detail ? 'pointer' : 'default' }}
            >
              <div className="tg-dot-col">
                <div
                  className="tg-dot"
                  style={{
                    background: cfg.dim,
                    color: cfg.color,
                    borderColor: cfg.color,
                  }}
                >
                  {idx + 1}
                </div>
              </div>
              <div className="tg-info">
                <div className="tg-type" style={{ color: cfg.color }}>{cfg.label}</div>
                <div className="tg-code">
                  {node.className && <span style={{ color: '#94a3b8' }}>{node.className}.</span>}
                  <span style={{ color: '#0f172a' }}>{node.methodSig || node.raw}</span>
                </div>
                {expanded && node.detail && (
                  <div className="tg-detail">
                    <span className="tg-detail-label">{node.detail.label}</span>
                    {node.detail.value}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
      <style>{`
        .tg-steps { margin-top: 8px; }
        .tg-step {
          display: flex; align-items: flex-start; gap: 12px;
          padding: 6px 0; position: relative;
        }
        .tg-step:not(.last)::before {
          content: ''; position: absolute;
          left: 11px; top: 28px; bottom: -6px;
          width: 1.5px; background: #e5e7eb;
        }
        .tg-dot-col { flex-shrink: 0; }
        .tg-dot {
          width: 24px; height: 24px; border-radius: 50%;
          display: flex; align-items: center; justify-content: center;
          font-size: 10px; font-weight: 700;
          font-family: 'JetBrains Mono', Consolas, monospace;
          border: 1.5px solid;
        }
        .tg-info { flex: 1; min-width: 0; }
        .tg-type {
          font-size: 10px; font-weight: 700;
          text-transform: uppercase; letter-spacing: 0.4px;
        }
        .tg-code {
          font-family: 'JetBrains Mono', Consolas, monospace;
          font-size: 13px; margin-top: 3px; word-break: break-all;
        }
        .tg-detail {
          margin-top: 8px; padding: 8px 10px;
          background: #f6f8fb; border: 1px solid #e5e7eb;
          border-radius: 6px; font-size: 12px;
          display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
        }
        .tg-detail-label {
          font-size: 10px; color: #94a3b8;
          text-transform: uppercase; letter-spacing: 0.5px; font-weight: 600;
        }
      `}</style>
    </div>
  );
};

const styles: Record<string, React.CSSProperties> = {
  codeInline: {
    fontFamily: 'JetBrains Mono, Consolas, monospace',
    fontSize: 12,
    background: 'rgba(0,0,0,0.06)',
    padding: '2px 8px',
    borderRadius: 4,
    color: '#d4380d',
    wordBreak: 'break-all',
  },
};

export default TraceGraph;
