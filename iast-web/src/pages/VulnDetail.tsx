import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { Card, Descriptions, Tag, Button, Space, Spin, message, Divider } from 'antd';
import { ArrowLeftOutlined } from '@ant-design/icons';
import { getVulnDetail, updateVulnStatus } from '../api';
import TraceGraph from '../components/TraceGraph';

const statusColors: Record<string, string> = {
  OPEN: 'red', CONFIRMED: 'blue', FIXED: 'green', IGNORED: 'default',
};

// 严重度徽章配色（参考 TaintRadar SAST 的 -dim 背景风格）
const severityBadge: Record<string, { color: string; dim: string }> = {
  Critical: { color: '#dc2626', dim: 'rgba(220,38,38,0.10)' },
  High: { color: '#ea580c', dim: 'rgba(234,88,12,0.10)' },
  Medium: { color: '#ca8a04', dim: 'rgba(202,138,4,0.10)' },
  Low: { color: '#16a34a', dim: 'rgba(22,163,74,0.10)' },
};

// 漏洞类型徽章配色（按类型区分，参考 TaintRadar SAST finding-type）
const typeBadge: Record<string, { color: string; dim: string }> = {
  CommandInjection: { color: '#dc2626', dim: 'rgba(220,38,38,0.10)' },
  SqlInjection: { color: '#7c3aed', dim: 'rgba(124,58,237,0.10)' },
  PathTraversal: { color: '#ca8a04', dim: 'rgba(202,138,4,0.10)' },
  XPathInjection: { color: '#ca8a04', dim: 'rgba(202,138,4,0.10)' },
  LDAPInjection: { color: '#dc2626', dim: 'rgba(220,38,38,0.10)' },
  XSS: { color: '#ea580c', dim: 'rgba(234,88,12,0.10)' },
  SSRF: { color: '#0891b2', dim: 'rgba(8,145,178,0.10)' },
  Deserialization: { color: '#dc2626', dim: 'rgba(220,38,38,0.10)' },
};

const vulnTypeLabels: Record<string, string> = {
  CommandInjection: '命令注入',
  SqlInjection: 'SQL注入',
  PathTraversal: '路径穿越',
  XPathInjection: 'XPath注入',
  LDAPInjection: 'LDAP注入',
  XSS: 'XSS',
  SSRF: 'SSRF',
  Deserialization: '反序列化',
};

// 内联徽章组件（彩色文字 + 半透明背景）
const Badge: React.FC<{ color: string; dim: string; text: string }> = ({ color, dim, text }) => (
  <span
    style={{
      display: 'inline-block',
      fontSize: 11,
      fontWeight: 700,
      padding: '3px 8px',
      borderRadius: 4,
      fontFamily: 'JetBrains Mono, Consolas, monospace',
      background: dim,
      color,
      letterSpacing: 0.3,
    }}
  >
    {text}
  </span>
);

const VulnDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [vuln, setVuln] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (id) loadVuln();
  }, [id]);

  const loadVuln = async () => {
    try {
      const res = await getVulnDetail(Number(id));
      setVuln(res.data);
    } catch (e) {
      message.error('Failed to load vulnerability');
    } finally {
      setLoading(false);
    }
  };

  const handleStatus = async (status: string) => {
    try {
      await updateVulnStatus(Number(id), { status, operator: 'admin' });
      message.success(`状态已更新为${status === 'CONFIRMED' ? '已确认' : status === 'FIXED' ? '已修复' : '已忽略'}`);
      loadVuln();
    } catch (e) {
      message.error('Failed to update status');
    }
  };

  if (loading) return <Spin size="large" style={{ display: 'block', margin: '100px auto' }} />;
  if (!vuln) return <div>Vulnerability not found</div>;

  const sev = severityBadge[vuln.severity] || { color: '#6b7280', dim: 'rgba(107,114,128,0.10)' };
  const typ = typeBadge[vuln.vuln_type] || { color: '#6b7280', dim: 'rgba(107,114,128,0.10)' };

  return (
    <div>
      <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/vulns')} style={{ marginBottom: 16 }}>
        返回列表
      </Button>

      <Card hoverable>
        {/* 漏洞头部：严重度 + 类型徽章 + Source→Sink 摘要 + 状态 */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: 10,
          padding: '4px 0 16px',
          flexWrap: 'wrap',
        }}>
          <Badge color={sev.color} dim={sev.dim} text={vuln.severity.toUpperCase()} />
          <Badge color={typ.color} dim={typ.dim} text={vulnTypeLabels[vuln.vuln_type] || vuln.vuln_type} />
          <span style={{ fontSize: 13, color: '#94a3b8', fontFamily: 'JetBrains Mono, Consolas, monospace' }}>
            #{vuln.id}
          </span>
          <span style={{ flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', gap: 8, overflow: 'hidden' }}>
            <code style={{ color: '#2563eb', fontSize: 12, fontFamily: 'JetBrains Mono, Consolas, monospace', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {vuln.source}
            </code>
            <span style={{ color: '#94a3b8', fontSize: 11 }}>→</span>
            <code style={{ color: '#dc2626', fontSize: 12, fontFamily: 'JetBrains Mono, Consolas, monospace', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {vuln.sink_method}
            </code>
          </span>
          <Tag color={statusColors[vuln.status]} style={{ margin: 0 }}>{vuln.status}</Tag>
        </div>

        <Descriptions bordered column={2} size="small">
          <Descriptions.Item label="漏洞类型">{vuln.vuln_type}</Descriptions.Item>
          <Descriptions.Item label="严重度">{vuln.severity}</Descriptions.Item>
          <Descriptions.Item label="状态">{vuln.status}</Descriptions.Item>
          <Descriptions.Item label="发现次数">{vuln.count}</Descriptions.Item>
          <Descriptions.Item label="污点来源" span={2}>{vuln.source}</Descriptions.Item>
          <Descriptions.Item label="危险函数" span={2}>{vuln.sink_method}</Descriptions.Item>
          <Descriptions.Item label="污点数据" span={2}>
            <code style={{ background: '#f5f5f5', padding: '2px 8px', borderRadius: 4 }}>{vuln.tainted_data}</code>
          </Descriptions.Item>
          <Descriptions.Item label="请求URL" span={2}>{vuln.request_url}</Descriptions.Item>
          <Descriptions.Item label="首次发现">{vuln.first_seen}</Descriptions.Item>
          <Descriptions.Item label="最近发现">{vuln.last_seen}</Descriptions.Item>
        </Descriptions>

        <Divider orientation={"left" as any}>污点追踪链路 (Security Trace)</Divider>
        <TraceGraph
          propagationPath={vuln.propagation_path}
          source={vuln.source}
          sinkMethod={vuln.sink_method}
          vulnType={vuln.vuln_type}
          taintedData={vuln.tainted_data}
        />

        <Divider orientation={"left" as any}>操作</Divider>
        <Space>
          {vuln.status === 'OPEN' && (
            <Button type="primary" onClick={() => handleStatus('CONFIRMED')}>
              确认
            </Button>
          )}
          <Button onClick={() => handleStatus('FIXED')}>
            标记已修复
          </Button>
          <Button danger onClick={() => handleStatus('IGNORED')}>
            忽略(误报)
          </Button>
        </Space>
      </Card>
    </div>
  );
};

export default VulnDetail;
