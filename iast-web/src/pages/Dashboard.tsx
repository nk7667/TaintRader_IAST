import React, { useEffect, useState } from 'react';
import { Card, Col, Row, Statistic, Table, Tag, Spin } from 'antd';
import {
  BugOutlined,
  WarningOutlined,
  ExclamationCircleOutlined,
  InfoCircleOutlined,
  DashboardOutlined,
  ProjectOutlined,
  LineChartOutlined,
  CheckCircleOutlined,
  PieChartOutlined,
} from '@ant-design/icons';
import { getStatsOverview, getStatsTrend, getVulnList, getProjectList } from '../api';
import type { StatOverview, Vuln } from '../types';
import { useNavigate, useSearchParams } from 'react-router-dom';

// 主题色：参考 TaintRadar SAST 配色 #2563eb
const PRIMARY_COLOR = '#2563eb';

// 漏洞类型颜色映射（与 VulnList、VulnDetail 保持一致）
const vulnTypeColors: Record<string, string> = {
  CommandInjection: '#ff4d4f',
  SqlInjection: '#d46b08',
  PathTraversal: '#d4b106',
  XPathInjection: '#722ed1',
  LDAPInjection: '#13c2c2',
  XSS: '#eb2f96',
  SSRF: '#1890ff',
  Deserialization: '#52c41a',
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

const Dashboard: React.FC = () => {
  const [loading, setLoading] = useState(true);
  const [overview, setOverview] = useState<StatOverview | null>(null);
  const [recentVulns, setRecentVulns] = useState<Vuln[]>([]);
  const [trendData, setTrendData] = useState<{ date: string; count: number }[]>([]);
  const [projectCount, setProjectCount] = useState(0);
  const [searchParams] = useSearchParams();

  const navigate = useNavigate();

  const loadData = async () => {
    try {
      const [overviewRes, vulnRes, trendRes] = await Promise.all([
        getStatsOverview(),
        getVulnList({ page: 1, page_size: 5 }),
        getStatsTrend(7),
      ]);
      setOverview(overviewRes.data);
      setRecentVulns(vulnRes.data.items || []);
      setTrendData(trendRes.data || []);
    } catch (e) {
      console.error('Failed to load dashboard data', e);
    } finally {
      setLoading(false);
    }
    // 项目数非核心数据，单独加载，失败不影响主面板
    try {
      const projectRes = await getProjectList();
      setProjectCount(Array.isArray(projectRes.data) ? projectRes.data.length : 0);
    } catch (e) {
      console.error('Failed to load project count', e);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <Spin size="large" style={{ display: 'block', margin: '100px auto' }} />;

  const severityColors: Record<string, string> = {
    Critical: '#cf1322',
    High: '#d46b08',
    Medium: '#d4b106',
    Low: '#1890ff',
  };

  // 后端 /stats/overview 仅返回 by_severity / by_status 数组，未提供扁平字段，
  // 此处从数组聚合计算 critical/high/medium/low/open/fixed
  const sevCount = (name: string) =>
    overview?.by_severity?.find(s => s.severity === name)?.count || 0;
  const statusCount = (name: string) =>
    overview?.by_status?.find(s => s.status === name)?.count || 0;

  const criticalCount = sevCount('Critical');
  const highCount = sevCount('High');
  const mediumCount = sevCount('Medium');
  const lowCount = sevCount('Low');
  const openCount = statusCount('OPEN');
  const fixedCount = statusCount('FIXED');

  const columns = [
    {
      title: '类型', dataIndex: 'vuln_type', key: 'vuln_type',
      render: (v: string) => <Tag color={vulnTypeColors[v] || 'red'}>{v}</Tag>,
    },
    { title: '严重度', dataIndex: 'severity', key: 'severity', render: (v: string) => <Tag color={severityColors[v]}>{v}</Tag> },
    { title: '污点来源', dataIndex: 'source', key: 'source', ellipsis: true },
    { title: '危险函数', dataIndex: 'sink_method', key: 'sink_method', ellipsis: true },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (v: string) => {
        const colors: Record<string, string> = { OPEN: 'red', CONFIRMED: 'blue', FIXED: 'green', IGNORED: 'default' };
        return <Tag color={colors[v]}>{v}</Tag>;
      },
    },
  ];

  const buildSearchParams = (extraParams: Record<string, string>) => {
    const params = new URLSearchParams(searchParams);
    Object.entries(extraParams).forEach(([key, value]) => {
      params.set(key, value);
    });
    return params.toString();
  };

  // SVG 趋势图渲染
  const renderTrendChart = () => {
    if (!trendData || trendData.length === 0) {
      return <div style={{ textAlign: 'center', padding: 40, color: '#999' }}>暂无数据</div>;
    }

    const width = 700;
    const height = 200;
    const padding = { top: 20, right: 30, bottom: 40, left: 50 };
    const chartW = width - padding.left - padding.right;
    const chartH = height - padding.top - padding.bottom;

    const maxCount = Math.max(...trendData.map(d => d.count), 1);
    const yMax = maxCount + 1;

    const points = trendData.map((d, i) => {
      const x = padding.left + (i / (trendData.length - 1 || 1)) * chartW;
      const y = padding.top + chartH - (d.count / yMax) * chartH;
      return { x, y, ...d };
    });

    const polylineStr = points.map(p => `${p.x},${p.y}`).join(' ');

    const yTicks = [];
    const tickCount = Math.min(maxCount + 1, 5);
    for (let i = 0; i <= tickCount; i++) {
      const val = Math.round((yMax / tickCount) * i);
      const y = padding.top + chartH - (val / yMax) * chartH;
      yTicks.push({ val, y });
    }

    return (
      <svg width="100%" viewBox={`0 0 ${width} ${height}`} style={{ maxWidth: width }}>
        <line x1={padding.left} y1={padding.top} x2={padding.left} y2={padding.top + chartH} stroke="#d9d9d9" />
        <line x1={padding.left} y1={padding.top + chartH} x2={padding.left + chartW} y2={padding.top + chartH} stroke="#d9d9d9" />
        {yTicks.map(t => (
          <line key={t.val} x1={padding.left} y1={t.y} x2={padding.left + chartW} y2={t.y} stroke="#f0f0f0" strokeDasharray="4,4" />
        ))}
        {yTicks.map(t => (
          <text key={t.val} x={padding.left - 8} y={t.y + 4} textAnchor="end" fill="#8c8c8c" fontSize={12}>{t.val}</text>
        ))}
        {points.map((p, i) => (
          <text key={i} x={p.x} y={padding.top + chartH + 20} textAnchor="middle" fill="#8c8c8c" fontSize={11}>
            {p.date ? p.date.substring(5) : ''}
          </text>
        ))}
        <polygon
          points={`${padding.left},${padding.top + chartH} ${polylineStr} ${padding.left + chartW},${padding.top + chartH}`}
          fill="rgba(99,102,241,0.08)"
        />
        <polyline points={polylineStr} fill="none" stroke={PRIMARY_COLOR} strokeWidth={2} />
        {points.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={4} fill={PRIMARY_COLOR} stroke="#fff" strokeWidth={2} />
        ))}
        {points.map((p, i) => (
          <text key={`v${i}`} x={p.x} y={p.y - 10} textAnchor="middle" fill={PRIMARY_COLOR} fontSize={12} fontWeight={600}>
            {p.count > 0 ? p.count : ''}
          </text>
        ))}
      </svg>
    );
  };

  // SVG 饼图渲染（漏洞类型分布）
  const renderPieChart = () => {
    // 优先使用 overview.by_type；为空则回退到 getVulnList 聚合结果（已在 loadData 中处理）
    const typeData = (overview?.by_type || [])
      .map(t => ({ name: t.vuln_type, value: t.count }))
      .filter(t => t.value > 0);

    if (typeData.length === 0) {
      return <div style={{ textAlign: 'center', padding: 40, color: '#999' }}>暂无数据</div>;
    }

    const total = typeData.reduce((s, d) => s + d.value, 0);
    const size = 220;
    const cx = size / 2;
    const cy = size / 2;
    const r = 90;
    const innerR = 45; // 环形图内径

    let accAngle = -Math.PI / 2; // 从顶部开始

    const slices = typeData.map(d => {
      const angle = (d.value / total) * Math.PI * 2;
      const startAngle = accAngle;
      const endAngle = accAngle + angle;
      accAngle = endAngle;

      const x1 = cx + r * Math.cos(startAngle);
      const y1 = cy + r * Math.sin(startAngle);
      const x2 = cx + r * Math.cos(endAngle);
      const y2 = cy + r * Math.sin(endAngle);

      const xi1 = cx + innerR * Math.cos(startAngle);
      const yi1 = cy + innerR * Math.sin(startAngle);
      const xi2 = cx + innerR * Math.cos(endAngle);
      const yi2 = cy + innerR * Math.sin(endAngle);

      const largeArc = angle > Math.PI ? 1 : 0;

      // 环形 slice path
      const path = [
        `M ${x1} ${y1}`,
        `A ${r} ${r} 0 ${largeArc} 1 ${x2} ${y2}`,
        `L ${xi2} ${yi2}`,
        `A ${innerR} ${innerR} 0 ${largeArc} 0 ${xi1} ${yi1}`,
        'Z',
      ].join(' ');

      // 标签位置（slice 中点）
      const midAngle = (startAngle + endAngle) / 2;
      const labelR = r + 18;
      const lx = cx + labelR * Math.cos(midAngle);
      const ly = cy + labelR * Math.sin(midAngle);
      const percentNum = (d.value / total) * 100;
      const percent = percentNum.toFixed(0);

      return {
        ...d,
        path,
        color: vulnTypeColors[d.name] || '#8c8c8c',
        label: percentNum > 8 ? `${percent}%` : '',
        lx, ly,
        anchor: (Math.cos(midAngle) > 0 ? 'start' : 'end') as 'start' | 'end',
      };
    });

    return (
      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} style={{ flexShrink: 0 }}>
          {slices.map((s, i) => (
            <path
              key={i}
              d={s.path}
              fill={s.color}
              stroke="#fff"
              strokeWidth={2}
              style={{ cursor: 'pointer' }}
            >
              <title>{`${vulnTypeLabels[s.name] || s.name}: ${s.value} (${((s.value / total) * 100).toFixed(1)}%)`}</title>
            </path>
          ))}
          {slices.map((s, i) =>
            s.label ? (
              <text key={`t${i}`} x={s.lx} y={s.ly + 4} textAnchor={s.anchor} fill="#595959" fontSize={11} fontWeight={600}>
                {s.label}
              </text>
            ) : null,
          )}
          {/* 中心总数 */}
          <text x={cx} y={cy - 6} textAnchor="middle" fill="#262626" fontSize={22} fontWeight={700}>
            {total}
          </text>
          <text x={cx} y={cy + 14} textAnchor="middle" fill="#8c8c8c" fontSize={11}>
            总计
          </text>
        </svg>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(120px, 1fr))', gap: '6px 16px', flex: 1, minWidth: 240 }}>
          {slices.map((s, i) => (
            <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
              <span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: 2, background: s.color }} />
              <span style={{ color: '#595959' }}>{vulnTypeLabels[s.name] || s.name}</span>
              <span style={{ color: '#262626', fontWeight: 600, marginLeft: 'auto' }}>{s.value}</span>
            </div>
          ))}
        </div>
      </div>
    );
  };

  return (
    <div>
      <Row gutter={[16, 16]}>
        <Col span={6}>
          <Card hoverable style={{ borderTop: `3px solid ${PRIMARY_COLOR}` }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns' }) })}>
            <Statistic title="漏洞总数" value={overview?.total || 0} prefix={<BugOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #cf1322' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', severity: 'Critical' }) })}>
            <Statistic title="严重" value={criticalCount} styles={{ content: { color: '#cf1322' } }} prefix={<ExclamationCircleOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #d46b08' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', severity: 'High' }) })}>
            <Statistic title="高危" value={highCount} styles={{ content: { color: '#d46b08' } }} prefix={<WarningOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #d4b106' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', severity: 'Medium' }) })}>
            <Statistic title="中危" value={mediumCount} styles={{ content: { color: '#d4b106' } }} prefix={<InfoCircleOutlined />} />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #1890ff' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', severity: 'Low' }) })}>
            <Statistic title="低危" value={lowCount} styles={{ content: { color: '#1890ff' } }} prefix={<InfoCircleOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #cf1322' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', status: 'OPEN' }) })}>
            <Statistic title="待处理" value={openCount} styles={{ content: { color: '#cf1322' } }} prefix={<BugOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: '3px solid #52c41a' }} onClick={() => navigate({ search: buildSearchParams({ tab: 'vulns', status: 'FIXED' }) })}>
            <Statistic title="已修复" value={fixedCount} styles={{ content: { color: '#52c41a' } }} prefix={<CheckCircleOutlined />} />
          </Card>
        </Col>
        <Col span={6}>
          <Card hoverable style={{ borderTop: `3px solid ${PRIMARY_COLOR}` }} onClick={() => navigate({ search: buildSearchParams({ tab: 'projects' }) })}>
            <Statistic title="项目数" value={projectCount} prefix={<ProjectOutlined />} />
          </Card>
        </Col>
      </Row>

      <Card title={<span><PieChartOutlined /> 漏洞类型分布</span>} style={{ marginTop: 16 }}>
        {renderPieChart()}
      </Card>

      <Card title={<span><LineChartOutlined /> 7天漏洞趋势</span>} style={{ marginTop: 16 }}>
        {renderTrendChart()}
      </Card>

      <Card title={<span><DashboardOutlined /> 最近发现漏洞</span>} style={{ marginTop: 16 }}>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={recentVulns}
          pagination={false}
          size="small"
          onRow={(record) => ({
            onClick: () => navigate({ search: buildSearchParams({ tab: 'vulns', vuln_id: String(record.id) }) }),
            style: { cursor: 'pointer' },
          })}
        />
      </Card>
    </div>
  );
};

export default Dashboard;
