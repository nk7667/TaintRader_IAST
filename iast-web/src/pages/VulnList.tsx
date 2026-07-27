import React, { useEffect, useState } from 'react';
import { Table, Tag, Select, Button, Space, Card, message } from 'antd';
import { useNavigate } from 'react-router-dom';
import { getVulnList, updateVulnStatus, batchUpdateVulnStatus } from '../api';

const severityColors: Record<string, string> = {
  Critical: '#cf1322', High: '#d46b08', Medium: '#d4b106', Low: '#1890ff',
};
const statusColors: Record<string, string> = {
  OPEN: 'red', CONFIRMED: 'blue', FIXED: 'green', IGNORED: 'default',
};

// 漏洞类型颜色映射（与 Dashboard 饼图、VulnDetail 保持一致）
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

const statusLabels: Record<string, string> = {
  CONFIRMED: '已确认',
  FIXED: '已修复',
  IGNORED: '已忽略',
};

const VulnList: React.FC = () => {
  const navigate = useNavigate();
  const [data, setData] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [selectedRowKeys, setSelectedRowKeys] = useState<number[]>([]);

  const loadData = async (p = page, f = filters) => {
    setLoading(true);
    try {
      const res = await getVulnList({ page: p, page_size: 20, ...f });
      setData(res.data.items || []);
      setTotal(res.data.total || 0);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadData(); }, []);

  const handleStatus = async (id: number, status: string) => {
    try {
      await updateVulnStatus(id, { status, operator: 'admin' });
      message.success(`状态已更新为${statusLabels[status] || status}`);
      loadData();
    } catch (e) {
      message.error('状态更新失败');
    }
  };

  const handleBatchStatus = async (status: string) => {
    try {
      await batchUpdateVulnStatus({ ids: selectedRowKeys, status, operator: 'admin' });
      message.success(`批量状态已更新为${statusLabels[status] || status}`);
      setSelectedRowKeys([]);
      loadData();
    } catch (e) {
      message.error('批量状态更新失败');
    }
  };

  const updateFilter = (key: string, value: string | undefined) => {
    const f = { ...filters, [key]: value || '' };
    setFilters(f);
    setPage(1);
    loadData(1, f);
  };

  const columns = [
    {
      title: 'ID', dataIndex: 'id', key: 'id', width: 60,
      render: (v: number) => <a onClick={() => navigate(`/vulns/${v}`)}>#{v}</a>,
    },
    { title: '类型', dataIndex: 'vuln_type', key: 'vuln_type', width: 150, render: (v: string) => <Tag color={vulnTypeColors[v] || 'red'}>{v}</Tag> },
    { title: '严重度', dataIndex: 'severity', key: 'severity', width: 100, render: (v: string) => <Tag color={severityColors[v]}>{v}</Tag> },
    { title: '污点来源', dataIndex: 'source', key: 'source', ellipsis: true, width: 180 },
    { title: '危险函数', dataIndex: 'sink_method', key: 'sink_method', ellipsis: true, width: 180 },
    { title: '请求URL', dataIndex: 'request_url', key: 'request_url', ellipsis: true, width: 200 },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 100,
      render: (v: string) => <Tag color={statusColors[v]}>{v}</Tag>,
    },
    { title: '次数', dataIndex: 'count', key: 'count', width: 70 },
    {
      title: '操作', key: 'actions', width: 220,
      render: (_: any, record: any) => (
        <Space size="small">
          {record.status === 'OPEN' && (
            <Button size="small" type="primary" onClick={() => handleStatus(record.id, 'CONFIRMED')}>确认</Button>
          )}
          <Button size="small" onClick={() => handleStatus(record.id, 'FIXED')}>已修复</Button>
          <Button size="small" danger onClick={() => handleStatus(record.id, 'IGNORED')}>忽略</Button>
        </Space>
      ),
    },
  ];

  return (
    <Card title="漏洞列表" hoverable>
      <Space style={{ marginBottom: 16 }}>
        <Select
          placeholder="漏洞类型"
          allowClear
          style={{ width: 160 }}
          onChange={(v) => updateFilter('vuln_type', v)}
          options={[
            { value: 'CommandInjection', label: '命令注入' },
            { value: 'SqlInjection', label: 'SQL注入' },
            { value: 'PathTraversal', label: '路径遍历' },
            { value: 'XPathInjection', label: 'XPath注入' },
            { value: 'LDAPInjection', label: 'LDAP注入' },
            { value: 'SSRF', label: 'SSRF' },
            { value: 'Deserialization', label: '反序列化' },
            { value: 'XSS', label: 'XSS' },
          ]}
        />
        <Select
          placeholder="严重度"
          allowClear
          style={{ width: 120 }}
          onChange={(v) => updateFilter('severity', v)}
          options={[
            { value: 'Critical', label: '严重' },
            { value: 'High', label: '高危' },
            { value: 'Medium', label: '中危' },
            { value: 'Low', label: '低危' },
          ]}
        />
        <Select
          placeholder="状态"
          allowClear
          style={{ width: 120 }}
          onChange={(v) => updateFilter('status', v)}
          options={[
            { value: 'OPEN', label: '待处理' },
            { value: 'CONFIRMED', label: '已确认' },
            { value: 'FIXED', label: '已修复' },
            { value: 'IGNORED', label: '已忽略' },
          ]}
        />
        {selectedRowKeys.length > 0 && (
          <>
            <Button type="primary" onClick={() => handleBatchStatus('CONFIRMED')}>批量确认</Button>
            <Button danger onClick={() => handleBatchStatus('IGNORED')}>批量忽略</Button>
            <Button onClick={() => handleBatchStatus('FIXED')}>批量修复</Button>
          </>
        )}
      </Space>
      <Table
        dataSource={data}
        columns={columns}
        rowKey="id"
        loading={loading}
        rowClassName={() => 'vuln-table-row'}
        scroll={{ x: 'max-content' }}
        rowSelection={{
          selectedRowKeys,
          onChange: (keys: React.Key[]) => setSelectedRowKeys(keys as number[]),
        }}
        pagination={{
          total,
          current: page,
          pageSize: 20,
          onChange: (p) => { setPage(p); loadData(p); },
        }}
        onRow={(record) => ({
          onDoubleClick: () => navigate(`/vulns/${record.id}`),
          style: { cursor: 'pointer' },
        })}
      />
      <style>{`
        .vuln-table-row:hover > td {
          background: rgba(37,99,235,0.08) !important;
        }
      `}</style>
    </Card>
  );
};

export default VulnList;
