import React, { useEffect, useState } from 'react';
import { Card, Table, Tag, Spin } from 'antd';
import { getAgentList } from '../api';
import { useNavigate } from 'react-router-dom';

const Agents: React.FC = () => {
  const [agents, setAgents] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const loadAgents = async () => {
    setLoading(true);
    try {
      const res = await getAgentList();
      setAgents(res.data || []);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadAgents(); }, []);

  const columns = [
    { title: 'ID', dataIndex: 'id', key: 'id', width: 60 },
    { title: '应用名', dataIndex: 'app_name', key: 'app_name', width: 150 },
    { title: '主机名', dataIndex: 'hostname', key: 'hostname', width: 150 },
    { title: 'PID', dataIndex: 'pid', key: 'pid', width: 80 },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 100,
      render: (v: string) => v === 'online' ? <Tag color="green">在线</Tag> : <Tag color="red">离线</Tag>,
    },
    { title: '项目ID', dataIndex: 'project_id', key: 'project_id', width: 80 },
    { title: '最后心跳', dataIndex: 'last_heartbeat', key: 'last_heartbeat', width: 180 },
    { title: '注册时间', dataIndex: 'created_at', key: 'created_at', width: 180 },
  ];

  return (
    <Card title="Agent 监控">
      <Spin spinning={loading}>
        <Table
          dataSource={agents}
          columns={columns}
          rowKey="id"
          pagination={false}
          onRow={(record) => ({
            onDoubleClick: () => navigate(`/vulns?agent_id=${record.id}`),
          })}
        />
      </Spin>
    </Card>
  );
};

export default Agents;
