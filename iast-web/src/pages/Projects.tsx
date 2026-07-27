import React, { useEffect, useState } from 'react';
import { Card, Table, Button, Modal, Form, Input, Tag, message } from 'antd';
import { PlusOutlined } from '@ant-design/icons';
import { getProjectList, createProject } from '../api';

const Projects: React.FC = () => {
  const [projects, setProjects] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [form] = Form.useForm();

  const loadProjects = async () => {
    setLoading(true);
    try {
      const res = await getProjectList();
      setProjects(res.data || []);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadProjects(); }, []);

  const handleCreate = async () => {
    try {
      const values = await form.validateFields();
      await createProject(values);
      message.success('项目创建成功');
      setModalOpen(false);
      form.resetFields();
      loadProjects();
    } catch (e) {
      message.error('项目创建失败');
    }
  };

  const columns = [
    { title: 'ID', dataIndex: 'id', key: 'id', width: 60 },
    { title: '名称', dataIndex: 'name', key: 'name', render: (v: string) => <Tag color="blue">{v}</Tag> },
    { title: '描述', dataIndex: 'description', key: 'description', ellipsis: true },
    { title: 'Agent数', dataIndex: 'agent_count', key: 'agent_count', width: 80 },
    {
      title: '漏洞数', dataIndex: 'vuln_count', key: 'vuln_count', width: 120,
      render: (v: number) => <Tag color={v > 0 ? 'red' : 'green'}>{v}</Tag>,
    },
    { title: '创建时间', dataIndex: 'created_at', key: 'created_at', width: 180 },
  ];

  return (
    <Card
      title="项目管理"
      hoverable
      extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => setModalOpen(true)}>新建项目</Button>}
    >
      <Table
        dataSource={projects}
        columns={columns}
        rowKey="id"
        loading={loading}
        pagination={false}
      />

      <Modal
        title="创建项目"
        open={modalOpen}
        onOk={handleCreate}
        onCancel={() => { setModalOpen(false); form.resetFields(); }}
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="项目名称" rules={[{ required: true, message: 'Please input project name' }]}>
            <Input placeholder="例如: my-spring-app" />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={3} placeholder="项目简要描述" />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  );
};

export default Projects;
