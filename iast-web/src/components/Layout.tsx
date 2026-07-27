import React from 'react';
import { Layout as AntLayout, Menu, Typography } from 'antd';
import {
  DashboardOutlined,
  BugOutlined,
  ProjectOutlined,
  SecurityScanOutlined,
  DesktopOutlined,
} from '@ant-design/icons';
import { useNavigate, useLocation } from 'react-router-dom';

const { Header, Sider, Content } = AntLayout;
const { Title } = Typography;

// 主题色：参考 TaintRadar SAST 配色（低饱和度 Snyk/SonarQube 风格）
const PRIMARY_COLOR = '#2563eb';
const ACCENT_DIM = 'rgba(37,99,235,0.08)';

const menuItems = [
  { key: '/', icon: <DashboardOutlined />, label: '总览' },
  { key: '/vulns', icon: <BugOutlined />, label: '漏洞' },
  { key: '/projects', icon: <ProjectOutlined />, label: '项目' },
  { key: '/agents', icon: <DesktopOutlined />, label: 'Agent监控' },
];

const AppLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const navigate = useNavigate();
  const location = useLocation();

  return (
    <AntLayout style={{ minHeight: '100vh' }}>
      <Sider
        width={220}
        style={{
          background: '#ffffff',
          borderRight: '1px solid #e5e7eb',
          boxShadow: 'none',
        }}
      >
        {/* 品牌区：渐变 logo + 文字 */}
        <div
          style={{
            height: 64,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
            padding: '0 20px',
            borderBottom: '1px solid #e5e7eb',
          }}
        >
          <div
            style={{
              width: 36,
              height: 36,
              borderRadius: 8,
              background: PRIMARY_COLOR,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#fff',
            }}
          >
            <SecurityScanOutlined style={{ fontSize: 18 }} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <span style={{ fontSize: 15, fontWeight: 700, color: '#0f172a', letterSpacing: -0.3 }}>
              LiveTaint
            </span>
            <span style={{ fontSize: 10, color: '#94a3b8', marginTop: 1 }}>IAST Platform</span>
          </div>
        </div>
        <Menu
          theme="light"
          mode="inline"
          selectedKeys={[location.pathname]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
          style={{ borderRight: 0, marginTop: 8, background: 'transparent', flex: 1 }}
        />
        {/* 底部版本区 */}
        <div
          style={{
            padding: '14px 20px',
            borderTop: '1px solid #e5e7eb',
            fontSize: 11,
            color: '#94a3b8',
            display: 'flex',
            alignItems: 'center',
            gap: 6,
          }}
        >
          <span style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', background: '#16a34a' }} />
          LiveTaint IAST · v1.0.0
        </div>
      </Sider>
      <AntLayout>
        <Header
          style={{
            background: '#ffffff',
            padding: '0 28px',
            display: 'flex',
            alignItems: 'center',
            boxShadow: 'none',
            borderBottom: '1px solid #e5e7eb',
            justifyContent: 'space-between',
          }}
        >
          <Title level={4} style={{ margin: 0, color: '#0f172a', fontWeight: 600 }}>
            LiveTaint IAST 平台
          </Title>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>
            Interactive Application Security Testing
          </span>
        </Header>
        <Content
          style={{
            margin: 0,
            padding: 24,
            background: '#f6f8fb',
            minHeight: 280,
          }}
        >
          {children}
        </Content>
      </AntLayout>
      <style>{`
        .ant-layout-sider .ant-menu-item-selected {
          background: ${ACCENT_DIM} !important;
          color: ${PRIMARY_COLOR} !important;
          font-weight: 600;
        }
        .ant-layout-sider .ant-menu-item-selected .anticon {
          color: ${PRIMARY_COLOR} !important;
        }
        .ant-layout-sider .ant-menu-item:hover {
          color: #0f172a !important;
        }
      `}</style>
    </AntLayout>
  );
};

export default AppLayout;
