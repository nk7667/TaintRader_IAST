import React from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { ConfigProvider } from 'antd';
import AppLayout from './components/Layout';
import Dashboard from './pages/Dashboard';
import VulnList from './pages/VulnList';
import VulnDetail from './pages/VulnDetail';
import Projects from './pages/Projects';
import Agents from './pages/Agents';

const App: React.FC = () => (
  <ConfigProvider
    theme={{
      token: {
        colorPrimary: '#1890ff',
        borderRadius: 6,
      },
    }}
  >
    <BrowserRouter>
      <AppLayout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/vulns" element={<VulnList />} />
          <Route path="/vulns/:id" element={<VulnDetail />} />
          <Route path="/projects" element={<Projects />} />
          <Route path="/agents" element={<Agents />} />
        </Routes>
      </AppLayout>
    </BrowserRouter>
  </ConfigProvider>
);

export default App;
