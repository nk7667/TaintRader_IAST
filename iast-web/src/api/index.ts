import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 10000,
});

// Stats
export const getStatsOverview = () => api.get('/stats/overview');
export const getStatsTrend = (days = 7) => api.get(`/stats/trend?days=${days}`);

// Vuln
export const getVulnList = (params: {
  page?: number;
  page_size?: number;
  project_id?: string;
  vuln_type?: string;
  severity?: string;
  status?: string;
}) => api.get('/vuln/list', { params });

export const getVulnDetail = (id: number) => api.get(`/vuln/${id}`);
export const updateVulnStatus = (id: number, data: { status: string; operator?: string }) =>
  api.put(`/vuln/${id}/status`, data);

export const batchUpdateVulnStatus = (data: { ids: number[]; status: string; operator?: string }) =>
  api.put('/vuln/batch-status', data);

// Project
export const getProjectList = () => api.get('/project/list');
export const getProjectDetail = (id: number) => api.get(`/project/${id}`);
export const createProject = (data: { name: string; description?: string }) =>
  api.post('/project', data);

// Agent
export const getAgentList = () => api.get('/agent/list');

export default api;
