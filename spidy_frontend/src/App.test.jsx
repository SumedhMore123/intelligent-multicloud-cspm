import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import App from './App';

vi.mock('./services/api', () => ({
  get: () => Promise.reject(new Error('offline')),
  post: () => Promise.reject(new Error('offline')),
  patch: () => Promise.reject(new Error('offline')),
  del: () => Promise.reject(new Error('offline')),
  put: () => Promise.reject(new Error('offline')),
  setToken: vi.fn(),
}));
vi.mock('./services/auth', () => ({
  useAuth: () => ({
    user: { email: 'admin@example.test', roles: ['Admin'] },
    loading: false,
    login: vi.fn(),
    logout: vi.fn(),
  }),
}));
const renderAt = (path='/dashboard') => render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);

describe('SPIDY application foundation', () => {
  it('renders dashboard navigation and API unavailable state', async () => {
    renderAt();
    expect(screen.getAllByText('Overview').length).toBeGreaterThan(0);
    expect((await screen.findAllByText('Unavailable')).length).toBeGreaterThan(0);
  });
  it('navigates to a cloud accounts route', async () => {
    renderAt();
    fireEvent.click(screen.getByText('Cloud Accounts'));
    await waitFor(() => expect(screen.getByText(/Cloud account metadata/i)).toBeInTheDocument());
  });
  it('shows mobile navigation control and logout action', async () => {
    renderAt();
    expect(screen.getByLabelText('Open navigation')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText('Logout')).toBeInTheDocument());
  });
  it('renders authenticated login redirect', async () => {
    renderAt('/login');
    await waitFor(() => expect(screen.getAllByText('Overview').length).toBeGreaterThan(0));
  });
  it('renders the remediation detail route and its unavailable state', async () => {
    renderAt('/remediation/finding-123');
    expect(await screen.findByText('AI Remediation Details')).toBeInTheDocument();
    expect(screen.getByText('offline')).toBeInTheDocument();
  });
});
