import React, { useState } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AppLayout } from './components/layout';
import {
  AccountsPage, ApprovalsPage, AuditPage, Dashboard, FindingsPage,
  IncidentsPage, IntelligencePage, RemediationPage, ResourcesPage,
  ScansPage, SettingsPage,
} from './pages';
import { useAuth } from './services/auth';
import { Button, Card, ErrorState } from './components/ui';

function Login() {
  const { login } = useAuth();
  const location = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError(null);
    if (!email.includes('@') || password.length < 12) {
      setError('Enter a valid email and a password of at least 12 characters.');
      return;
    }
    setSubmitting(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-page">
      <Card className="login-card">
        <div className="brand login-brand">SPIDY</div>
        <p className="description">Sign in to the SPIDY workspace.</p>
        <form onSubmit={submit}>
          <label>Email<input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required /></label>
          <label>Password<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} minLength={12} required /></label>
          {error && <ErrorState message={error} />}
          <Button type="submit" disabled={submitting}>{submitting ? 'Signing in...' : 'Sign in'}</Button>
        </form>
      </Card>
    </main>
  );
}

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) return <main className="page"><Card><div className="skeleton" /></Card></main>;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return children;
}

export default function App() {
  const { user, loading } = useAuth();
  if (loading) return <main className="page"><Card><div className="skeleton" /></Card></main>;
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/dashboard" replace /> : <Login />} />
      <Route path="*" element={
        <ProtectedRoute>
          <AppLayout>
            <Routes>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/cloud-accounts" element={<AccountsPage />} />
              <Route path="/findings" element={<FindingsPage />} />
              <Route path="/resources" element={<ResourcesPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/ai-intelligence" element={<IntelligencePage />} />
              <Route path="/remediation" element={<RemediationPage />} />
              <Route path="/approvals" element={<ApprovalsPage />} />
              <Route path="/audit-logs" element={<AuditPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </AppLayout>
        </ProtectedRoute>
      } />
    </Routes>
  );
}
