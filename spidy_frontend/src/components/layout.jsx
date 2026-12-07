import React, { useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useAuth } from '../services/auth';

const items = [
  ['/dashboard', 'Overview'], ['/cloud-accounts', 'Cloud Accounts'], ['/findings', 'Security Findings'],
  ['/resources', 'Resources'], ['/scans', 'Scans'], ['/incidents', 'Incidents'],
  ['/ai-intelligence', 'AI Intelligence'], ['/remediation', 'Remediation'],
  ['/approvals', 'Approvals'], ['/audit-logs', 'Audit Logs'], ['/settings', 'Settings'],
];

export function AppLayout({ children }) {
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const { user, logout } = useAuth();
  const isAdmin = user?.roles?.includes('Admin');
  const visibleItems = items.filter(([path]) => isAdmin || path !== '/audit-logs');

  return (
    <div className="shell">
      <button className="mobile-menu" aria-label="Open navigation" onClick={() => setOpen(!open)}>☰</button>
      <aside className={`sidebar ${open ? 'open' : ''}`}>
        <div className="brand">SPIDY <span>Cloud security posture</span></div>
        <nav aria-label="Main navigation">
          {visibleItems.map(([path, label]) => (
            <NavLink key={path} to={path} onClick={() => setOpen(false)} className={({ isActive }) => isActive ? 'nav active' : 'nav'}>{label}</NavLink>
          ))}
        </nav>
        <small>{user?.display_name || user?.email || 'Authenticated user'}</small>
      </aside>
      <main>
        <header>
          <div><span className="eyebrow">SPIDY PLATFORM</span><h1>{items.find((x) => x[0] === location.pathname)?.[1] || 'SPIDY'}</h1></div>
          <div className="header-actions"><button className="profile" aria-label="Logout" onClick={logout}>Logout</button></div>
        </header>
        {children}
      </main>
    </div>
  );
}
