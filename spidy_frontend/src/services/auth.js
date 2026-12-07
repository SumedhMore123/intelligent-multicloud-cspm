import React, { createContext, useContext, useEffect, useState } from 'react';
import { get, post, setToken } from './api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    get('/auth/me').then((current) => {
      if (active) setUser(current);
    }).catch(() => {
      if (active) setUser(null);
    }).finally(() => {
      if (active) setLoading(false);
    });
    const expired = () => setUser(null);
    window.addEventListener('spidy:session-expired', expired);
    return () => {
      active = false;
      window.removeEventListener('spidy:session-expired', expired);
    };
  }, []);

  async function login(email, password) {
    const result = await post('/auth/login', { email, password });
    if (!result?.access_token) throw new Error('The backend did not return an access token.');
    setToken(result.access_token);
    const current = await get('/auth/me');
    setUser(current);
    return current;
  }

  function logout() {
    setToken(null);
    setUser(null);
  }

  return React.createElement(AuthContext.Provider, { value: { user, loading, login, logout } }, children);
}

export function useAuth() {
  return useContext(AuthContext) || { user: null, loading: false, login: async () => {}, logout: () => {} };
}
