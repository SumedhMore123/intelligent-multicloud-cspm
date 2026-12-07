import { apiBaseUrl } from '../config';

export class ApiError extends Error {
  constructor(message, status, details = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }
}

export const TOKEN_KEY = 'spidy_access_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

function buildUrl(path, query) {
  if (!apiBaseUrl) throw new ApiError('API service is not configured.', 0);
  const normalized = path.startsWith('/api/v1') ? path : `/api/v1${path.startsWith('/') ? path : `/${path}`}`;
  const url = new URL(normalized, apiBaseUrl);
  Object.entries(query || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
  });
  return url.toString();
}

export async function api(path, options = {}) {
  const { query, timeout = 10000, ...requestOptions } = options;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  const token = getToken();

  try {
    const response = await fetch(buildUrl(path, query), {
      ...requestOptions,
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        ...(requestOptions.body ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...requestOptions.headers,
      },
    });

    if (response.status === 204) return null;
    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) {
      if (response.status === 401) {
        setToken(null);
        window.dispatchEvent(new Event('spidy:session-expired'));
      }
      const message = payload?.error?.message || payload?.detail || 'The service request could not be completed.';
      throw new ApiError(message, response.status, payload?.error?.details || null);
    }
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error.name === 'AbortError') throw new ApiError('The request timed out.', 408);
    throw new ApiError('A network failure occurred. Check the backend service and connection.', 0);
  } finally {
    clearTimeout(timer);
  }
}

export const get = (path, query, options = {}) => api(path, { ...options, method: 'GET', query });
export const post = (path, body, options = {}) => api(path, { ...options, method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });
export const patch = (path, body, options = {}) => api(path, { ...options, method: 'PATCH', body: JSON.stringify(body) });
export const put = (path, body, options = {}) => api(path, { ...options, method: 'PUT', body: JSON.stringify(body) });
export const del = (path, options = {}) => api(path, { ...options, method: 'DELETE' });
