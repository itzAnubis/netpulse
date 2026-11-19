let onUnauthorized = null

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn
}

function formatErrorDetail(detail, status) {
  if (!detail) return `Request failed (${status})`
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        if (typeof item === 'string') return item
        const loc = Array.isArray(item?.loc) ? item.loc.slice(1).join('.') : ''
        return loc ? `${loc}: ${item?.msg || 'Invalid value'}` : (item?.msg || JSON.stringify(item))
      })
      .join('; ')
  }
  return typeof detail === 'object' ? JSON.stringify(detail) : String(detail)
}

async function handleResponse(res, path = '') {
  const isAuthProbe = path.startsWith('/api/auth/login') || path.startsWith('/api/auth/me') || path.startsWith('/api/auth/setup')
  if (res.status === 401 && onUnauthorized && !isAuthProbe) {
    onUnauthorized()
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(formatErrorDetail(err.detail, res.status))
  }
  if (res.status === 204) {
    return null
  }
  const text = await res.text()
  return text ? JSON.parse(text) : null
}

export async function apiGet(path) {
  const res = await fetch(path, { credentials: 'same-origin' })
  return handleResponse(res, path)
}

export async function apiPost(path, body = {}) {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return handleResponse(res, path)
}

export async function apiPut(path, body = {}) {
  const res = await fetch(path, {
    method: 'PUT',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return handleResponse(res, path)
}

export async function apiDelete(path) {
  const res = await fetch(path, {
    method: 'DELETE',
    credentials: 'same-origin',
  })
  return handleResponse(res, path)
}

export async function apiUpload(path, formData) {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    body: formData,
  })
  return handleResponse(res, path)
}
