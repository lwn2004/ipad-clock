// 后台 API 客户端：同源 /api，写操作带 CSRF 自定义头，
// 统一把服务端 {error:{message}} 抛成 Error(message)，401 时回调跳登录。

let onUnauthorized = null

export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler
}

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message)
    this.status = status
    this.code = code
  }
}

export async function api(path, { method = 'GET', body, headers = {} } = {}) {
  const finalHeaders = { ...headers }
  if (method !== 'GET')
    finalHeaders['X-Requested-With'] = 'fetch'
  let payload
  if (body !== undefined) {
    finalHeaders['Content-Type'] = 'application/json'
    payload = JSON.stringify(body)
  }
  let response
  try {
    response = await fetch(path, { method, headers: finalHeaders, body: payload })
  }
  catch {
    throw new ApiError(0, 'network_error', '网络请求失败，请检查连接后重试')
  }
  const text = await response.text()
  let data = null
  if (text) {
    try {
      data = JSON.parse(text)
    }
    catch {
      data = null
    }
  }
  if (!response.ok) {
    const message = data?.error?.message || `请求失败（${response.status}）`
    const code = data?.error?.code || 'http_error'
    if (response.status === 401 && onUnauthorized && !path.includes('/login'))
      onUnauthorized()
    throw new ApiError(response.status, code, message)
  }
  return data
}
