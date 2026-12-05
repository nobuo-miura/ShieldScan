import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, errorMessage, postJSON } from './api.js'

// mockFetch は fetch を差し替え、与えた応答を返させます。
// unstubGlobals が有効なので、テストごとに元へ戻ります。
function mockFetch(response) {
  const fetch = vi.fn().mockResolvedValue(response)
  vi.stubGlobal('fetch', fetch)
  return fetch
}

// jsonResponse は fetch の戻り値に必要な最小限の形を作ります。
function jsonResponse(ok, body) {
  return { ok, json: async () => body }
}

describe('postJSON', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('JSON を POST して応答を返す', async () => {
    const fetch = mockFetch(jsonResponse(true, { total_score: 75, grade: 'B' }))

    await expect(postJSON('/api/analyze', { url: 'https://example.com' }))
      .resolves.toEqual({ total_score: 75, grade: 'B' })

    expect(fetch).toHaveBeenCalledWith('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    })
  })

  it('エラー応答を ApiError にして翻訳キーを運ぶ', async () => {
    const detail = { key: 'api.error.blocked_address', params: { ip: '169.254.169.254' } }
    mockFetch(jsonResponse(false, { error: detail }))

    const response = postJSON('/api/analyze', { url: 'http://169.254.169.254/' })

    await expect(response).rejects.toBeInstanceOf(ApiError)
    await expect(response).rejects.toHaveProperty('detail', detail)
    // message にはキーが入るので、ログに出しても何のエラーか分かる。
    await expect(response).rejects.toHaveProperty('message', 'api.error.blocked_address')
  })

  it('エラー本文が文字列でも受け取れる', async () => {
    mockFetch(jsonResponse(false, { error: 'invalid URL' }))

    const response = postJSON('/api/analyze', {})

    await expect(response).rejects.toBeInstanceOf(ApiError)
    await expect(response).rejects.toHaveProperty('detail', 'invalid URL')
    await expect(response).rejects.toHaveProperty('message', 'invalid URL')
  })

  it('エラー本文がなければ不明なエラーとして扱う', async () => {
    mockFetch(jsonResponse(false, {}))

    const response = postJSON('/api/analyze', {})

    await expect(response).rejects.toBeInstanceOf(ApiError)
    await expect(response).rejects.toHaveProperty('detail', { key: 'api.error.unknown' })
    await expect(response).rejects.toHaveProperty('message', 'api.error.unknown')
  })

  it('fetch 自体の失敗はそのまま伝える', async () => {
    const fetch = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'))
    vi.stubGlobal('fetch', fetch)

    await expect(postJSON('/api/analyze', {})).rejects.toThrow('Failed to fetch')
  })
})

describe('errorMessage', () => {
  it('ApiError からは翻訳キーを取り出す', () => {
    const detail = { key: 'api.error.invalid_url' }
    expect(errorMessage(new ApiError(detail))).toEqual(detail)
  })

  it('それ以外の例外からはメッセージ文字列を取り出す', () => {
    // ネットワークエラーなどは訳文を持たないため、そのまま表示する。
    expect(errorMessage(new TypeError('Failed to fetch'))).toBe('Failed to fetch')
  })
})
