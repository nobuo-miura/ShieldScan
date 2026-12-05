import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { FALLBACK_LANG, SUPPORTED_LANGS, createTranslator, detectLang, storeLang } from './i18n.js'

// 保存先のキーは非公開なので、テストからは実際の値を直接使います。
const STORAGE_KEY = 'shieldscan.lang'

// setNavigatorLanguages は navigator.languages を差し替え、テスト後に戻します。
function setNavigatorLanguages(languages) {
  const original = Object.getOwnPropertyDescriptor(navigator, 'languages')
  Object.defineProperty(navigator, 'languages', { value: languages, configurable: true })
  return () => {
    if (original) {
      Object.defineProperty(navigator, 'languages', original)
    } else {
      delete navigator.languages
    }
  }
}

describe('detectLang', () => {
  let restoreNavigator = () => {}

  beforeEach(() => {
    localStorage.clear()
  })

  afterEach(() => {
    restoreNavigator()
    restoreNavigator = () => {}
  })

  it('保存済みの選択を最優先する', () => {
    restoreNavigator = setNavigatorLanguages(['en-US'])
    localStorage.setItem(STORAGE_KEY, 'ja')
    expect(detectLang()).toBe('ja')
  })

  it('保存値が対応外の言語なら無視する', () => {
    restoreNavigator = setNavigatorLanguages(['ja-JP'])
    localStorage.setItem(STORAGE_KEY, 'fr')
    expect(detectLang()).toBe('ja')
  })

  it('保存がなければブラウザの言語設定を使う', () => {
    restoreNavigator = setNavigatorLanguages(['ja-JP', 'en-US'])
    expect(detectLang()).toBe('ja')
  })

  it('対応していない言語しかなければ英語にする', () => {
    restoreNavigator = setNavigatorLanguages(['fr-FR', 'de-DE'])
    expect(detectLang()).toBe(FALLBACK_LANG)
  })

  it('localStorage が使えなくてもブラウザの言語設定で判定する', () => {
    restoreNavigator = setNavigatorLanguages(['ja'])
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('localStorage is not available')
    })
    expect(detectLang()).toBe('ja')
  })
})

describe('storeLang', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('選択した言語を保存し、detectLang が読み出せる', () => {
    storeLang('ja')
    expect(localStorage.getItem(STORAGE_KEY)).toBe('ja')
    expect(detectLang()).toBe('ja')
  })

  it('保存に失敗しても例外を投げない', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('quota exceeded')
    })
    expect(() => storeLang('ja')).not.toThrow()
  })
})

describe('createTranslator().t', () => {
  it('UIラベルを辞書から引く', () => {
    expect(createTranslator('ja').t('ui.status.good')).toBe('良好')
    expect(createTranslator('en').t('ui.status.good')).toBe('Good')
  })

  it('キーが空なら空文字を返す', () => {
    expect(createTranslator('ja').t('')).toBe('')
    expect(createTranslator('ja').t(undefined)).toBe('')
  })

  it('辞書にないキーはキーそのものを返す', () => {
    // 訳文に化けて消えるより、キーが画面に出たほうが翻訳漏れに気づける。
    expect(createTranslator('ja').t('ui.does.not.exist')).toBe('ui.does.not.exist')
  })

  it('パラメータを差し込む', () => {
    const { t } = createTranslator('en')
    expect(t('analyzer.ssl.finding.legacy_tls.title', { version: 'TLS 1.0' }))
      .toBe('Outdated TLS version in use: TLS 1.0')
  })

  it('値のないプレースホルダはそのまま残す', () => {
    const { t } = createTranslator('en')
    expect(t('analyzer.ssl.finding.legacy_tls.title', { other: 1 })).toContain('{{version}}')
  })

  it('count に応じて英語の単数・複数を切り替える', () => {
    const { t } = createTranslator('en')
    expect(t('ui.ssl.days_left', { count: 1 })).toBe('(1 day left)')
    expect(t('ui.ssl.days_left', { count: 5 })).toBe('(5 days left)')
  })

  it('日本語には複数形がないので常に同じ形を使う', () => {
    const { t } = createTranslator('ja')
    expect(t('ui.ssl.days_left', { count: 1 })).toBe('（残 1 日）')
    expect(t('ui.ssl.days_left', { count: 5 })).toBe('（残 5 日）')
  })

  it('日本語の辞書にないキーは英語で補う', () => {
    // _one は英語にしかない。訳文が欠けても表示が壊れないことを確認する。
    expect(createTranslator('ja').t('ui.ssl.days_left_one', { count: 1 })).toBe('(1 day left)')
  })
})

describe('createTranslator().tm', () => {
  it('バックエンドの {key, params} を訳す', () => {
    const { tm } = createTranslator('ja')
    expect(tm({ key: 'ui.status.warning' })).toBe('要改善')
    expect(tm({ key: 'analyzer.ssl.finding.legacy_tls.title', params: { version: 'TLS 1.1' } }))
      .toBe('古いTLSバージョン使用中: TLS 1.1')
  })

  it('空のメッセージは空文字にする', () => {
    const { tm } = createTranslator('ja')
    expect(tm(null)).toBe('')
    expect(tm(undefined)).toBe('')
  })

  it('文字列で来た場合はそのまま表示する', () => {
    // fetch 自体の失敗など、翻訳キーではない素の文字列が渡ることがある。
    expect(createTranslator('ja').tm('Failed to fetch')).toBe('Failed to fetch')
  })
})

describe('createTranslator().formatDate', () => {
  it('表示言語ごとの書式に整える', () => {
    const value = '2026-12-05T00:00:00Z'
    const ja = createTranslator('ja').formatDate(value)
    const en = createTranslator('en').formatDate(value)
    expect(ja).toContain('2026')
    expect(en).toContain('2026')
    expect(ja).not.toBe(en)
  })

  it('Date インスタンスも受け取る', () => {
    expect(createTranslator('en').formatDate(new Date('2026-12-05T00:00:00Z'))).toContain('2026')
  })

  it('日付として解釈できない値は空文字にする', () => {
    expect(createTranslator('en').formatDate('not a date')).toBe('')
    expect(createTranslator('en').formatDate(undefined)).toBe('')
  })
})

describe('SUPPORTED_LANGS', () => {
  it('辞書を持つ言語だけを並べる', () => {
    const codes = SUPPORTED_LANGS.map((l) => l.code)
    expect(codes).toEqual(['en', 'ja'])
    for (const lang of SUPPORTED_LANGS) {
      // 切り替えUIに出る言語は、必ず訳が引けること。
      expect(createTranslator(lang.code).t('ui.status.good')).not.toBe('ui.status.good')
    }
  })
})
