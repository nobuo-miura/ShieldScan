import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'

import { I18nProvider } from '../i18n/I18nProvider.jsx'
import { HeaderCard } from './HeaderCard.jsx'

// 保存先のキーは非公開なので、テストからは実際の値を直接使います。
const STORAGE_KEY = 'shieldscan.lang'

// renderWithI18n は指定言語の I18nProvider でくるんで描画します。
// 翻訳の経路（バックエンドのキー → 辞書 → 画面）をそのまま通します。
function renderWithI18n(ui, lang) {
  localStorage.setItem(STORAGE_KEY, lang)
  return render(<I18nProvider>{ui}</I18nProvider>)
}

// hsts はバックエンドが返す形そのままのヘッダー診断結果です。
const hsts = {
  name: 'Strict-Transport-Security',
  present: true,
  value: 'max-age=31536000; includeSubDomains',
  score: 15,
  max_score: 20,
  status: 'warning',
  description: { key: 'analyzer.header.hsts.desc' },
  advice: { key: 'analyzer.header.hsts.advice.no_preload' },
}

describe('HeaderCard', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('折りたたみ時はヘッダー名・状態・スコアを出す', () => {
    renderWithI18n(<HeaderCard header={hsts} index={0} />, 'ja')

    expect(screen.getByText('Strict-Transport-Security')).toBeInTheDocument()
    expect(screen.getByText('要改善')).toBeInTheDocument()
    expect(screen.getByText('15')).toBeInTheDocument()
    expect(screen.getByText('/20')).toBeInTheDocument()
    // 説明とアドバイスは開くまで出さない。
    expect(screen.queryByText(/中間者攻撃/)).not.toBeInTheDocument()
  })

  it('クリックすると値・説明・アドバイスを翻訳して出す', () => {
    renderWithI18n(<HeaderCard header={hsts} index={0} />, 'ja')

    fireEvent.click(screen.getByText('Strict-Transport-Security'))

    expect(screen.getByText('現在の値')).toBeInTheDocument()
    expect(screen.getByText('max-age=31536000; includeSubDomains')).toBeInTheDocument()
    expect(screen.getByText(/中間者攻撃/)).toBeInTheDocument()
    expect(screen.getByText(/preloadディレクティブを追加/)).toBeInTheDocument()
  })

  it('同じ結果を英語でも表示できる', () => {
    renderWithI18n(<HeaderCard header={hsts} index={0} />, 'en')

    expect(screen.getByText('Needs work')).toBeInTheDocument()

    fireEvent.click(screen.getByText('Strict-Transport-Security'))

    expect(screen.getByText('Current value')).toBeInTheDocument()
    expect(screen.getByText(/man-in-the-middle/)).toBeInTheDocument()
    expect(screen.getByText(/Adding the preload directive/)).toBeInTheDocument()
  })

  it('アドバイスがない場合はアドバイス欄を出さない', () => {
    const good = {
      ...hsts,
      score: 20,
      status: 'good',
      value: 'max-age=31536000; includeSubDomains; preload',
      advice: undefined,
    }
    renderWithI18n(<HeaderCard header={good} index={0} />, 'ja')

    expect(screen.getByText('良好')).toBeInTheDocument()
    fireEvent.click(screen.getByText('Strict-Transport-Security'))

    expect(screen.getByText(/中間者攻撃/)).toBeInTheDocument()
    expect(screen.queryByText(/preloadディレクティブを追加/)).not.toBeInTheDocument()
  })

  it('ヘッダーがない場合は未設定として表示する', () => {
    const missing = {
      ...hsts,
      present: false,
      value: '',
      score: 0,
      status: 'missing',
      advice: { key: 'analyzer.header.hsts.advice.missing' },
    }
    renderWithI18n(<HeaderCard header={missing} index={0} />, 'ja')

    expect(screen.getByText('未設定')).toBeInTheDocument()
    expect(screen.getByText('0')).toBeInTheDocument()

    fireEvent.click(screen.getByText('Strict-Transport-Security'))
    // 値が空のときは「現在の値」の欄を出さない。
    expect(screen.queryByText('現在の値')).not.toBeInTheDocument()
  })

  it('知らない状態が来ても未設定の見た目で落ちない', () => {
    // バックエンドが新しい status を返しても画面が壊れないこと。
    renderWithI18n(<HeaderCard header={{ ...hsts, status: 'unknown' }} index={0} />, 'ja')

    expect(screen.getByText('未設定')).toBeInTheDocument()
  })
})
