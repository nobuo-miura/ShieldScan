// Vitest の設定。vite.config.js をそのまま取り込んで test 設定だけを足します。
//
// vite.config.js 側に test を書くと、本番ビルドの設定がテストツールに依存します。
// 逆に vitest.config.js を独立させると vite.config.js が読まれなくなるため、
// mergeConfig で両方を合わせています。
import { defineConfig, mergeConfig } from 'vitest/config'

import viteConfig from './vite.config.js'

export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      // コンポーネントの描画を検証するため DOM 環境で実行します。
      environment: 'jsdom',
      // @testing-library/react の自動クリーンアップは afterEach が
      // グローバルに存在することを前提にしているため有効にします。
      // テストファイル側では何を使っているか分かるよう import も書きます。
      globals: true,
      setupFiles: ['./src/test/setup.js'],
      include: ['src/**/*.test.{js,jsx}'],
      // モックがテスト間で漏れないように毎回戻します。
      restoreMocks: true,
      // vi.stubGlobal で差し替えた fetch などを毎回元に戻します。
      unstubGlobals: true,
    },
  }),
)
