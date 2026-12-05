# Contributing to ShieldScan

[English](CONTRIBUTING.md) | [日本語](#日本語)

Thanks for your interest. This is a small project, so the process is light.

## Before you start

- **Found a security vulnerability?** Do not open an issue — see [SECURITY.md](SECURITY.md).
- **Planning a large change?** Open an issue first so we can agree on the approach before you write code.
- **Small fix?** Just send a pull request.

## Development setup

Requires Go 1.27.4+, Node 26+, and optionally Docker.

```bash
git clone https://github.com/nobuo-miura/ShieldScan
cd ShieldScan
```

Run the backend (port 8080):

```bash
cd backend && go run ./cmd/server
```

Run the frontend in a separate terminal (port 5173, proxies `/api` to the backend):

```bash
cd frontend && npm install && npm run dev
```

### Scanning localhost during development

SSRF protection blocks private addresses by default, so you cannot scan a service on your own machine. Opt out for local work only:

```bash
(cd backend && SHIELDSCAN_ALLOW_PRIVATE=true go run ./cmd/server)
```

Never set this on a public instance — see [SECURITY.md](SECURITY.md).

## Before opening a pull request

Everything below runs in CI, so running it locally saves a round trip.
Use golangci-lint v2.15 for the local lint check, matching CI.

Run these from the repository root. Each uses a subshell, so they can be pasted one after another:

```bash
(cd backend && gofmt -l . && go vet ./... && go test -race ./... && golangci-lint run ./...)
(cd backend && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
(cd frontend && npm run lint && npm test && npm run build)
```

Full stack, as a clean clone would see it:

```bash
docker compose up --build
```

## Conventions

- **Commit messages in English**, following [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `refactor:`, `test:`.
- **Code comments in Japanese are fine** — that is the existing style. Explain *why*, not *what*.
- **Go**: follow `gofmt` and the `golangci-lint` config in [backend/.golangci.yml](backend/.golangci.yml). Exported identifiers get doc comments.
- **React**: functional components only, hooks over classes.
- **Tests**: any change to `internal/safehttp` or `internal/handlers` needs tests. Those packages are where the security-relevant logic lives.

## What makes a good pull request

- One logical change per PR.
- Explain the *why* in the description, not just the *what*.
- If you change scan behavior, say how you verified it against a real host.
- If you touch SSRF handling, describe the bypass you considered and why it is closed.

## Adding a new scan type

Each scan lives in its own file under `backend/internal/analyzer/` with a matching handler in `backend/internal/handlers/handlers.go` and a tab component in `frontend/src/components/`. When you add one:

1. Take a `context.Context` as the first parameter and thread it into every request.
2. Use `safehttp.NewClient` or `safehttp.NewDialer` — never construct a bare `http.Client`. That is what keeps SSRF protection in place.
3. Validate the target with `safehttp.ValidateURL` in the handler before scanning.

## Releasing

Releases are cut by hand; only the container images are automated.

1. Move the `[Unreleased]` section of `CHANGELOG.md` under a new version heading with today's date, and bump `version` in `frontend/package.json` and `frontend/package-lock.json`.
2. Tag the merged commit and push the tag. The repository's tag ruleset restricts tag creation, so this needs admin rights:

   ```bash
   git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z
   ```

3. Publish a GitHub release for that tag. **Publishing the release is what triggers the `Release` workflow** — pushing the tag alone publishes no images. The workflow is read from the commit the tag points at, so a tag created before `release.yml` existed publishes nothing, however the release is created.
4. For a pre-release, use a tag such as `vX.Y.Z-rc.1` and mark the release as a pre-release. The workflow publishes only its exact version tag. For stable releases, `latest` follows the highest published stable version, and each `X.Y` follows the highest published patch in that series. GitHub's Latest label does not affect the image tags. The leading `v` is dropped from image tags. Use release tags without SemVer build metadata (`+…`).

### First release only

GHCR creates new packages as private. Open each package's settings (`shieldscan-backend`, `shieldscan-frontend`), change its visibility to public, and confirm both images can be pulled anonymously. Replace `X.Y.Z` with the exact published image tag, including the suffix for a pre-release.

```bash
docker logout ghcr.io
docker pull ghcr.io/nobuo-miura/shieldscan-backend:X.Y.Z
docker pull ghcr.io/nobuo-miura/shieldscan-frontend:X.Y.Z
```

The README's default command uses `latest`, which is available after the first stable image release. For a pre-release, set `SHIELDSCAN_TAG` to its exact image tag.

### If the workflow fails

Re-run the same run from the Actions page rather than re-tagging. A re-run keeps the release event context, so the build provenance still records the tag it was built from.

The workflow builds and attests both images before applying any public tags. A registry failure can still leave a tag updated on just one package. While an alias is out of sync, set `SHIELDSCAN_TAG` to an exact version that is available for both packages.

Re-run the failed release to repair its exact version tags. The workflow recalculates aliases on each run. To repair `latest`, re-run the highest published stable release. To repair an `X.Y` alias, re-run the highest published patch release in that series. If GitHub no longer allows a re-run, publish a new patch in the affected series to restore its alias.

---

## 日本語

小さなプロジェクトなので、プロセスは軽めです。

### 始める前に

- **脆弱性を見つけた場合** はIssueを立てず、[SECURITY.md](SECURITY.md) を参照してください。
- **大きな変更を予定している場合** は、実装前にIssueで方針をすり合わせましょう。
- **小さな修正** はそのままPRを送ってください。

### 開発環境

Go 1.27.4以降、Node 26以降が必要です（Dockerは任意）。

バックエンド（ポート8080）:

```bash
cd backend && go run ./cmd/server
```

フロントエンド（別ターミナル、ポート5173。`/api` をバックエンドにプロキシします）:

```bash
cd frontend && npm install && npm run dev
```

**開発中に localhost をスキャンしたい場合**、既定ではSSRF防御がプライベートアドレスを拒否します。ローカル作業に限り以下で無効化できます。

```bash
(cd backend && SHIELDSCAN_ALLOW_PRIVATE=true go run ./cmd/server)
```

公開インスタンスでは絶対に設定しないでください。

### PRを出す前に

以下はすべてCIでも実行されます。手元で通しておくと往復が減ります。
ローカルの lint には CI と同じ golangci-lint v2.15 を使ってください。

```bash
(cd backend && gofmt -l . && go vet ./... && go test -race ./... && golangci-lint run ./...)
(cd backend && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
(cd frontend && npm run lint && npm test && npm run build)
docker compose up --build
```

### 規約

- **コミットメッセージは英語**、[Conventional Commits](https://www.conventionalcommits.org/) 形式（`feat:` `fix:` `docs:` `chore:` `ci:` `refactor:` `test:`）。
- **コードコメントは日本語でOK**（既存のスタイルです）。*何を* ではなく *なぜ* を書いてください。
- **Go**: `gofmt` と [backend/.golangci.yml](backend/.golangci.yml) の設定に従う。エクスポートされた識別子にはdocコメントを付ける。
- **React**: 関数コンポーネントのみ、クラスではなくフックを使う。
- **テスト**: `internal/safehttp` と `internal/handlers` への変更にはテストが必要です。セキュリティ上重要なロジックがある場所です。

### 新しいスキャン種別を追加する場合

各スキャンは `backend/internal/analyzer/` の個別ファイル、`backend/internal/handlers/handlers.go` のハンドラー、`frontend/src/components/` のタブコンポーネントで構成されます。追加時は:

1. 第1引数に `context.Context` を取り、全リクエストに引き渡すこと。
2. `safehttp.NewClient` / `safehttp.NewDialer` を使うこと。素の `http.Client` を作らないでください。SSRF防御が外れます。
3. ハンドラーでスキャン前に `safehttp.ValidateURL` を通すこと。

### リリース手順

リリースは手動で切ります。自動化されているのはコンテナイメージの公開だけです。

1. `CHANGELOG.md` の `[Unreleased]` を新しいバージョン見出し（当日の日付付き）に移し、`frontend/package.json` と `frontend/package-lock.json` の `version` を上げます。
2. マージ済みのコミットにタグを打って push します。タグのルールセットで作成が制限されているため、admin 権限が必要です。

   ```bash
   git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z
   ```

3. そのタグに対して GitHub Release を公開します。**`Release` ワークフローの起動契機は Release の公開です。** タグを push しただけではイメージは公開されません。ワークフローはタグが指すコミットから読み込まれるため、`release.yml` が存在しない時点のタグは、どう Release を作っても何も公開されません。
4. プレリリースでは `vX.Y.Z-rc.1` のようなタグを使用し、Release 作成時に pre-release を指定してください。そのバージョンのタグだけが公開されます。安定版の `latest` は公開済みの安定版のうちバージョンが最も大きいもの、`X.Y` は同じ系列でパッチ番号が最も大きいものを指します。GitHub の Latest 指定はイメージタグに影響しません。イメージタグからは先頭の `v` が外れます。リリースタグには SemVer のビルドメタデータ（`+…`）を付けないでください。

#### 初回リリースのみ

GHCR は新規パッケージを private で作ります。各パッケージ（`shieldscan-backend` / `shieldscan-frontend`）の設定で visibility を public に変更し、未ログインで両方を取得できることを確認してください。`X.Y.Z` は公開されたイメージのバージョンタグに置き換えます。プレリリースの場合は接尾辞も含めてください。

```bash
docker logout ghcr.io
docker pull ghcr.io/nobuo-miura/shieldscan-backend:X.Y.Z
docker pull ghcr.io/nobuo-miura/shieldscan-frontend:X.Y.Z
```

README の既定コマンドが使う `latest` は、最初の安定版イメージの公開後に取得できます。プレリリースを使う場合は `SHIELDSCAN_TAG` にそのイメージのバージョンタグを指定してください。

#### ワークフローが失敗した場合

タグを打ち直すのではなく、Actions の画面から同じ実行を Re-run してください。イベントのコンテキストが保たれるため、ビルド来歴も正しいタグを記録したまま再実行できます。

公開タグを付ける前に両イメージをビルドし、来歴に署名します。レジストリへの書き込みが失敗すると、片方のパッケージだけタグが更新されることがあります。エイリアスが揃うまでの間は、両パッケージで取得できる同一バージョンを `SHIELDSCAN_TAG` に指定してください。

失敗した Release のバージョンタグを揃えるには、その実行を Re-run してください。エイリアスの更新対象は毎回判定します。`latest` を揃えるには公開済みの安定版のうちバージョンが最も大きい版、`X.Y` を揃えるにはその系列でパッチ番号が最も大きい版の実行を Re-run してください。GitHub で再実行できなくなった場合は、対象系列の新しいパッチ版を公開してエイリアスを更新してください。
