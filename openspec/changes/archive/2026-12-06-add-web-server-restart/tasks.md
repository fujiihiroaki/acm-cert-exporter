# Tasks

## 1. certpull-core: 保存後のサービス操作

- [x] 1.1 `ServiceRestarter`、`NoRestart`、`Outcome`、サービス操作用の `ExportError` を追加する。AWS SDK や OS 依存の追加がなく、エラーの `Display` と `Debug` が原因に含まれる任意の文字列を表示しないことをテストする。
- [x] 1.2 `run` で証明書一式の保存に成功した場合だけ、設定検証、サービス操作の順に呼ぶ。初回保存と更新での呼び出し順、未設定・シリアル番号一致・保存失敗でのスキップ、設定検証失敗時にサービスを操作しないことをモックで確認する。
- [x] 1.3 設定検証またはサービス操作の失敗後も、保存済みの証明書を残してエラーを返す。同じシリアル番号で再実行し、古い未完了の印があってもエクスポート・保存・設定検証・サービス操作を行わないことをテストする。状態ファイルは新設しない。
- [x] 1.4 `cargo test -p certpull-core` を実行し、既存の保存・バックアップのテストも通ることを確認する。

## 2. certpull: 設定、OS アダプター、CLI

- [x] 2.1 Windows の `binary` の必須条件と Apache の検証コマンドを、設計の OS 別の記述に合わせて仕様差分に明記する。外部コマンドの出力をそのままログに出さない方針を設計に反映し、`openspec validate "add-web-server-restart" --strict` で確認する。
- [x] 2.2 任意の `[web_server]` と `CERTPULL_WEB_SERVER__*` による上書きを実装する。未設定、部分指定、OS 別の既定値、Windows の `reload` と `binary` 省略、先頭が `-` または許可外の文字を含むサービス名を設定テストで確認する。不正な設定が ACM 呼び出しおよび保存の前に非ゼロで終了することも CLI で確認する。
- [x] 2.3 `tokio` の `process` と `time` を有効にし、シェルを通さずに固定引数で実行する子プロセスの処理を追加する。起動失敗、非ゼロ終了、設定検証の 30 秒とサービス操作の 120 秒の期限、期限超過時の子プロセス終了を、代替プロセスとテスト用の時計または短縮した期限で確認する。秘密情報を模した標準出力・標準エラーがログに出ないことも確認する。
- [x] 2.4 Linux で nginx の `-t`、Apache の `configtest`、`systemctl` の `reload` / `restart` を組み立てる。既定の実行ファイルと `binary` 指定、サービス名を単一の引数として渡すこと、検証失敗時に `systemctl` を呼ばないことを代替実行環境で確認する。
- [x] 2.5 Windows で `nginx.exe -t` / `httpd.exe -t` を実行し、nginx の作業ディレクトリを `binary` の親に設定する。`Win32_System_Services` を有効にし、SCM で停止完了を待ってから起動し、実行状態まで待つ。承認済みの `unsafe` は `crates/certpull/src/restart/windows.rs` の SCM 呼び出しに限り、`// SAFETY:` コメントと RAII でハンドルの寿命を明示する。モックで停止済みの場合、停止・起動の順序、SCM エラー、120 秒の期限、ハンドルの解放を確認する。
- [x] 2.6 CLI の `--config` にサービス操作を組み込む。ACM とサービスをモックに置き換え、未設定・変更なし・操作成功は 0、保存・設定検証・サービス操作の失敗は非ゼロになることを確認する。保存後の失敗では 4 つの PEM が残り、同じシリアル番号での再実行ではサービスを操作しないこと、ログで対象サービスと失敗した操作を識別できることも確認する。
- [x] 2.7 `README.md`、`AGENTS.md`、`examples/` を更新する。Linux / Windows の設定例が読み込めることを確認し、対象サービスに必要な権限、サービスが参照する PEM の保存先、スケジューラでの失敗検知、原因を直してからの手動復旧を記載する。手動操作の例はテストで実サービスに対して実行しない。
- [x] 2.8 `cargo test -p certpull` を実行する。Linux と Windows の両方で、実際の AWS やサービスに接続せず OS 別のコードをビルド・テストする。

## 3. Workspace: 最終確認

- [x] 3.1 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p certpull`、`cargo test --workspace`、`cargo audit`、`openspec validate "add-web-server-restart" --strict` を実行し、結果を記録する。未実施の確認があれば理由を明記する。

### 検証結果 (2026-12-06、レビュー対応後)

| コマンド | Windows | Linux (WSL、Rust 1.94.1) |
| --- | --- | --- |
| `cargo fmt --all -- --check` | 成功 | 未実施。WSL のツールチェーンに `rustfmt` はなく、同じソースを Windows 側で検査した。 |
| `cargo check --workspace --all-targets` | 成功 | 成功 |
| `cargo clippy --workspace --all-targets -- -D warnings` | 成功 | 成功 |
| `cargo test -p certpull` | 56 件成功 | 42 件成功 |
| `cargo test --workspace` | 75 件成功 | 61 件成功 |
| `cargo audit` | 成功。脆弱性の報告なし。 | 未実施。両環境で共通の `Cargo.lock` を Windows 側で監査した。 |
| `openspec validate "add-web-server-restart" --strict` | 成功 | 未実施。同じ変更ファイルを Windows 側で検証した。 |

テストは模擬 ACM、代替コマンド、SCM のモックを使って実施した。実際の AWS や Web サーバーを操作する運用検証は行っていない。

## 4. レビュー後の修正

- [x] 4.1 Windows の設定検証用 `.exe` の相対パスを設定エラーにし、Linux の設定検証がシグナルで終了した場合は終了コードがない理由をログに出す。両方を CLI テストで確認する。
- [x] 4.2 `Outcome` を `Unchanged` / `Exported` に戻し、`ServiceRestarter::enabled` と公開型 `NoRestart` を削除する。保存とサービス操作の順序、未設定時と更新なし時の振る舞いを検証する。
- [x] 4.3 Windows では同じ実行が停止要求を出した場合に限り、通常の期限後も最大 30 秒は起動に向けて処理を継続する。タイムアウト後に起動できた場合も異常終了し、同じシリアル番号での次回実行では再試行しない。短縮した期限とモックで確認する。
