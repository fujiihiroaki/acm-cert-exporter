# Tasks

## 1. certpull: debug ログ

- [x] 1.1 `main.rs` で有効な設定を、`acm.rs` で確認とエクスポートの開始と完了、状態、可否、シリアル番号を出力する。結合テストで各行が `DEBUG` で出ることを確認する
- [x] 1.2 `FileStore::current_serial_for` を両 OS で実装して更新要否を出力し、保存とバックアップの開始と完了を追加する。結合テストで、更新あり、変更なし、エクスポート失敗の各経路の行を確認する
- [x] 1.3 `restart.rs` で設定検証とサービス操作の開始と完了を出力する。モックを使うテストで、実サービスを操作せずに確認する
- [x] 1.4 `cargo test -p certpull` が成功することを確認する

## 2. certpull: trace ログと文書

- [x] 2.1 `store.rs` と `store/backup.rs` にファイル単位の操作のログを追加する。結合テストで、4ファイルの作成と入れ替えが `trace` で出て、`debug` と `info` では出ないことを確認する
- [x] 2.2 `store/windows.rs` の再試行にログを追加する (`unsafe` は追加しない)。Windows の単体テストで、回数と OS エラーコードが出ることを確認する
- [x] 2.3 `trace` の結合テストで、秘密鍵、passphrase (生の値と Base64)、認証情報、PEM がログにないことを確認する
- [x] 2.4 `README.md` の `log_level` の説明に、`debug` と `trace` の出力内容を追記し、実際のログと一致することを確認する
- [x] 2.5 `cargo test -p certpull` が成功することを確認する

## 3. certpull: エラー時の呼び出し履歴

- [x] 3.1 `[profile.release]` に `debug = "line-tables-only"` を追加し、Windows では同じビルドの PDB を実行ファイルと一緒に配布する手順を README に記載する。3.2 の実装後、Linux と Windows のリリースビルドで失敗箇所の `certpull` の関数名が出ることを確認する
- [x] 3.2 `diagnostics.rs` を追加し、`acm.rs`、`store.rs`、`restart.rs` の失敗箇所と `main.rs` の `start` から呼ぶ。結合テストで、AWS、書き込み、`NotExportable` の失敗では `trace` で履歴が1回出て、`debug` では出ないことを確認する
- [x] 3.3 履歴に秘密情報と原因エラーの文字列がないことをテストで確認し、`README.md` に履歴の内容とビルド環境のパスが含まれ得ることを追記する
- [x] 3.4 `cargo test -p certpull` が成功することを確認する

## 4. 全体の確認

- [x] 4.1 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit` が成功することを確認する
