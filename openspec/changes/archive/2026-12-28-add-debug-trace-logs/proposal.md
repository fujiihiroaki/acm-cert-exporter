# Proposal

## Why

`log_level` は `debug` と `trace` を指定できますが、その2つのレベルのログが1件もないため、出力は `info` と同じです。更新されない理由や保存の失敗箇所を、運用者がログから調べられるようにします。

## What Changes

- `debug` で、有効な設定、ACM から取得した証明書の状態、更新要否の判定、各処理の開始と完了を出力する。
- `trace` で、ファイル単位の操作と、Windows の共有違反などによる再試行を出力する。
- `trace` で、実行が失敗した場合に、`certpull` 側の発生箇所で取得した呼び出し履歴 (stacktrace) を出力する。
- リリースビルドで呼び出し履歴の関数名を解決できるようにし、Windows では実行ファイルと同じビルドの PDB を一緒に配布する。
- `error`、`warn`、`info` の出力内容、設定項目、既定のレベル (`info`) は変えない。
- AWS SDK などの外部ライブラリのログは、引き続き出力しない。
- README の `log_level` の説明に、`debug` と `trace` で出る内容を追記する。
- 破壊的変更 (pub API、DB スキーマ、CLI 引数) はない。`certpull` のライブラリに呼び出し履歴を出力する pub 関数を追加する。新しい依存 crate はない。

## Capabilities

### New Capabilities

なし。

### Modified Capabilities

- `logging`: `debug` と `trace` で出力する内容と、追加するログに含めてはならない情報の要件を加える。

## Impact

- 影響する crate は `certpull` だけです。`certpull-core` は変更しません。
- 対象は `lib.rs`、新しい `diagnostics.rs`、`main.rs`、`acm.rs`、`store.rs`、`store/backup.rs`、`store/windows.rs`、`restart.rs`、結合テスト、`README.md` です。
- `debug` と `trace` を指定している環境では、ログの行数が増えます。
