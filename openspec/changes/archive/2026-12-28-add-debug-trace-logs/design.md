# Design

## Context

`log_level` の解析と絞り込みは実装済みで、足りないのはログの呼び出しだけです。絞り込みは target が `certpull` または `certpull::` で始まるイベントだけを通します。

## Goals / Non-Goals

**Goals:**
- `tracing::debug!` と `tracing::trace!` を `certpull` crate に追加する。

**Non-Goals:**
- 外部ライブラリのログ、処理時間の計測、ログの形式の変更。

## Decisions

### ログは `certpull` crate だけに置く
`certpull-core` に置くと target が `certpull_core` になり、今の絞り込みで捨てられます。core に `tracing` を足して絞り込みを広げる代わりに、trait 実装の側で出力します。

| 場所 | debug | trace |
|---|---|---|
| `main.rs` | ログ初期化後に有効な設定 | なし |
| `acm.rs` | 確認とエクスポートの開始と完了、状態、可否、シリアル番号 | なし |
| `store.rs` | 更新要否、保存の開始と完了 | 一時ファイル、入れ替え、保存中の印、残った作業ファイルの削除 |
| `store/backup.rs` | バックアップの開始と完了、作成しない理由 | コピーと世代の切り替え |
| `store/windows.rs` | なし | 再試行の回数と OS エラーコード |
| `restart.rs` | 設定検証とサービス操作の開始と完了 | なし |

### 更新要否の判定は `FileStore::current_serial_for` で記録する
今は Windows だけで実装している `current_serial_for` を、両 OS で実装します。判定には core の `run` と同じ `certpull_core::same_serial` を使うため、記録と実際の分岐はずれません。core から通知する trait やコールバックを足す案は、ログのために公開 API が増えるため採りません。

```rust
impl CertificateStore for FileStore {
    async fn current_serial_for(&self, remote: &str) -> Result<Option<String>, ExportError>;
}
```

追加・変更する型と trait はありません。`thiserror` の variant、feature flag、所有権や Send/Sync の制約も変わりません。

### 呼び出し履歴は `certpull` 側の発生箇所で取得する
`std::backtrace::Backtrace::force_capture` を使います。`RUST_BACKTRACE` の指定は不要で、依存も増えません。`acm` と `store` はライブラリ側、`restart` と `main` はバイナリ側にあるため、ライブラリに `diagnostics` モジュールを置きます。

```rust
// diagnostics.rs
pub fn capture_error_stack();
pub fn trace_error_stack();
```

- `trace` が無効なら履歴を取得しません。
- 失敗箇所でフレームだけを取得し、最初の履歴をプロセス内に保持します。`main.rs` の `start` は `block_on` から戻った後で `trace_error_stack` を呼びます。まだ履歴がなければその場で取得し、シンボル解決とログ出力を1回だけ行います。async の処理中にデバッグ情報を読み込みません。
- ACM の確認やサービス操作の失敗では、最適化で async 関数名が省かれても処理を識別できるよう、名前付きの非インライン関数で履歴を取得します。
- 継続する失敗 (`warn` を出して続ける処理や再試行) では呼びません。
- `certpull-core` の `run` 内で起きる失敗 (`NotIssued`、`NotExportable`、`PassphraseGeneration` など) は `start` 側の履歴になります。
- ログ1件1行の要件を守るため、履歴は行ごとに `TRACE` のイベントにします。改行をエスケープして1行にまとめる案は読みにくいため採りません。
- `ExportError` に `Backtrace` を持たせる案は、`certpull-core` の公開型とエラーを作る全箇所が変わるため採りません。
- 原因エラーの文字列は、従来どおり出力しません。

### エクスポートのログは subscriber を無効にする範囲の外に置く
`export_certificate` の呼び出しは、passphrase を守るために `NoSubscriber` を付けています。この指定は変えず、開始と完了は `await` の前後で出力します。

### 値は項目を選んで渡す
設定や AWS の応答の構造体を `?value` でまとめて出力せず、必要な項目だけを渡します。制御文字は既存のログ書き込みがエスケープします。

## Risks / Trade-offs

- [リリースビルドで失敗箇所の関数名が出ない] → ワークスペースの `[profile.release]` に `debug = "line-tables-only"` を指定し、Windows では同じビルドの PDB を実行ファイルと一緒に配布する。小規模な Windows の検証では既定設定で `__ImageBase` だった失敗箇所の関数名が、この設定で表示された。実装後に Windows と Linux の `certpull` リリースビルドで確認する。
- [ファイル名と行番号がリリースビルドで出ない] → 要件は関数名までとする。
- [履歴にビルド環境のパスが含まれ、ユーザー名が分かる] → `trace` を指定した場合だけ出る。README に記載する。
- [async と最適化で、呼び出し元の一部が省かれる] → 発生箇所の関数が読めることを確認の基準にする。
- [秘密情報が混入する] → `trace` で保存まで実行する既存の結合テストを拡張し、秘密鍵、passphrase、認証情報、PEM がないことを確認する。
- [`trace` で行数が増え、ローテーションがないためファイルが大きくなる] → 既定は `info` のまま。README に調査時だけ使うことを書く。
- [`spawn_blocking` 内のログは `with_default` を使うテストで拾えない] → 保存の経路は、バイナリを起動する結合テストで確認する。
- [Windows の再試行ログの単体テストは、別スレッドとログ呼び出し箇所のキャッシュを共有する] → `trace_retry` を通るテストを同じロックで直列化する。
