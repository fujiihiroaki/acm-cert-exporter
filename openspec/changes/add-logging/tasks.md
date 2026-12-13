# Tasks

## 1. certpull: 設定 (`settings.rs`)

- [x] 1.1 `RawSettings` と `Settings` に `log_file` (`Option<PathBuf>`、空白だけは `None`) と `log_level` (`LevelFilter`、未指定は `INFO`) を追加する。`settings.rs` の単体テストで、未指定の既定値、TOML の値、`CERTPULL_LOG_FILE` / `CERTPULL_LOG_LEVEL` による上書き、空白だけの `log_file` を確認する
- [x] 1.2 `log_level` を `error` / `warn` / `info` / `debug` / `trace` に限定し、大文字小文字を区別しないで解析する。`off`、数字、その他の値はエラーにする。単体テストで、各有効値と、無効値のエラーメッセージに `log_level` が含まれることを確認する
- [x] 1.3 `examples/certpull.toml` と `examples/windows/certpull.toml` に、コメントアウトした `log_file` と `log_level` の例を追加する。既存の `shipped_examples_load_with_the_optional_section_disabled_or_enabled` を含む `cargo test -p certpull settings` が成功することを確認する

## 2. certpull: ログの出力先 (`logging.rs`)

- [x] 2.1 `open_log_file(path)` を実装する。追記と新規作成で開き、親ディレクトリは作らない。失敗時のメッセージにパスを含める。一時ディレクトリを使う単体テストで、新規作成、既存内容への追記、親ディレクトリがない場合の失敗、ディレクトリを指定した場合の失敗を確認する
- [x] 2.2 `MakeWriter` から整形済みのログを専用スレッドへ送り、終了時に残りを書き出す。単体テストで、行に日時、レベル、メッセージがあり制御文字がないこと、`certpull` 以外のターゲットのログが `trace` でも出ないこと、`log_level = warn` で `info` が出ないことを確認する
- [x] 2.3 `cargo test -p certpull logging` が成功することを確認する

## 3. certpull: 引数と起動順序 (`main.rs`)

- [x] 3.1 `parse_args` を実装し、`--config` と `--log` を順序に関係なく受け付ける。値の欠落、空の `--log`、重複、未知の引数は `USAGE` で失敗し、`--help` / `-h` は従来どおり単独のときだけ有効とする。`USAGE` を `--log` を含む表示へ更新する。単体テストで各ケースを確認する
- [x] 3.2 起動を「引数解析、設定の読み込み、出力先の決定、ログファイルを開く、`set_global_default`、実行」の順にする。出力先の優先順位は `--log`、`log_file`、標準エラー出力とする。手順 1〜3 の失敗は `with_default` の標準エラー出力用 subscriber で報告する。`cargo check -p certpull` が成功し、既存の `tests/cli.rs` が変更なしで通ることを確認する
- [x] 3.3 `tests/cli.rs` に結合テストを追加する。確認する内容は次のとおり。
  - `--log` でファイルへ出力し、標準エラー出力にログが出ない。
  - 設定の `log_file` で出力する。
  - `--log` が `log_file` より優先される。
  - 環境変数 `CERTPULL_LOG_FILE` が `log_file` を上書きする。
  - 相対パスはカレントディレクトリ基準である。
  - 既存のファイルへ追記し、切り詰めない。
  - ログファイルを開けない場合は AWS へリクエストせず、保存先を変更せず、標準エラー出力に理由を出して非ゼロで終了する。
  - 必須項目の不足は標準エラー出力に出て、ログファイルには何も出ない。
  - 無効な `log_level` は標準エラー出力に出て、非ゼロで終了する。
  - `--log` の値が欠けた場合は使い方を出して非ゼロで終了する。
  - 実際の AWS や実サービスは呼ばず、既存のモックと一時ディレクトリを使う。
- [x] 3.4 秘密情報の結合テストを追加する。ログファイルを指定し `log_level = "trace"` で保存まで実行して、ログファイルに秘密鍵の内容と passphrase (生の値と Base64) が含まれないことを確認する。既存の標準エラー出力向けのテストと同じ検査を使う
- [x] 3.5 `cargo test -p certpull` が成功することを確認する

## 4. ドキュメント

- [x] 4.1 `README.md` に、`--log`、`log_file`、`log_level`、環境変数による上書き、ファイル指定時は標準エラー出力へ出さないこと、設定の失敗は標準エラー出力へ出ること、ローテーションを行わないこと (外部ツールで保守する)、ログファイルの権限は運用で管理することを記載する。記載したコマンドと設定例が、そのまま実行できることを一時ディレクトリで確認する
- [x] 4.2 `examples/systemd/` と `examples/windows/register-certpull-task.ps1` の起動コマンドは変更しない (既定の動作が変わらないことを確認する)。ログファイルを使う場合の記述例が必要かを確認し、必要なら README に追記する

## 5. 最終確認

- [x] 5.1 `Cargo.lock` の `serde_json` を `1.0.157` に、取り消された `serde`、`serde_core`、`serde_derive` を `1.0.230` に更新する。ロックファイルの差分と `cargo audit` で対象の指摘が解消したことを確認する
- [x] 5.2 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit` がすべて成功することを確認する。実行できなかったコマンドがあれば報告する
- [x] 5.3 `openspec validate "add-logging" --strict` が成功することを確認する

## Workflow follow-up

- プロジェクトのレビュー要件を満たしてから、変更をアーカイブする。
- アーカイブ後に、`openspec/specs/logging/spec.md` が作られ、`acm-certificate-export` の「設定の読み込み」と「秘密情報の非出力」が更新されていることを確認する。
