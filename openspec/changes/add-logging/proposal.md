# Proposal

## Why

現在の `certpull` は、ログを標準エラー出力に INFO レベル固定で出すだけである。systemd のタイマーや Windows のタスクスケジューラから無人で定期実行すると、更新の検知、保存、サービス操作の履歴を後から確認する手段がない。運用者がログの出力先とレベルを選べ、テキストファイルとして残せるようにする。

## What Changes

- ログをテキストファイルへ出力できるようにする。出力先は CLI 引数 `--log <ファイル>` または設定ファイルの `log_file` で指定する。両方を指定した場合は `--log` を優先する。
- ログレベルを設定ファイルの `log_level` (`error` / `warn` / `info` / `debug` / `trace`) で指定できるようにする。未指定の場合は現在と同じ `info` とする。ログレベルを指定する CLI 引数は追加しない。
- 出力形式は現在と同じ人間が読めるテキストとする。JSON など他の形式は追加しない。
- ログファイルのローテーション、サイズ制限、世代管理は行わない。ファイルは追記で開き、保守は運用側 (logrotate など) に任せる。
- 出力先を指定しない場合は、現在どおり標準エラー出力に出す。既存の運用 (journald への取り込みなど) は変わらない。
- 秘密鍵と passphrase をログに出さない既存の要件は、ファイル出力にも同じように適用する。
- 同梱の設定例 (`examples/certpull.toml`、`examples/windows/certpull.toml`) と README に、新しい設定項目と `--log` の説明を追加する。
- 最終確認で検出された既存の依存関係の指摘に対応する。`Cargo.lock` の `serde_json` を脆弱性の修正版に、`serde`、`serde_core`、`serde_derive` を取り消されていない版に更新する。

破壊的変更: なし。`--config` のみの既存の呼び出し、既存の設定ファイル、終了コードは変わらない。追加する `--log`、`log_file`、`log_level` はすべて任意である。ただし、`certpull --config <TOML> --log <ファイル>` を受け付けるため、使い方の表示 (`USAGE`) は変わる。

design で決めること:
- `--log` の指定位置 (`--config` の前後どちらでも受け付けるか)。
- ファイル指定時に標準エラー出力へも出すか。
- ログファイルを開けない場合の扱い (終了コードとメッセージ)。
- ログファイルの権限 (Linux は 0600 など、Windows は ACL)。
- 設定の読み込み前に起きる失敗 (引数や設定ファイルの誤り) をどこへ出すか。

## Capabilities

### New Capabilities
- `logging`: ログの出力先 (標準エラー出力またはテキストファイル)、ログレベル、出力形式、ローテーションを行わないことなど、診断ログの振る舞い。

### Modified Capabilities
- `acm-certificate-export`: 「設定の読み込み」に `--log` 引数と、設定ファイルの `log_file`、`log_level` を追加する。「秘密情報の非出力」の対象に、ログファイルを明記する。

## Impact

- 影響する crate:
  - `certpull` (バイナリ): `src/main.rs` (引数の解析、ロガーの初期化順序)、`src/logging.rs` (ファイルへの出力、レベルの指定)、`src/settings.rs` (`log_file`、`log_level` の読み込みと検証)、`tests/cli.rs` (結合テスト)。
  - `certpull-core`: 影響なし。
- 公開 API / CLI / 設定: 任意の引数 `--log` と、任意の設定項目 `log_file`、`log_level` を追加する (上記のとおり破壊的変更なし)。環境変数 `CERTPULL_LOG_FILE`、`CERTPULL_LOG_LEVEL` も、既存の `CERTPULL_` による上書きの仕組みでそのまま使える。
- 依存 crate: 追加なし。ログ出力は既存の `tracing` と `tracing-subscriber` (`fmt`、`std`) と標準ライブラリで実現する。監査対応は既存の `serde_json` と `serde` 系のロック版の更新に限り、マニフェストは変更しない。
- ドキュメントと例: `README.md`、`examples/certpull.toml`、`examples/windows/certpull.toml` (`settings.rs` の同梱例のテストも対象)。
