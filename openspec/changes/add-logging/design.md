# Design

## Context

- ログ基盤はすでにある。`crates/certpull/src/logging.rs` が `tracing-subscriber` の `fmt` レイヤーを組み立てる。出力先 (`MakeWriter`) とレベルは引数で受け取る。フィルターは、ターゲットが `certpull` または `certpull::` で始まるイベントだけを通す。これで AWS SDK や HTTP クライアントのログ (本文ダンプを含む) を除外している。ANSI は無効、ターゲット名は非表示である。
- `main()` は最初に `set_global_default(logging::subscriber(stderr))` を呼ぶ。レベルは `INFO` 固定である。その後に引数の解析と設定の読み込みを行い、失敗は `report_failure` が `tracing::error!` / `warn!` で標準エラー出力へ出す。
- 設定は `settings.rs` が `config` crate で読む。TOML の後に `CERTPULL_` の環境変数を重ねるため、新しい項目 `log_file`、`log_level` にも `CERTPULL_LOG_FILE`、`CERTPULL_LOG_LEVEL` が追加実装なしで効く。
- 引数は `main.rs` の `start` が手書きで解析している。`--config <ファイル>` と `--help` / `-h` だけを受け付ける。
- 制約: 非同期コンテキストでブロッキング I/O を使わない、`unwrap()` / `expect()` を本番コードで使わない、依存を増やさない (`AGENTS.md`)。

## Goals / Non-Goals

**Goals:**
- 既存のフィルター (自身のログだけ) と形式を保ったまま、出力先とレベルだけを差し替え可能にする。
- ログの出力先を決められない失敗は、必ず標準エラー出力へ出す。ログが失われる経路を作らない。

**Non-Goals:**
- ローテーション、複数の出力先への同時出力。
- ログファイルの権限制御 (OS の既定に任せる)。
- 実行中のレベル変更、ターゲットごとのレベル指定。

## Decisions

### 1. 起動を「準備」と「実行」に分け、準備の失敗は標準エラー出力へ出す

`main()` は次の順に進める。

1. 引数を解析する (`--config`、`--log`)。
2. 設定を読む (`log_file`、`log_level` を含む)。
3. 出力先を決める (`--log` > `log_file` > 標準エラー出力)。必要ならログファイルを開き、書き込みスレッドを起動する。
4. `set_global_default` を呼び、ここからログを出力先へ出す。
5. ランタイムを起動して `run` を実行する。

手順 1〜3 の失敗は、その場で `tracing::subscriber::with_default` を使い、従来と同じ形式の標準エラー出力用 subscriber で `report_failure` を呼んで報告する。global default はまだ設定しない。これで「出力先が確定する前の失敗は標準エラー出力」「ファイルを開けない場合も標準エラー出力」の2つの仕様を、同じ仕組みで満たす。

- 検討した代替案: 起動時に標準エラー出力用の global default を設定し、後でファイルへ切り替える。global default は一度しか設定できないため、`reload` レイヤーが必要になり、複雑になる。
- 検討した代替案: 失敗を `eprintln!` で出す。既存のテストが期待する `ERROR` / `WARN` の形式が変わる。

### 2. 型とシグネチャ

`settings.rs`:

```rust
pub(crate) struct Settings {
    // 既存の項目は変更しない
    pub(crate) log_file: Option<PathBuf>,
    pub(crate) log_level: LevelFilter, // tracing::level_filters::LevelFilter
}

struct RawSettings {
    // 既存の項目
    log_file: Option<String>,
    log_level: Option<String>,
}
```

- `log_file` は既存の `trimmed` で前後の空白を除く。空なら `None` とする。`web_server.binary` と違い、空は誤りにしない (仕様の「空白だけの設定値」)。
- `log_level` の前後の空白を除き、大文字小文字を区別せず `error` / `warn` / `info` / `debug` / `trace` に一致させる。設定がなければ `LevelFilter::INFO`、空文字を含む無効な値は項目名を示すエラーにする。

`main.rs`:

```rust
struct Args {
    config: PathBuf,
    log: Option<PathBuf>,
}

enum Command { Help, Run(Args) }

fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Command>; // 失敗は USAGE の anyhow エラー
```

- `--config` は必須。`--log` は任意。順序は問わない。同じ引数の重複、値の欠落、未知の引数は `USAGE` で失敗する。`--help` / `-h` は単独のときだけ有効 (従来どおり)。
- `--log` の値が空文字列のときは `USAGE` で失敗する (空白だけの `log_file` は未指定として扱う設定ファイルと異なり、引数は明示した誤りとして扱う)。

`logging.rs`:

```rust
/// ログファイルを追記用に開く。親ディレクトリは作らない。
pub(crate) fn open_log_file(path: &Path) -> Result<File>; // anyhow::Result, メッセージにパスを含める

pub(crate) struct LogWriter { /* 送信側と書き込みスレッドのハンドル */ }
// LogWriter::start は出力先を受け取り、LogWriter::finish はキューを処理し終えるまで待つ。

pub(crate) fn subscriber_at_level<W>(level: LevelFilter, writer: W)
    -> impl Subscriber + Send + Sync
where W: for<'a> MakeWriter<'a> + Send + Sync + 'static; // 既存。変更しない
```

出力先は書き込みスレッドが所有する。subscriber に渡す `MakeWriter` は整形済みのイベントをチャンネルへ送るだけで、ファイルハンドルを共有しない。

エラー型: ライブラリ crate の `certpull-core` には手を入れない。`certpull` はバイナリ crate のため、`anyhow` のメッセージで足りる。`thiserror` の variant は追加しない。

### 3. 追記で開き、権限と親ディレクトリには関与しない

`OpenOptions::new().create(true).append(true).open(path)` を使う。Linux は OS 既定の umask に従い、Windows は親ディレクトリの ACL を継承する。

- 秘密情報をログに出さないため、`privkey.pem` のような制限は付けない (確認済みの方針)。ただし ARN や保存先パスなどの運用情報は含まれるため、README に、ログの置き場所の権限を運用で管理するよう記載する。
- 親ディレクトリは作らない。誤ったパスの typo でディレクトリを作る副作用を避ける。

### 4. 実行時の書き込みを専用スレッドに分離する

実行中の標準エラー出力またはファイルへの書き込みを、標準ライブラリのチャンネルと専用スレッドに任せる。`fmt` レイヤーは日時を含む出力行を整形してキューへ送り、I/O の完了を待たない。出力行の末尾の改行以外の制御文字はエスケープする。

通常の終了経路では、最後の診断を送った後で終了通知を送り、ランタイム外で書き込みスレッドを待つ。ファイルの書き込みに失敗した実行は非ゼロで終了する。ファイル指定時に標準エラー出力へ切り替えたり、保存済みの証明書を元に戻したりはしない。

- 直接書き込むと `current_thread` ランタイムを止めるため採用しない。`tracing-appender` も使わず、既存の依存だけで実現する。

### 5. 設定の既定値と互換性

`log_file` を指定しない、`log_level` を指定しない場合は、現在と完全に同じ動作 (標準エラー出力、`info`) になる。既存の結合テスト (`tests/cli.rs`) は、標準エラー出力でログを検証しているため、そのまま通ることが互換性の確認になる。

## Risks / Trade-offs

- [ログファイルが無限に増える] → ローテーションは仕様で行わない。README に、外部ツール (logrotate など) による保守を運用側で行うことを記載する。
- [`--log` を付け忘れたタイマー実行で、設定ミスがファイルに残らない] → 設定の失敗は標準エラー出力へ出す仕様で、journald などの既存の経路で見える。ファイルだけを見ている運用では見落とす可能性がある。README に明記する。
- [出力先の I/O が滞る] → 実行中のランタイムは止めない。単発実行でイベント数が少ないため待機不要のキューを使う。出力先の応答が遅い場合、終了時の書き込み完了待ちは長引きうる。
- [ログファイルのパスが保存先と同じなど、意図しない場所を指す] → 検証しない。指定は運用者の責任とする。
- [別プロセスが同じファイルへ同時に追記する] → 追記モードの1回の書き込みは、通常は混ざらない。完全な保証は OS とファイルシステムに依存する。多重起動を防ぐ仕組みは今回のスコープ外。

## Migration Plan

- 既存の利用者は何も変更しなくてよい。新しい項目と引数は、使うときだけ追加する。
- ロールバック: 設定の `log_file` と `--log` を外せば、従来の標準エラー出力に戻る。
