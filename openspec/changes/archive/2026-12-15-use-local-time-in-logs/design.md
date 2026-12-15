# Design

## Context

- 日時は `tracing_subscriber::fmt` の既定の整形 (`SystemTime`) が書いている。`logging.rs` の `subscriber_at_level` が `fmt::layer()` を組み立て、`main.rs` が (1) ログの書き込みスレッド (`LogWriter::start`)、(2) グローバル subscriber の設定、(3) tokio ランタイムの起動、の順に進める。設定の読み込み前の失敗は `report_startup_failure` が、標準エラー出力向けの別の subscriber (`logging::subscriber`) で出す。
- 現在の形式は `YYYY-MM-DDTHH:MM:SS.ffffffZ` (小数6桁、UTC)。
- `time` 0.3.55 の `UtcOffset::current_local_offset` は、Unix では `localtime_r` を呼び、スレッド数を確認しない (`sys/local_offset_at/unix.rs`)。単一スレッドかどうかを判定するのは、タイムゾーン情報を明示的に再読み込みする別の処理 (`sys/refresh_tz/unix.rs`) であり、`certpull` はその処理を呼ばない。

## Goals / Non-Goals

**Goals:**
- 標準エラー出力、ログファイル、設定の読み込み前の失敗のすべてで、同じ日時の規則を使う。
- Linux と Windows の両方で、取得したローカルのオフセットに秒がなければそれを使い、取得できない場合や秒を含む場合は現在の出力と同じ形式で UTC にする。
- `unsafe` を導入しない。

**Non-Goals:**
- ログの日時の形式を設定で切り替えること、タイムゾーンを設定で指定すること。
- 実行中のタイムゾーンや夏時間の変化への追従。
- UTC に切り替えたことを示す追加のログ。末尾の `Z` は UTC 時刻を示すが、フォールバックとローカルタイムゾーンの UTC は区別しない。

## Decisions

### 1. 日時の整形は `LogTimer` で行う

```rust
#[derive(Clone, Copy)]
pub(crate) struct LogTimer(time::UtcOffset);

impl LogTimer {
    /// 起動時のログと実行中のログで共有するオフセットを取得する。
    pub(crate) fn detect() -> Self;
}

impl tracing_subscriber::fmt::time::FormatTime for LogTimer { /* OffsetTime に委譲 */ }
```

- ローカル時刻と UTC はどちらも `OffsetTime::new(offset, LOCAL_FORMAT)` に委譲する。`LOCAL_FORMAT` は `time::format_description::well_known::Iso8601` の定数設定 (秒の小数6桁、オフセットは時分、拡張形式)。日時用の中間 `String` は作らない。オフセットが 0 のときは `Z` を出力するため、UTC の出力は従来と同じ形式になる。
- `detect()` で取得結果を確認し、取得できない場合やオフセットに秒が含まれる場合は `UtcOffset::UTC` を使う。RFC 3339 のオフセットは分単位なので、丸めて別の時刻を表すのではなく UTC を選ぶ。この判定は起動時に一度だけ行う。エラー型は追加しない。
- `subscriber_at_level` と `subscriber` は `LogTimer` を引数に取る。単体テストでは取得結果を注入し、実行環境に依存せず固定オフセットとフォールバックを検証する。

代替案:
- **UTC の整形だけ `SystemTime` に委譲する**: 同じ小数6桁の UTC 出力を生成する経路が二重になるため、同じ書式設定を使う。
- **`tracing_subscriber::fmt::time::OffsetTime::local_rfc_3339` と `UtcTime::rfc_3339` を使う**: 追加の型は不要だが、`Rfc3339` は小数の末尾の 0 を省き、小数部が 0 なら小数点ごと省く (`time` 0.3.55 のソースで確認)。行ごとに日時の桁数が変わり、UTC の出力もこれまでと変わるため、「これまで通り」を守れない。
- **`LocalTime::rfc_3339` (イベントごとに取得)**: 出力ごとにオフセットを取得するので、起動時に取得した値を共有できない。また、`Rfc3339` では小数部を常に6桁にできない。却下。

### 2. オフセットは `main` の先頭で一度だけ取得する

`main` の最初 (引数の解析より前) で `LogTimer::detect()` を呼び、同じ値を、設定の読み込み前の失敗の出力 (`report_startup_failure`) と、グローバル subscriber の両方へ渡す。これにより、起動時の失敗と実行中のログで同じオフセットを使い、イベントごとにシステムへ問い合わせずに済む。

代替案:
- **`libc` を直接呼ぶ**: `unsafe` が必要になる。却下。
- **`chrono` を追加する**: 新しい依存が増え、`time` と二重になる。却下。
- **書き込みスレッドを起動した後で取得する**: ログの初期化より前に出るエラーと、取得した同じオフセットを共有できない。却下。

### 3. 依存の変更

`crates/certpull/Cargo.toml` の依存を次のように設定する:

```toml
time = { version = "0.3", default-features = false, features = ["formatting", "local-offset"] }
tracing-subscriber = { version = "0.3", default-features = false, features = ["fmt", "std", "time"] }
```

- `tracing-subscriber` の `time` feature は `OffsetTime` を使うために有効にする。オフセットは `time` から直接取得するため、`tracing-subscriber` の `local-time` feature は不要。
- `local-offset` で Unix 向けに `num_threads` が `Cargo.lock` に加わる (`libc` と `time` は既存)。`time` 0.3.55 ではタイムゾーン情報の明示的な再読み込み時に使われ、オフセット取得時には使われない。`num_threads` 0.1.8 のライセンスは MIT OR Apache-2.0 (取得したソースの `Cargo.toml` で確認済み)。追加後の `cargo audit` の結果は、統合確認のタスクで確認する。

### 4. 実行中は取得時のオフセットを使い続ける

1回の実行は、設定検証 30 秒、サービス操作 120 秒 (Windows は最大 +30 秒) が上限で短い。夏時間の切り替えをまたぐ場合だけ、切り替え後の行のオフセットが実際と1時間ずれる。このツールの用途では許容し、追従しない。

## Risks / Trade-offs

- [ローカルのオフセットを取得できない、または秒を含む] → 仕様どおり UTC (`Z`) にフォールバックする。
- [ログを解析している運用が、`Z` の末尾に依存している (BREAKING)] → proposal と README に明記する。オフセット付きの RFC 3339 なので、標準的なパーサーはそのまま読める。
- [同じファイルに UTC の行と非ゼロオフセットの行が混在しうる] → どちらも RFC 3339 として解析できる。
- [`time` の `local-offset` の挙動が OS で異なる] → 単体テストでは取得結果を注入する。結合テストでは、Unix の子プロセスに `TZ=JST-9` と `TZ=XXX-9:00:30` を渡し、それぞれ `+09:00` と `Z` を検証する。Windows では形式 (`Z` または `±HH:MM`) を検証する。
