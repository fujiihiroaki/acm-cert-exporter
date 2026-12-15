# Tasks

## 1. certpull: 依存と日時の整形 (`Cargo.toml`, `logging.rs`)

- [x] 1.1 `crates/certpull/Cargo.toml` に `time = { version = "0.3", default-features = false, features = ["formatting", "local-offset"] }` を追加し、`tracing-subscriber` の `time` feature を有効にする。`cargo check -p certpull` が成功し、`Cargo.lock` に無関係な変更がないことを `git diff Cargo.lock` で確認する。取得した `num_threads` のライセンスを確認し、design.md の依存の節へ記録する
- [x] 1.2 `LogTimer` は選択済みの `UtcOffset` を保持し、ローカル時刻も UTC も `OffsetTime::new(offset, LOCAL_FORMAT)` に委譲する。`Iso8601` の定数設定 (小数6桁、オフセットは時分) を維持し、`unsafe` は使わない。単体テストで `+09:00` と `-03:30`、オフセット0の `Z`、小数部が0のときの6桁を検証する
- [x] 1.3 `subscriber` と `subscriber_at_level` が `LogTimer` を受け取り、`fmt::layer()` の `with_timer` に渡すようにする。単体テストでレベルとメッセージ、および `+09:00` または `Z` 付きの日時が出ること、制御文字がないことを確認する
- [x] 1.4 起動時にオフセットが取得できないか秒を含む場合は UTC を選ぶ。取得結果を注入する単体テストで、どちらの場合も小数6桁と `Z` が出ることを確認する
- [x] 1.5 `cargo test -p certpull logging` が成功することを確認する

## 2. certpull: 起動順序 (`main.rs`)

- [x] 2.1 `main` の最初の文 (`parse_args` より前、スレッドを起動する `LogWriter::start` より前) で `LogTimer::detect()` を一度だけ呼び、同じ値を `report_startup_failure` とグローバル subscriber の組み立てに渡す。`main.rs` の既存の単体テストの `subscriber_at_level` 呼び出しを新しい引数に合わせる。`cargo check -p certpull --all-targets` が成功し、`main.rs` の既存の単体テストが成功することを確認する
- [x] 2.2 `crates/certpull/tests/cli.rs` に結合テストを追加する。確認する内容は次のとおり。
  - `--log` でファイルへ出力したすべての行の日時が、`Z` または `±HH:MM` で終わる RFC 3339 形式で、小数が6桁である。
  - ログの出力先を指定せず、設定の読み込みに失敗させた場合に標準エラー出力へ出る行の日時も同じ形式である。
  - Unix では、子プロセスに `TZ=JST-9` と `TZ=XXX-9:00:30` を渡し、ファイルと標準エラー出力の両方の日時がそれぞれ `+09:00` と `Z` で終わることを検証する。Windows では形式を確認する。
  - 既存のモックと一時ディレクトリを使い、実際の AWS や実サービスは呼ばない。
- [x] 2.3 既存の `tests/cli.rs` が、ログの日時を `Z` で終わるものとして検証していないか `rg` で確認し、あれば新しい形式に更新する。`cargo test -p certpull` が成功することを確認する

## 3. ドキュメント

- [x] 3.1 `README.md` のログの節に、日時がローカルタイムゾーンの UTC オフセット付き RFC 3339 形式 (例: `2026-12-13T10:02:03.123456+09:00`) であること、オフセットを取得できない場合や秒を含む場合は UTC の `Z` 付きで出力されること、日時を機械的に解析する運用ではオフセット付きの形式に対応する必要があることを記載する。例がテストで確認した形式と一致することを確認する
- [x] 3.2 `examples/certpull.toml` と `examples/windows/certpull.toml` の説明コメントに、日時に関する記述が不要か確認する (設定項目は増えないため、変更が不要ならそのままにする)。`cargo test -p certpull settings` が成功することを確認する

## 4. 統合確認

- [x] 4.1 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit` がすべて成功することを確認する
- [x] 4.2 `cargo run -p certpull -- --config <一時設定> --log <一時ログ>` を実際に実行し (AWS を呼ばない設定の失敗で構わない)、標準エラー出力の形式を、実行環境のローカルの時刻とオフセットで確認する。`openspec validate "use-local-time-in-logs" --strict` が成功することを確認する
- [x] 4.3 Linux でローカルのオフセットの取得と秒を含む場合の UTC フォールバックを検証し、未検証の項目があれば完了報告に明記する

## Workflow follow-up

- プロジェクトのレビュー要件 (Rust のコードレビュー) を満たしてから、変更をアーカイブする。
- アーカイブ時に、`logging` の本仕様へ「ログの出力形式」の変更を同期し、結果を検証する。
