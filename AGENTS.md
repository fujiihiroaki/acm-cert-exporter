# リポジトリガイドライン

## プロジェクトの現状
本ツール `certpull` は、AWS Certificate Manager (ACM) のエクスポート可能なパブリック証明書が更新されたことを検知し、証明書、チェーン、秘密鍵をファイルとして保存します。設定で有効にした場合は、保存成功後に Apache/nginx の設定を検証し、サービスを再読み込みまたは再起動します。

要件は `openspec/specs/` に、変更の設計と差分は `openspec/changes/` にあります。実装前に読み、決定事項と食い違う場合は先に変更側を更新してください。

## プロジェクト構成とモジュール配置
- リポジトリ直下の `Cargo.toml` が、次の2つの crate をまとめる Cargo Workspace のマニフェストです。
- `crates/certpull-core/`: ドメインロジック (更新の判定、保存手順)。AWS SDK に依存させない。
- `crates/certpull/`: バイナリ。AWS SDK、設定、OS 依存の実装。
- `crates/certpull/tests/`: 結合テスト。単体テストは各コードと同じファイルの `#[cfg(test)]` モジュールに置く。
- `openspec/`: 変更の提案、設計、仕様。
- `.serena/`: Serena のローカル設定。機能開発では手で編集しない。

## 対象 OS
ビルドターゲットが配置先 OS を決めます。Linux ビルドは Linux 版、Windows ビルドは Windows 版の Apache/nginx が対象です。OS の差 (ファイル権限、ファイルの入れ替え) は `#[cfg(unix)]` と `#[cfg(windows)]` で切り替え、実行時の OS 判定はしません。

## ビルド・テスト・開発コマンド
- `cargo build` / `cargo build --release`: デバッグ版またはリリース版をビルド。
- `cargo run -p certpull -- <引数>`: CLI をローカルで実行。
- `cargo test --workspace`: 単体テストと結合テストを実行。
- `cargo check --workspace --all-targets`: コンパイルできることを確認。
- `cargo fmt --all -- --check`: rustfmt の整形を検査。整形するには `cargo fmt --all`。
- `cargo clippy --workspace --all-targets -- -D warnings`: lint。警告は必ず解消する。
- `cargo audit`: セキュリティ脆弱性をチェック。
- `openspec validate "<change>" --strict`: OpenSpec の変更を検証。

## コーディングスタイルと命名規則
- rustfmt のデフォルト(インデントは空白4つ)に従い、コミット前に `cargo fmt` を実行する。
- 関数・モジュール・ファイルは `snake_case`、型は `CamelCase`、定数は `SCREAMING_SNAKE_CASE`。
- `Result` を返し、`?` でエラーを伝播する。テスト以外で `unwrap()` を使わない。
- ライブラリ crate のエラーは `thiserror`、バイナリ crate は `anyhow`。
- AWS 呼び出し、ファイル権限の設定、ファイルの入れ替えは小さな trait の裏に隠し、モックできるようにする。

## テスト方針
- Rust 標準のテストフレームワークを使う。テスト名は振る舞いを表す(例: `writes_chain_with_0600_permissions`)。
- テストで実際の AWS を呼んだり、実サービスを再起動したりしない。モックや一時ディレクトリを使う。
- 鍵ファイルの権限は、Linux は 0600、Windows は ACL を、それぞれのビルドで検証する。
- バグ修正や新しいコードパスには必ずテストを追加する。

## コミットとプルリクエストの指針
- 短い命令形の件名(例: `Add ACM export command`)を使う。Conventional Commits のプレフィックスは任意。
- PR には変更内容と動機、関連 Issue、テスト方法を書く。`fmt`、`clippy`、`test` をすべて通すこと。

## セキュリティと設定のヒント
- AWS 認証情報、秘密鍵、エクスポートした証明書をコミットしない。
- 認証は AWS SDK の標準の認証情報チェーンに任せる。ツールは認証情報を保持しない。
- passphrase は実行ごとに生成してメモリ上だけで使い、保存しない。秘密鍵と passphrase をログに出さない。
- 秘密鍵は、Linux は 0600、Windows は実行アカウントとサーバーの実行アカウントだけに読み取りを許可する ACL で書き込む。
- IAM ポリシーは最小権限にする。対象の証明書 ARN に対する `acm:ExportCertificate` と `acm:DescribeCertificate` だけを許可する。

## Rust 開発ルール

### 実装
- 安定版のRustを使用すること。
- 所有権および借用（borrowing）のセマンティクスを遵守すること。
- 不要なクローンやメモリ割り当てを避けること。
- 承認なしにunsafeコードを導入しないこと。
- 本番環境のコードではunwrap()やexpect()の使用を避けること。
- 非同期コンテキストでブロッキングI/Oを使用しないこと。
- awaitの間にまたがって同期ミューテックスガードを保持しないこと。
- インストール済みのバージョンに対して、crateのAPIを検証する。
- 不要な依存関係を追加しない。
- ビルドを成功させるためだけに、コンパイラやClippyの警告を抑制しない。

### `unsafe` の個別承認
- 2026-12-28: `crates/certpull/src/store/windows.rs` の既存の `file_dacl` を保存済みの現行秘密鍵とバックアップ秘密鍵の DACL 確認に再利用することを利用者が承認した。新しい `unsafe` の追加やその他の用途は含まない。
- 2026-12-24: `crates/certpull/src/store/windows.rs` に既にある `unsafe` の使用を利用者が承認した。対象は、秘密鍵ファイルを ACL 付きで作成して書き込み前に適用結果を検証する処理、アカウントと SID の解決、およびそれらに付随する Win32 のハンドル・ポインター・メモリの管理に限る。
- この承認は既存の使用に限る。新しい `unsafe` の追加や用途の拡大には別途承認が必要。サービス再起動の SCM 呼び出しは [再起動の設計書](openspec/changes/archive/2026-12-06-add-web-server-restart/design.md) に記録された別の承認に従う。

### バリデーション
実装を完了する前に、次のコマンドを実行してください：

- cargo fmt --all -- --check
- cargo check --workspace --all-targets
- cargo clippy --workspace --all-targets -- -D warnings
- cargo test --workspace
- cargo audit

### コードレビュー
以下の点を確認してください：

- 所有権およびライフタイムにおける正しさ
- メモリ割り当ての効率性
- エラー処理
- スレッドセーフ性
- 非同期キャンセル時の安全性
- リソースのクリーンアップ
- セキュリティ上の脆弱性
- 依存関係の互換性

実行できなかった検証手順があれば、報告してください。
