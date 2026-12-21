# Tasks

## 1. 名前の型と検証 (core)

- [x] 1.1 `certpull-core` に `FileNames` を追加し、既定値が `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` であることを単体テストで確認する
- [x] 1.2 空文字、パス区切り、`.`/`..`、予約名、重複、一時ファイル名との衝突を拒否する検証を実装し、各ケースの単体テストが通ることを確認する (Windows の大文字小文字比較と予約名は `#[cfg(windows)]` のテスト)
- [x] 1.3 `FileKind` の名前の取得を `FileNames` 経由にし、既存の保存手順のテストが通ることを確認する

## 2. 設定の読み込み

- [x] 2.1 `[file_names]` を設定ファイルから読み込み、省略した項目が既定名になること、`CERTPULL_FILE_NAMES_*` を設定しても無視されることを設定のテストで確認する
- [x] 2.2 不正な名前のとき、保存先や AWS に触れる前に項目名つきのエラーで非ゼロ終了することを結合テストで確認する

## 3. 保存・バックアップ・復旧

- [x] 3.1 `certpull` の `store` 系で `FileNames` を使い、設定名のファイルが欠けていれば保存する。保存中の印を使い、シリアル番号が同じで4ファイルが存在する状態からも再試行することを結合テストで確認する
- [x] 3.2 全部または一部の名前を変更した後の保存、使わなくなった旧名の保持、カスタム名でのバックアップと設定変更前の世代の保持・復旧を結合テストで確認する
- [x] 3.3 秘密鍵ファイルの権限 (Linux は 0600、Windows は ACL) が変更後の名前でも維持されることをテストで確認する

## 4. ドキュメント

- [x] 4.1 `README.md`、`examples/certpull.toml`、`examples/windows/certpull.toml` に設定例と、使わなくなった旧名のファイルが残る旨を追記し、例の設定が読み込めることを確認する

## 5. 最終確認

- [x] 5.1 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit`、`openspec validate "configurable-output-file-names" --strict` がすべて通ることを確認する
