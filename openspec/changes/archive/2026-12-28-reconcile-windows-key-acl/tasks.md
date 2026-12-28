# Tasks

## 1. certpull

- [x] 1.1 保護済みの一時ファイルを使う Windows の ACL 反映処理を追加する。一致時は書き込まないこと、置き換え失敗時は旧鍵の内容と ACL が保たれ、再実行で反映できることを Windows のテストで確認する。
- [x] 1.2 現行鍵と既存のバックアップ鍵の照合を更新確認に組み込む。ACM をモックし、同一シリアルでのアカウント追加・変更・削除、異なるバックアップのファイル名、再エクスポートおよびサービス操作なしを確認する。
- [x] 1.3 README に反映のタイミング、対象、失敗時の動作を記載し、`cargo test -p certpull` で確認する。
- [x] 1.4 現行 PEM の再保存が必要な場合にバックアップ ACL 処理の失敗だけでエクスポートを止めない。初回保存と中断後の再実行で、使わないバックアップを残したまま保存できることをモック ACM で確認する。
- [x] 1.5 更新時のバックアップ ACL エラーを警告にし、公開済みの鍵を片付けより先に処理する。現行鍵の読み取り再試行と失敗時の診断を含め、モック ACM と Windows の回帰テストを追加し、`cargo test -p certpull` で確認する。

## 2. 統合検証

- [x] 2.1 `openspec validate "reconcile-windows-key-acl" --strict` を通す。
- [x] 2.2 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit` を実行し、結果と実行できなかった確認を記録する。

Windows (`x86_64-pc-windows-msvc`) で上記の検証はすべて成功した。ワークスペースのテストは144件通過した。

Linux（WSL 2 Ubuntu、`x86_64-unknown-linux-gnu`、Rust 1.94.1）でも 2.2 の検証はすべて成功した。ワークスペースのテストは116件通過し、`cargo audit` で既知の脆弱性は検出されなかった。
