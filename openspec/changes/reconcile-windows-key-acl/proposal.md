# Proposal

## Why

Windows では `server_account` を変更しても、証明書一式の再保存まで既存の鍵の ACL に反映されない。新しいアカウントが鍵を読めないだけでなく、削除したアカウントの読み取り権限が残る。

## What Changes

- 証明書の更新が不要でも、Windows では現行鍵と既存バックアップ鍵の ACL を現在の設定に合わせる。
- ACL だけを変更する場合は、ACM から再エクスポートせず、PEM の内容を保持し、サービスを操作しない。
- ACL の確認や適用に失敗した場合は非ゼロで終了する。ただし、ACM のシリアル変更または現行の状態から再保存が必要な場合は、更新確認時のバックアップ ACL 処理の失敗を警告し、保存時の通常のバックアップ処理に委ねる。

## Capabilities

### New Capabilities

なし。

### Modified Capabilities

- `acm-certificate-export`: Windows で保存済みの鍵の権限に設定変更を反映する。

## Impact

- `certpull` の Windows 保存処理、関連テスト、README。`certpull-core` の `CertificateStore` に既定実装付きの更新判定を追加する。CLI 引数、依存 crate は変更しない。
- Linux の権限と更新判定は変更しない。
