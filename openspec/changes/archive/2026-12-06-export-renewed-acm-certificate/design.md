# Design

## Context

- 対象は、エクスポート可能として発行した ACM のパブリック証明書 (2025-06-17 以降に発行したもの)。有効期間は198日で、ACM は期限の45日前に更新する。更新後の配置は利用者の責任になる。
- `ExportCertificate` は、証明書、チェーン、暗号化された秘密鍵を返す。passphrase の指定が必須。
- 配置先は Linux 版と Windows 版の Apache/nginx。設置場所は EC2、オンプレ、他社クラウドの混在。
- プロジェクト方針: Rust Edition 2024、tokio、Cargo Workspace、`unwrap()` と `expect()` の禁止。

## Goals / Non-Goals

**Goals:**
- ACM とのやり取りとファイル書き込みを、OS 非依存の判定ロジックから分離する。
- OS ごとの差 (権限、ファイル入れ替え) を小さな trait に閉じ込める。

**Non-Goals:**
- Apache/nginx の再起動。
- 認証情報の取得や保管。
- 常駐実行。
- クロスビルドした成果物の動作保証。

## Decisions

### Workspace 構成
```
crates/
  certpull-core/   # ドメインロジック (判定、保存手順)。AWS SDK に依存しない
  certpull/        # バイナリ。SDK、設定、OS 依存の実装
```
core を AWS SDK から切り離し、モックで判定と保存手順をテストできるようにする。

### 主要な型
```rust
// core
pub struct CertificateInfo { pub serial: String, pub status: CertStatus, pub exportable: bool }
pub struct ExportedCertificate { pub certificate: String, pub chain: String, pub private_key: SecretPem }
pub enum Outcome { Unchanged, Exported }

pub trait CertificateSource: Send + Sync {
    fn describe(&self) -> impl Future<Output = Result<CertificateInfo, ExportError>> + Send;
    fn export(&self, passphrase: &Passphrase)
        -> impl Future<Output = Result<ExportedCertificate, ExportError>> + Send;
}
pub trait CertificateStore: Send + Sync {
    fn current_serial(&self) -> impl Future<Output = Result<Option<String>, ExportError>> + Send;
    fn write_all(&self, cert: ExportedCertificate)
        -> impl Future<Output = Result<(), ExportError>> + Send;
}
pub async fn run(src: &impl CertificateSource, store: &impl CertificateStore)
    -> Result<Outcome, ExportError>;
```
`SecretPem` と `Passphrase` は `Debug` を実装せず (または伏せ字で実装し)、`Drop` でメモリを消去する。ログに出ないことを型で保証する。

### エラー型 (thiserror)
```rust
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("certificate is not issued: {0:?}")] NotIssued(CertStatus),
    #[error("certificate is not exportable")] NotExportable,
    #[error("aws request failed: {operation}: {reason}")]
    Aws { operation: &'static str, reason: &'static str },
    #[error("failed to decrypt private key")] KeyDecrypt,
    #[error("failed to read current certificate")] ReadCurrent(#[source] std::io::Error),
    #[error("failed to write certificate files")] Write(#[source] std::io::Error),
    #[error("failed to restrict key permissions")] Permission(#[source] std::io::Error),
}
```
バイナリの `main` は `anyhow` で受け、終了コードに変換する。AWS エラーは操作名と固定の理由だけを表示し、SDK のリクエスト、応答本文、エラーメッセージは表示しない。

### 更新の判定
ディスク上の `cert.pem` のシリアル番号と、`DescribeCertificate` の `Serial` を16進数の値として比べる。大文字小文字、バイト間のコロン、先頭のゼロは比較結果に影響しない。状態ファイルは持たない。
- 代替案: 別の状態ファイルに記録する。ファイルが消えたり手で差し替えられたりすると、実際の状態と食い違うため採用しない。
- トレードオフ: 手で差し替えた証明書も「更新」と見なして上書きする。

### passphrase
実行ごとにランダムな値を生成し、メモリ上だけで使って捨てる。保管場所の問題をなくせる。
- 代替案: Secrets Manager や OS の資格情報ストアに保管する。権限と運用が増えるため採用しない。
- [ExportCertificate API リファレンス](https://docs.aws.amazon.com/acm/latest/APIReference/API_ExportCertificate.html) では、passphrase は 4〜128 バイトの ASCII で、`#`、`$`、`%` は使用できない。検証用のパブリック証明書で、OS の乱数源から生成した 64 バイトの 16 進 ASCII 文字列を ACM が受け付け、エクスポートに成功した。他の文字や長さの制約は公式資料による。

### 保存手順とコミットの順序
0. 保存先に現行の4ファイルがそろっていれば、`backup/` に直前の1世代として保存する。同じ親の一時ディレクトリに作り終えてから、古い `backup/` と置き換える。作成や公開に失敗した場合は現行 PEM を変更せずに中止する。現在の `cert.pem` と `backup/cert.pem` のシリアル番号が同じなら、前回の保存が途中で失敗した混在状態で直前の正常な世代を上書きしない。`backup/privkey.pem` は `privkey.pem` と同じ権限で作る。初回の保存ではバックアップを作らない。
   - 新しいバックアップを作る段階で、`cert.pem` 以外の現行 PEM の欠落が見つかった場合は、警告を出し、既存のバックアップを保持したまま保存を続ける。ファイルの欠落と、権限エラーや不正なファイル種別は区別する。
   - 既存の `backup/` は `.certpull-backup-previous/` に退避してから、新しいバックアップを公開する。公開に失敗したら旧世代を元に戻す。復元にも失敗した場合や処理が中断した場合、旧世代を退避先に残す。次に更新するとき、`backup/` がなければ復元し、完全な `backup/` があれば退避分を片付ける。復旧できなければ現行の PEM は変更しない。
   - 新しい `backup/` の公開に成功し、退避した旧世代の削除だけに失敗した場合は、警告を出して現行 PEM の保存を続ける。退避先に残ったファイルは次の更新時に片付ける。
1. 同じディレクトリに一時ファイルとして `chain`、`fullchain`、`privkey`、`cert` を書き、鍵は権限を制限してから書き込む。`fullchain` は `cert` に `chain` を連結して作る。
2. `chain.pem`、`fullchain.pem`、`privkey.pem`、`cert.pem` の順に rename する。`cert.pem` を最後にする。

`cert.pem` のシリアル番号が更新の判定に使われるため、途中で失敗すると次回は更新ありとなり、自動でやり直す。

Windows で検証用の ACM パブリック証明書を `certpull` でエクスポートし、4 ファイルが保存されることを確認した。`openssl verify` に独立した CA バンドルと `chain.pem` を渡すと `cert.pem: OK` になった。`openssl x509 -pubkey` と `openssl pkey -pubout` で取得した公開鍵も一致した。`privkey.pem` は実行アカウントだけにアクセスを許可する ACL になっており、検証後は一時ディレクトリを削除した。

2026-12-05 に同じ ACM 証明書 ARN の更新前後を比較した。更新前は `PENDING_VALIDATION`、更新後は `SUCCESS` で、発行日時は `2026-12-05T14:46:03.940+09:00` から `2026-12-05T19:40:47.506+09:00` に変わった。`GetCertificate` で取得した公開証明書のシリアル番号は、それぞれ `DescribeCertificate` の応答と一致した。

公開鍵の指紋（DER エンコードした `SubjectPublicKeyInfo` の SHA-256）は、更新前が `9e12cbc205b272a9c2a61d24b42ae9a5e694ff982d3b6cb337ff84fd5395f020`、更新後が `da52a04ba680cdd3c3fdb60ac1b0568724e8873f9eb23e289831107e9e455155` だった。この検証では更新に伴って鍵ペアが変わった。比較には公開証明書だけを使い、秘密鍵はエクスポートしていない。

### 設定
`config` crate で、`--config` が指す TOML ファイルを読み、`CERTPULL_` 接頭辞の環境変数で上書きする (環境変数が優先)。
- 必須: `region`、`certificate_arn`、`output_dir`。
- 任意: `server_account` (Windows のみ。鍵の読み取りを許可するサーバーの実行アカウント)。
- 代替案: CLI 引数だけ、または環境変数だけ。スケジューラへの登録が長くなる、または Windows での環境変数の管理が面倒になるため採用しない。
- 注意: `certificate_arn` のように項目名に `_` を含むため、環境変数の区切り文字と衝突しないよう、接頭辞と階層の区切りを分けて設定する。

### OS 依存の部分
`#[cfg(unix)]` と `#[cfg(windows)]` で切り替える。実行時の OS 判定はしない。
- Unix: `OpenOptions` の `mode(0o600)`。rename は原子的。
- Windows: `windows` クレートで ACL を設定する。ファイルの rename とバックアップ用ディレクトリの rename・削除は、一時的な共有違反などに備えて短い間隔で最大4回再試行する。

### 並行性と Send/Sync
単一のタスクで逐次に処理する。`CertificateSource` と `CertificateStore` の実装は `Send + Sync` とし、各メソッドが返す `Future` は `Send` とする。ファイル操作は保存先アダプターで `tokio::task::spawn_blocking` に移す。`write_all` は証明書一式を所有権ごと受け取り、秘密鍵をコピーせずに書き込み処理へ渡す。

### Cargo.toml の feature
OS 依存の依存は `[target.'cfg(windows)'.dependencies]` に置き、OS 切り替え用の独自 feature flag は使わない。`pkcs8` では `pem`、`encryption`、`sha1-insecure` を有効にする。

## Risks / Trade-offs

- [鍵と証明書が新旧混在する短い窓] → 更新時に鍵ペアが変わる場合、rename の間に再読み込みされると不整合になる。再起動はこのツールの終了後に行う運用にし、窓を最小にする。
- [暗号化 PKCS#8 PEM を直接解析できない] → 実機ではエクスポートに成功したが、`pkcs8` 0.11.0 の直接の `from_pem` 呼び出しは失敗した。添付のエクスポートデータから PBES2、PBKDF2-HMAC-SHA1（既定 PRF、2,048 回）、AES-256-CBC を確認した。同じ形式の合成鍵でも `ErrorKind::Reader` を再現した（[RustCrypto の既知の問題](https://github.com/RustCrypto/formats/issues/2335)）。`SecretDocument::from_pem` でラベルを確認して DER に変換し、`from_der` で解析できた。復号には `sha1-insecure` が必要で、合成鍵では復号と誤った passphrase の拒否を確認した。検証用 ACM 証明書の再エクスポートでも同じ暗号方式を確認し、同じ手順で復号して PKCS#8 として解析できた。`sha1-insecure` は ACM から受け取った鍵の復号互換性に限って使い、新規暗号化には使わない。この実機検証では鍵と passphrase をログやファイルに出力していない。実装では、鍵を権限を制限した一時ファイルと最終ファイル `privkey.pem` にだけ書き、passphrase は保存しない。
- [Windows の ACL 設定の不備で鍵が他のユーザーに読める] → Windows 実機で ACL を検証するテストを用意する。
- [ホストごとのエクスポートで API 呼び出しが増える] → [ACM 料金ページ](https://aws.amazon.com/certificate-manager/pricing/) によると、エクスポート可能なパブリック証明書自体に追加料金はない。`ExportCertificate` はアカウントごとに月の最初の 10,000 回が無料で、超過分は 10,000 回につき 0.50 USD。ホスト単位の料金ではなく、各ホストの呼び出しが同じアカウントの枠に合算される。
- [実行ロールが対象の証明書を参照できない] → [ACM のサービス認可リファレンス](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html) では、`DescribeCertificate` と `ExportCertificate` は証明書 ARN に限定できる。検証用 IAM ロールの許可ポリシーを読み取り、`acm:DescribeCertificate` の許可が対象の証明書 ARN 1 件だけに設定されていることを確認した。Roles Anywhere 経由でそのロールを引き受けて `DescribeCertificate` を実行すると、対象 ARN は `ISSUED` を返し、同一リージョン・アカウント内の別の ARN を指定した対照リクエストは `AccessDeniedException` になった。この検証では `ExportCertificate` は実行していない。
- [Rust SDK が Roles Anywhere の `credential_process` で動かない] → Windows で、`aws_signing_helper credential-process` を指定した検証用プロファイルを使い、Rust SDK の標準認証チェーンが一時認証情報を取得できることを確認した。環境変数の認証情報、共有認証情報ファイル、インスタンスメタデータによる認証を使わず、Rust SDK の `STS GetCallerIdentity` は想定した IAM ロールのセッションを返した。認証を確認した時点では ACM の `DescribeCertificate` は拒否されたが、後続のタスク 1.6 では同じプロファイルで対象 ARN の参照に成功した。

- [バックアップに秘密鍵が含まれる] → Linux ではバックアップ用ディレクトリを `0700`、鍵ファイルを `0600` で作る。Windows ではディレクトリが保存先の権限を継承し、鍵ファイルには現行の鍵と同じ保護された ACL を設定する。作業中や退避中も鍵の権限は維持する。保存先は信頼できないユーザーが書き換えられないようにする。

## Open Questions

- 失敗の種類ごとに終了コードを分けるか。
