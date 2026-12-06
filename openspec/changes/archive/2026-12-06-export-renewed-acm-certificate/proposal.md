# Proposal

## Why

AWS Certificate Manager (ACM) のエクスポート可能なパブリック証明書は、ACM が自動更新しても Apache や nginx へは配置されない。更新された証明書と秘密鍵を手作業で取得すると、更新の見落としと有効期限切れの危険がある。更新を検知して証明書と秘密鍵をファイルとして保存する処理を自動化する。

## What Changes

- ACM 上の証明書が更新されたかを、ローカルに保存済みの証明書と比較して判定する CLI ツールを新規に作成する。
- 更新を検知した場合だけ、ACM から証明書、証明書チェーン、秘密鍵を取得し、PEM ファイルとして保存する。
- 更新時に、現行の4ファイルがそろっていれば、置き換える前に `backup/` に1世代分を保存する。現行ファイルの不足時は既存のバックアップを保持し、新しいバックアップの公開後に旧世代を削除できない場合は次の更新時に片付ける。バックアップの作成や公開自体に失敗した場合は更新を中止する。
- 秘密鍵は復号した状態で保存し、実行ユーザーとサーバープロセスだけが読める権限にする。
- ツールは1回実行して終了する。Linux では cron や systemd timer、Windows ではタスクスケジューラから起動する。
- ビルドターゲットが配置先 OS を決める。Linux ビルドは Linux 版、Windows ビルドは Windows 版の Apache/nginx を対象にする。
- AWS 認証は AWS SDK の標準の認証情報チェーンに任せ、ツール自身は認証情報を扱わない。
- 破壊的変更: なし。既存のコード、公開 API、CLI 引数は存在しない。

対象外: Apache/nginx の再起動は別の変更で扱う。

## Capabilities

### New Capabilities
- `acm-certificate-export`: ACM 証明書の更新検知と、証明書・チェーン・秘密鍵のファイル保存。

### Modified Capabilities
なし。

## Impact

- 影響を受ける crate: `certpull` (バイナリ) と `certpull-core` (ドメインロジック)。いずれも新規。現在のリポジトリ直下にある単一パッケージ `certpull` を Cargo Workspace に変換し、2つの crate に分ける。
- 追加を検討する依存 crate (用途とライセンスは採用時に `cargo metadata` で再確認する):
  - `aws-config`, `aws-sdk-acm`: ACM 呼び出し、認証 (Apache-2.0)
  - `tokio`: 非同期ランタイム (MIT)
  - `pkcs8`: 暗号化された秘密鍵の復号 (Apache-2.0 OR MIT)
  - `x509-parser`: ディスク上の証明書のシリアル番号読み取り (MIT OR Apache-2.0)
  - `rand`: 実行ごとの passphrase 生成 (MIT OR Apache-2.0)
  - `zeroize`: 秘密鍵と passphrase のメモリ消去 (Apache-2.0 OR MIT)
  - `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`, `config`: プロジェクト方針どおり
  - `windows`: Windows のみ。ACL の設定 (MIT OR Apache-2.0)
- 外部システム: ACM へのアウトバウンド HTTPS 通信 (`acm.<region>.amazonaws.com`) が必要。
- 費用: エクスポート可能なパブリック証明書自体に追加料金はない。`ExportCertificate` の呼び出しがアカウントの月間無料枠を超えると課金される（[ACM 料金ページ](https://aws.amazon.com/certificate-manager/pricing/)）。
- IAM: 対象の証明書 ARN に対する `acm:DescribeCertificate` と `acm:ExportCertificate`。
