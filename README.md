# certpull

AWS Certificate Manager (ACM) のエクスポート可能なパブリック証明書を、Windows または Linux の Apache/nginx 向けに保存します。1回起動するたびに ACM のシリアル番号と `cert.pem` を比較し、変更がある場合にだけファイルを入れ替えます。Web サーバーの再起動や再読み込みは行いません。

## 設定と実行

[`examples/certpull.toml`](examples/certpull.toml) をコピーし、リージョン、ARN、保存先を環境に合わせて変更します。例の ARN はダミーです。

```toml
region = "ap-northeast-1"
certificate_arn = "arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab"
output_dir = "./certificates"

# server_account = 'NT AUTHORITY\SYSTEM'
```

| 項目 | 環境変数 | 説明 |
| --- | --- | --- |
| `region` | `CERTPULL_REGION` | 必須。証明書がある AWS リージョン。 |
| `certificate_arn` | `CERTPULL_CERTIFICATE_ARN` | 必須。エクスポート可能として発行した ACM パブリック証明書の ARN。 |
| `output_dir` | `CERTPULL_OUTPUT_DIR` | 必須。PEM ファイルの保存先。相対パスは実行時の作業ディレクトリが基準なので、定期実行では絶対パスを推奨します。 |
| `server_account` | `CERTPULL_SERVER_ACCOUNT` | Windows のみ、任意。Web サーバーが別アカウントで動く場合に指定します。省略時は `certpull` の実行アカウントだけに鍵の読み取りを許可します。 |

環境変数は TOML の同じ項目より優先されます。設定値の前後の空白は取り除きます。AWS の認証情報は AWS SDK の標準認証チェーンから取得するため、TOML に書かないでください。

Windows では、サービスのプロパティの「ログオン」で実行アカウントを確認し、そのアカウントを `server_account` に指定してください。上の例は Web サーバーが LocalSystem で動く場合です。`NT SERVICE\Apache2.4` のようなサービス SID を指定する場合は、その SID がサービスプロセスのトークンに含まれる設定になっていることを確認してください。サービス名だけを指定してもアクセスは許可されません。

```sh
cargo build --release -p certpull
certpull --config certpull.toml
```

`certpull` コマンドは、ビルドした `target/release/certpull`（Windows では `certpull.exe`）を `PATH` に置いて実行します。変更なし、または保存成功なら終了コード `0`、失敗なら非ゼロを返します。ログは標準エラー出力に出ます。

保存先には `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` が作られます。`privkey.pem` は暗号化されていません。保存先を信頼できないユーザーが書き換えられないようにしてください。Linux では鍵を `0600` で作成するため、鍵を読む Web サーバーと同じアカウントで `certpull` を実行してください。

### 更新前のバックアップ

現行の4ファイルがそろっていれば、ACM から新しい証明書一式を取得した後、置き換える前に `output_dir/backup/` へ保存します。通常は直前の1世代だけが残ります。初回保存や変更がないときはバックアップを作りません。バックアップにも暗号化されていない秘密鍵が含まれ、現行の鍵と同じ権限で保護されます。

`cert.pem` はあるものの、ほかの現行 PEM が欠けている場合は、不完全なバックアップを作らず、既存のバックアップを残して更新します。読み取りエラーや不正なファイル種別などでバックアップを作成・公開できない場合は、現行の PEM を変更せず非ゼロで終了します。

新しいバックアップを公開できていて、退避した旧世代の削除だけに失敗した場合は、警告を出して更新を続けます。この場合やバックアップの入れ替えが中断した場合は、旧世代のファイルが `.certpull-backup-previous/` に残ることがあります。次の証明書更新時に復旧や片付けを行うため、このディレクトリや `.certpull-backup-staging/` を手動で変更しないでください。同じ保存先に対して `certpull` を同時に実行しないでください。

現行ファイルの置き換えが途中で失敗した場合、次の更新では同じシリアル番号のバックアップを上書きしません。ファイルが新旧混在している可能性があるため、Web サーバーの再読み込みは `certpull` が正常終了した後に行ってください。

## IAM の最小権限

`certpull` が使う IAM ロールに、次の許可ポリシーを設定します。`Resource` のダミー ARN を、`certificate_arn`（環境変数で上書きする場合は `CERTPULL_CERTIFICATE_ARN`）に指定した証明書の ARN に置き換えてください。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "acm:DescribeCertificate",
        "acm:ExportCertificate"
      ],
      "Resource": "arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab"
    }
  ]
}
```

`DescribeCertificate` は証明書の状態とシリアル番号の確認に、`ExportCertificate` は初回保存と更新時の取得に使います。どちらも[証明書 ARN で制限できます](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html#list_acm-resource-certificate)。実機では `DescribeCertificate` が対象 ARN で成功し、別の ARN では拒否されることを確認しました。`ExportCertificate` は通常運用に必要な権限で、その実機検証には含めていません。

## 毎日の実行

スケジューラを実行するアカウントで、AWS SDK の標準認証チェーンが使えるようにしておきます。対話シェルで設定した環境変数が定期実行にも引き継がれるとは限りません。設定ファイルの `output_dir` には絶対パスを指定してください。

### Linux: systemd timer

[`certpull.service`](examples/systemd/certpull.service) と [`certpull.timer`](examples/systemd/certpull.timer) は、ユーザー単位で毎日午前3時（ホストのローカル時刻）に起動する例です。`certpull` を `/usr/local/bin/certpull` に、編集した TOML を `$HOME/.config/certpull/certpull.toml` に配置します。別の場所に置く場合は `certpull.service` の `ExecStart` を変更してください。

リポジトリのルートで、実行アカウントとして次のコマンドを実行します。

```sh
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
install -d "$unit_dir"
install -m 0644 examples/systemd/certpull.service examples/systemd/certpull.timer "$unit_dir/"
systemctl --user enable "$unit_dir/certpull.timer"
systemctl --user is-enabled certpull.timer
```

起動時刻を確認してから `systemctl --user start certpull.timer` でタイマーを開始します。`Persistent=true` のため、タイマーを再開したときに前回の予定時刻を過ぎていれば、すぐに実行されることがあります。ログは `journalctl --user -u certpull.service` で確認できます。ログアウト中もタイマーを動かす場合は、管理者に実行アカウントの linger 設定を確認してください。

### Windows: タスク スケジューラ

[`examples/windows/certpull.toml`](examples/windows/certpull.toml) を `C:\ProgramData\certpull\certpull.toml` にコピーし、リージョン、ARN、保存先を環境に合わせて変更します。実行アカウントには保存先への書き込み権限が必要です。`certpull.exe` の既定の配置先は `C:\Program Files\certpull\certpull.exe` です。

[`register-certpull-task.ps1`](examples/windows/register-certpull-task.ps1) は、毎日午前3時（ホストのローカル時刻）に、現在のアカウントで実行するタスクを無効な状態で登録します。実行アカウントで PowerShell を開き、リポジトリのルートで実行してください。別の場所に配置した場合は、`-Exe` と `-Config` に絶対パスを指定します。

```powershell
# 登録せずに動作を確認する
.\examples\windows\register-certpull-task.ps1 -WhatIf

# 無効なタスクとして登録し、内容を確認する
.\examples\windows\register-certpull-task.ps1
Get-ScheduledTask -TaskName certpull
```

登録内容を確認してから `Enable-ScheduledTask -TaskName certpull` で有効にします。この例では実行アカウントがログオンしている間だけ起動します。ログオフ中にも動かす場合は、タスクのプロパティで「ユーザーがログオンしているかどうかにかかわらず実行する」を設定し、その実行環境で AWS の認証と保存先へのアクセスができることを確認してください。終了コードは `(Get-ScheduledTaskInfo -TaskName certpull).LastTaskResult` で確認できます。
