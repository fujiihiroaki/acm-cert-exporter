# <h1 style="text-align: center">CertPull</h1>
<p style="text-align: center">
    <img src="https://img.shields.io/badge/Windows-11%20%7C%202022%20%7C%202025-green" alt="Windows 11, Windows Server 2022, 2025">
    <img src="https://img.shields.io/badge/Linux-Ubuntu-green" alt="Ubuntu">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="AGPL-3.0"></a>
    <img src="https://img.shields.io/badge/Rust-1.101.0-orange" alt="Rust 1.101.0">
</p>

<p style="text-align: center">
<a href="README.md">[English]</a> | <a href="README.ja.md">[日本語]</a>
</p>

AWS Certificate Manager (ACM) のエクスポート可能なパブリック証明書を、Windows または Linux の Apache/nginx 向けに保存します。  
起動するたびに ACM と保存先の証明書のシリアル番号を比較し、変更がある場合やファイルが不足している場合に保存します。  
設定で有効にすると、保存後に Web サーバーの設定を検証し、サービスを再読み込みまたは再起動します。

## 1.設定と実行
------------------
[`examples/certpull.toml`](examples/certpull.toml) をコピーし、リージョン、SSL/TLS証明書のARN、保存先を環境に合わせて変更します。  
例の ARN はダミーです。

```toml
region = "ap-northeast-1"
certificate_arn = "arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab"
output_dir = "./certificates"

# server_account = 'NT AUTHORITY\SYSTEM'
```

| 項目 | 環境変数 | 説明 |
| --- | --- | --- |
| `region` | `CERTPULL_REGION` | **必須**。証明書がある AWS リージョン。 |
| `certificate_arn` | `CERTPULL_CERTIFICATE_ARN` | **必須**。エクスポート可能として発行した ACM パブリック証明書の ARN。 |
| `output_dir` | `CERTPULL_OUTPUT_DIR` | **必須**。PEM ファイルの保存先。相対パスは実行時の作業ディレクトリが基準なので、定期実行では絶対パスを推奨します。 |
| `server_account` | `CERTPULL_SERVER_ACCOUNT` | Windows のみ、任意。Web サーバーが別アカウントで動く場合に指定します。省略時は `certpull` の実行アカウントだけに鍵の読み取りを許可します。 |

環境変数は TOML の同じ項目より優先されます。`[file_names]` を除き、設定値の前後の空白は取り除きます。  
AWS の認証情報は AWS SDK の標準認証チェーンから取得するため、TOML に書かないでください。

未知の TOML キーや未知の `CERTPULL_` 環境変数がある場合は、その名前を表示して終了します。`[file_names]` に対する環境変数の指定は従来どおり無視します。

#### Windows
------------------
Windows では、サービスのプロパティの「ログオン」で実行アカウントを確認し、そのアカウントを `server_account` に指定してください。上の例は Web サーバーが LocalSystem で動く場合です。  
`NT SERVICE\Apache2.4` のようなサービス SID を指定する場合は、その SID がサービスプロセスのトークンに含まれる設定になっていることを確認してください。サービス名だけを指定してもアクセスは許可されません。

指定した `server_account` を解決できない場合や、実行アカウントとして認められないグループを指定した場合は、ACM へ問い合わせず、理由を標準エラー出力へ出して終了します。

Windows では、ACM が証明書を発行済みかつエクスポート可能と返した後、整合する現行の一式と既存バックアップの秘密鍵の ACL を確認します。  
`server_account` を追加・変更・削除すると、証明書が更新されていなくても、現在の設定に合わせて読み取り権限を付与・取り消しします。  
ACL の反映だけでは ACM からの再エクスポート、新しいバックアップの作成、サービス操作は行いません。すでに開いている鍵のハンドルや、設定変更で使わなくなった旧名の鍵には反映されません。

### 出力ファイル名
------------------

既定では `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` を保存します。名前を変更するには、TOML に次のテーブルを追加します。省略した項目には既定名が使われます。環境変数での指定はできません。  
ルート証明書はAWS Certificate Manager から仕様でエキスポートできません  

```toml
[file_names]
cert = "server.crt"
chain = "ca.crt"
fullchain = "bundle.crt"
privkey = "server.key"
```

| 項目 | 環境変数 | 説明 |
| --- | --- | --- |
| `cert` | -| **必須**。サーバー証明書ファイルの名前。 |
| `chain` | - | **必須**。中間証明書ファイルの名前。 |
| `fullchain` | - | **必須**。サーバー証明書と中間証明書をまとめたファイルの名前。 |
| `privkey` | - | **必須**。秘密鍵ファイルの名前。 |

`output_dir` 直下のファイル名だけを指定してください。パス、重複する名前、`backup` や `.certpull-` で始まる内部名は使えません。Windows では大文字小文字だけが異なる名前も重複とみなし、デバイス予約名を使えません。

`[file_names]` の値は、前後の空白を取り除かずに検証します。空文字や空白だけの名前は使えません。Windows では末尾が半角スペースまたはピリオドの名前も使えません。

設定名のファイルが1つでもない場合、証明書と秘密鍵が対応しない場合、またはフルチェーンが証明書とチェーンの連結と一致しない場合は、シリアル番号が同じでも一式を保存し直します。使わなくなった旧名のファイルは自動で移動・削除しません。Web サーバーが新しいファイルを参照していることを確認してから、不要になった旧ファイル（特に秘密鍵）を手動で削除してください。

秘密鍵は暗号化されていません。保存先を信頼できないユーザーが書き換えられないようにしてください。Linux では鍵を `0600` で作成するため、鍵を読む Web サーバーと同じアカウントで `certpull` を実行してください。保存先のファイルシステムで `0600` 以下の権限を適用できない場合、鍵の内容を書き込む前にエラーで終了します。

### ログ
------------------

既定では `info` 以上のログを標準エラー出力に出します。テキストファイルに残すには `--log` を指定するか、TOML のトップレベルに `log_file` を追加します。

```sh
certpull --config certpull.toml --log ./certpull.log
```

```toml
log_file = "./certpull.log"
log_level = "warn"
```

| 項目 | 環境変数 | 説明 |
| --- | --- | --- |
| `log_file` | `CERTPULL_LOG_FILE` | 任意。出力先のファイル。空または空白だけなら未指定として扱います。 |
| `log_level` | `CERTPULL_LOG_LEVEL` | 任意。`error`、`warn`、`info`（既定）、`debug`、`trace` のいずれか。大文字小文字は区別せず、指定レベル以上のログを出します。 |

- `debug`: 有効な設定、ACM の証明書の状態・エクスポート可否・シリアル番号、更新の要否、保存やサービス操作の進み具合を出力します。
- `trace`: `debug` の内容に加え、ファイルごとの保存・バックアップ操作と Windows でのファイル操作の再試行を出力します。ログの初期化後に処理が失敗した場合は、呼び出し履歴 (stacktrace) も1回出力します。`RUST_BACKTRACE` の設定は不要です。履歴にはビルド環境のパス (ユーザー名を含む場合があります) が出ることがあります。ログが増えるため、調査時に使ってください。

どちらのレベルでも AWS SDK などの外部ライブラリのログ、秘密鍵、passphrase、AWS 認証情報は出力しません。

Windows (MSVC) のリリースを `cargo build --release -p certpull` で作成して配布する場合は、`target/release/certpull.exe` と同じビルドの `target/release/certpull.pdb` を一緒に配布し、配置先でも同じディレクトリに置いてください。PDB は呼び出し履歴の関数名を解決するために使います。

出力先の優先順位は `--log`、`CERTPULL_LOG_FILE`、TOML の `log_file` の順です。相対パスは設定ファイルの場所ではなく、起動時の作業ディレクトリが基準です。

各行の先頭の日時は、実行環境のローカルタイムゾーンの時刻で、UTC からのオフセットを付けた RFC 3339 形式です。標準エラー出力とログファイルのどちらも同じです。

```text
2026-12-13T10:02:03.123456+09:00  INFO 証明書一式を保存しました
```

ローカルタイムゾーンのオフセットを取得できない場合や、オフセットに秒が含まれて RFC 3339 で表せない場合は、UTC の時刻を末尾 `Z` 付き (例: `2026-12-13T01:02:03.123456Z`) で出力します。ローカルタイムゾーンが UTC の環境も、オフセット 0 の表記として `Z` になります。オフセットは起動時に一度だけ取得するため、実行中に夏時間が切り替わっても、その実行の間は変わりません。以前のバージョンは常に UTC (`Z`) だったので、日時を機械的に解析している場合は、オフセット付きの形式を読めるか確認してください。

ファイルを指定すると、実行中のログはそのファイルだけに追記します。引数や設定に誤りがある場合や、ログファイルを開けない場合は、証明書の確認を始める前に標準エラー出力へ理由を出し、非ゼロで終了します。ログファイルへの書き込みに失敗しても、後続のログは同じファイルへの書き込みを試みます。終了時には書き込み障害の理由だけを標準エラー出力へ出し、非ゼロで終了します。ログの出力先は切り替えず、保存済みの証明書も元に戻しません。

親ディレクトリは作成しません。証明書の保存先とは別の場所に用意し、実行アカウントが書き込めるようにしてください。ログの権限は OS の既定に従うため、運用側で umask や ACL を管理します。ツールはローテーション、サイズ制限、古いログの削除をしません。必要なら外部ツールで管理してください。

### 保存後に Web サーバーへ反映する
------------------

既定では保存だけを行います。有効にするには `[web_server]` を追加してください。次は Linux の nginx の例です。

```toml
[web_server]
kind = "nginx"
service = "nginx.service"
# action = "reload"
# binary = "/usr/sbin/nginx"
```

| 項目 | 環境変数 | 説明 |
| --- | --- | --- |
| `web_server.kind` | `CERTPULL_WEB_SERVER__KIND` | **必須**。`nginx` または `apache`。 |
| `web_server.service` | `CERTPULL_WEB_SERVER__SERVICE` | **必須**。Linux の systemd サービス名、または Windows の内部サービス名（表示名ではない）。 |
| `web_server.action` | `CERTPULL_WEB_SERVER__ACTION` | Linux は `reload`（既定）または `restart`。Windows は `restart` のみ。 |
| `web_server.binary` | `CERTPULL_WEB_SERVER__BINARY` | 設定検証用の実行ファイル。Linux で省略すると `PATH` から `nginx` または `apachectl` を探します。Windows は `nginx.exe` または `httpd.exe` への絶対パスが必要です。 |

Web サーバーが実際に使う設定で、証明書と鍵が `output_dir` 内の PEM を参照することを確認してください。検証は Linux では `nginx -t` または `apachectl configtest`、Windows では `nginx.exe -t` または `httpd.exe -t` です。Windows の nginx の検証は実行ファイルの親ディレクトリで行います。標準とは異なる設定ファイルを使うサービスでは、この検証コマンドが同じ設定を読むことを事前に確認してください。

設定検証を実行できることと、サービスを操作できることは別の条件です。定期実行を有効にする前に、実際に使うアカウントと権限で設定検証コマンドが成功することを確認してください。検証には、設定や PEM の読み取りに加え、サーバーによってはログや PID ファイルの場所へのアクセスも必要です。

Linux では対象のシステムサービスを `systemctl` で非対話的に操作できる権限、Windows では状態照会・停止・開始の権限が必要です。権限を委譲する場合は対象サービスと必要な操作に絞ってください。Windows の nginx は、あらかじめ Windows サービスとして登録する必要があります。設定ファイル、環境、検証用実行ファイル、Linux の `PATH` は、信頼できないユーザーが変更できないようにしてください。

設定検証の期限は 30 秒、サービス操作の通常の期限は 120 秒です。Windows で停止要求を送った後に 120 秒を超えた場合は、起動に向けて最大 30 秒だけ処理を続けます。起動できても終了コードは非ゼロです。

検証やサービス操作が失敗しても、保存済みの PEM は元に戻しません。次回にシリアル番号が一致すれば終了コード `0` になり、自動では再試行しません。スケジューラで失敗した実行を通知するようにし、原因を直したら設定を手動で検証してからサービスを操作してください。たとえば Linux の nginx なら `nginx -t` の後に `systemctl reload nginx.service`、Windows なら対象サービスを確認してから `Restart-Service -Name 'Apache2.4'` を実行します。停止済みの Windows サービスは `Start-Service` で起動してください。検証コマンドの出力は `certpull` のログには含まれません。

通常は PEM を残したまま手動で復旧してください。どうしても ACM から取得し直す必要がある場合は、メンテナンス時間帯に定期実行を止め、現行の一式を保護された場所に控えてください。その後、`output_dir` にある `[file_names].cert` で指定した証明書ファイル（省略時は `cert.pem`）を保存先の外に退避し、同じ設定で `certpull` を再実行します。設定された4ファイルのうち1つでも欠けていれば、シリアル番号が同じでも一式を取得し直します。保存が成功するまで退避したファイルは保存先にない状態になり、`ExportCertificate` の呼び出しも増えます。

Windows では、対象サービスに依存する別のサービスが実行中だと、`certpull` の停止要求は OS エラー `1051` で失敗します。`certpull` は依存サービスを停止しません。`Get-Service -Name 'Apache2.4' -DependentServices` で影響範囲を確認し、メンテナンス時間帯に依存サービスを先に停止するか、影響を確認したうえで `Restart-Service -Name 'Apache2.4' -Force` を使って手動で復旧してください。作業後は対象サービスと依存サービスの状態を確認してください。

### IAM の最小権限
------------------

`certpull` が使う専用の IAM ユーザーを作成し、次の許可ポリシーを設定します。`Resource` のダミー ARN を、`certificate_arn`（環境変数で上書きする場合は `CERTPULL_CERTIFICATE_ARN`）に指定した証明書の ARN に置き換えてください。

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

`DescribeCertificate` は証明書の状態とシリアル番号の確認に、`ExportCertificate` は初回保存と更新時の取得に使います。どちらも[証明書 ARN で制限できます](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html#list_acm-resource-certificate)。

### サーバーでの AWS 認証情報
------------------

`certpull` は AWS SDK の標準認証チェーンを使います。認証情報を TOML やコマンドライン引数に書かず、`certpull` を実行する OS アカウントから AWS CLI の認証情報を利用できるようにします。認証情報を設定したり確認したりする際は、秘密アクセスキーやセッショントークンを画面共有、ログ、シェル履歴に残さないでください。

無人運用では、組織で利用可能なら IAM Roles Anywhere などの自動更新できる一時認証情報を優先してください。IAM Identity Center のプロファイルは `aws sso login` が必要で、ログインセッションには期限があります。長期アクセスキーを使う必要がある場合は、専用の IAM 主体に前述の対象証明書 ARN だけのポリシーを付け、他用途と共有せず定期的にローテーションしてください。

#### Linux

AWS CLI v2 をインストールし、`certpull` の実行アカウントでプロファイルを作成します。IAM Identity Center を使う場合は次を実行し、組織から提供された SSO URL、SSO リージョン、アカウント、ロールを入力します。

```sh
aws configure sso --profile certpull
aws sso login --profile certpull
```

長期 IAM ユーザーのキーを使う場合は、同じ実行アカウントで次を実行します。プロンプトにキーを入力し、認証情報をコマンドの引数として渡さないでください。

```sh
aws configure --profile certpull
```

CLI の既定の保存先は `$HOME/.aws/config` と `$HOME/.aws/credentials` です。`config` にはリージョンなどが、`credentials` には長期キーまたは一時キーが保存されます。後者が存在する場合は特に、実行アカウントだけが読めるようにします。

```sh
install -d -m 0700 "$HOME/.aws"
chmod 0600 "$HOME/.aws/config"
if [ -e "$HOME/.aws/credentials" ]; then
    chmod 0600 "$HOME/.aws/credentials"
fi
```

IAM Identity Center を使う場合は SSO キャッシュも同じユーザーのホームディレクトリに保存されます。ホームディレクトリと `$HOME/.aws` を他のユーザーから保護してください。systemd サービスでは `User=` と `HOME` が対話シェルと異なることがあるため、そのサービス実行アカウントのホームにプロファイルを用意し、ユニットの環境に `AWS_PROFILE=certpull` を設定します。長期キーを root のプロファイルに置く場合も、同様に root のみが読める状態にしてください。

#### Windows

AWS CLI v2 をインストールし、タスクに設定するものと同じ Windows アカウントで PowerShell を起動してプロファイルを作成します。IAM Identity Center の場合:

```powershell
aws configure sso --profile certpull
aws sso login --profile certpull
```

長期 IAM ユーザーのキーを使う場合:

```powershell
aws configure --profile certpull
```

CLI の既定の保存先は `$HOME\.aws\config` と `$HOME\.aws\credentials` です。IAM Identity Center のキャッシュもユーザーのプロファイル配下に保存されます。Windows の ACL で `.aws` ディレクトリとその中のファイルを、タスク実行アカウントと管理者だけが読み取れるようにしてください。サービスアカウントや `SYSTEM` でタスクを実行する場合、対話ユーザーのプロファイルは通常使われません。タスク実行アカウントのプロファイルと認証キャッシュを設定し、タスクが使う環境で確認してください。

#### 認証主体と実行確認
------------------

タスクまたはサービスの実行アカウントで、実際の定期実行と同じ環境・ホームディレクトリ・プロファイルを使って次を実行します。表示された `Account` と `Arn` が意図した AWS アカウントおよび IAM ユーザー/ロールであることを確認してください。

```sh
AWS_PROFILE=certpull aws sts get-caller-identity
AWS_PROFILE=certpull aws configure list --profile certpull
AWS_PROFILE=certpull certpull --config /etc/certpull/certpull.toml
```

Windows PowerShell では:

```powershell
$env:AWS_PROFILE = 'certpull'
aws sts get-caller-identity
aws configure list --profile certpull
certpull --config 'C:\ProgramData\certpull\certpull.toml'
```

`get-caller-identity` は現在使われる認証主体の確認です。`configure list` は認証情報の取得元も示しますが、キー値は表示しないようマスクされます。環境変数で認証情報が設定されているとプロファイルより優先され、別の主体になることがあります。必要なら `aws configure list` で取得元を確認し、意図しない `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_SESSION_TOKEN` などをタスク環境から取り除いてください。これらの確認は ACM 権限の確認ではないため、最後に同じ実行環境で `certpull` を実行してください。

### ビルド方法
------------------
Rustの基本的なビルド環境がインストールされている前提です。  
下記の通りにビルドします。
```sh
cargo build --release -p certpull
```
`certpull` コマンドは、ビルドした `target/release/certpull`（Windows では `certpull.exe`）を `PATH` に置いて実行します。  

Windows (MSVC) のリリースを `cargo build --release -p certpull` で作成して配布する場合は、`target/release/certpull.exe` と同じビルドの `target/release/certpull.pdb` を一緒に配布し、配置先でも同じディレクトリに置いてください。PDB ファイルは呼び出し履歴の関数名を解決するために使います。

### 実行
------------------
現行鍵とバックアップ鍵は独立して処理します。バックアップ側の処理に失敗して非ゼロで終了しても、現行鍵に反映できた権限は元に戻しません。

Windows では、公開済みのバックアップがなければ退避先から復旧し、バックアップ鍵の ACL を確認してから旧世代や作業用フォルダーを片付けます。片付けに失敗しても、反映済みの権限は元に戻しません。

ACM のシリアル番号が変わった場合や、現行 PEM の不足・不整合、保存の中断で再保存が必要な場合は、更新確認時のバックアップ側の失敗を警告して再取得を続けます。保存時に必要な復旧・検証は省略しません。更新不要のときのバックアップ側の失敗と、現行鍵の読み取りや ACL 処理の失敗は、非ゼロで終了します。

現行鍵の整合性確認や ACL 確認で鍵を開く際、共有違反が起きると最大4回再試行します。失敗時は対象の鍵、処理、エラー種別、取得できた OS エラーコードを記録します。実行を中止する場合は `error`、再取得を続ける場合は `warn` です。共有ロックが続く場合は鍵を開いているプログラムを確認し、ロックの解消後に再実行してください。


設定ファイルは UTF-8 で保存し、`--config` にファイル名を正確に指定してください。  
指定したファイルがない場合、拡張子を補って別のファイルを探すことはありません。  
下記の通りに実行します。

```sh
certpull --config certpull.toml
```
変更なし、または必要な処理がすべて成功した場合は終了コード `0`、失敗なら非ゼロを返します。

### 更新前のバックアップ
------------------

現行の4ファイルがそろっていれば、ACM から新しい証明書一式を取得した後、置き換える前に `output_dir/backup/` へ保存します。通常は直前の1世代だけが残ります。初回保存や変更がないときはバックアップを作りません。バックアップにも暗号化されていない秘密鍵が含まれ、現行の鍵と同じ権限で保護されます。

バックアップには作成時の設定名を使います。現行の PEM が欠けているか、内容が整合しない場合は、新しいバックアップを作らず、既存のバックアップを残して更新します。読み取りエラーや不正なファイル種別などでバックアップを作成・公開できない場合は、現行の PEM を変更せず非ゼロで終了します。

新しいバックアップを公開できていて、退避した旧世代の削除だけに失敗した場合は、警告を出して更新を続けます。この場合やバックアップの入れ替えが中断した場合は、旧世代のファイルが `.certpull-backup-previous/` に残ることがあります。次の証明書更新時（Windows は更新確認時）に復旧や片付けを行うため、このディレクトリや `.certpull-backup-staging/` を手動で変更しないでください。同じ保存先に対して `certpull` を同時に実行しないでください。

「保存中」の印が残っていても、現行の4ファイルがそろっていて整合する場合は、同じファイル名とシリアル番号のバックアップがすでにあるときを除き、置き換え前にバックアップします。ファイルが新旧混在している可能性があるため、手動で Web サーバーに反映する場合も、一式の保存が成功してから行ってください。

強制終了で保存先直下に残った保存用の一時ファイルは、次回の更新確認で削除します。証明書が変更されていない場合も削除します。Windows では、一時ファイルや保存中の印の削除が共有ロックで妨げられた場合、短い間隔で最大4回再試行します。それでも削除できない場合はエラーを報告し、処理を中止します。

## 2.毎日の実行
------------------

スケジューラを実行するアカウントで、AWS SDK の標準認証チェーンが使えるようにしておきます。対話シェルで設定した環境変数が定期実行にも引き継がれるとは限りません。設定ファイルの `output_dir` には絶対パスを指定してください。

ログをファイルに残す場合は、`log_file` に絶対パスを設定してください。同梱の systemd ユニットや Windows のタスク登録コマンドを変更する必要はありません。設定やログ初期化の失敗は標準エラー出力に出るので、ログファイルだけでなくスケジューラ側でも失敗の終了コードを監視してください。

### Linux: systemd timer
------------------

#### 証明書の保存のみ: ユーザー単位

[`certpull.service`](examples/systemd/certpull.service) と [`certpull.timer`](examples/systemd/certpull.timer) は、`web_server` を設定せずに、ユーザー単位で毎日午前3時（ホストのローカル時刻）に起動する例です。`certpull` を `/usr/local/bin/certpull` に、編集した TOML を `$HOME/.config/certpull/certpull.toml` に配置します。別の場所に置く場合は `certpull.service` の `ExecStart` を変更してください。

リポジトリのルートで、実行アカウントとして次のコマンドを実行します。

```sh
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
install -d "$unit_dir"
install -m 0644 examples/systemd/certpull.service examples/systemd/certpull.timer "$unit_dir/"
systemctl --user enable "$unit_dir/certpull.timer"
systemctl --user is-enabled certpull.timer
```

起動時刻を確認してから `systemctl --user start certpull.timer` でタイマーを開始します。`Persistent=true` のため、タイマーを再開したときに前回の予定時刻を過ぎていれば、すぐに実行されることがあります。ログは `journalctl --user -u certpull.service` で確認できます。ログアウト中もタイマーを動かす場合は、管理者に実行アカウントの linger 設定を確認してください。

起動直後にネットワークが使えない場合などに備え、失敗時は5分後に再試行します。systemd の起動制限は30分間に3回で、最初の起動も含みます。この設定には systemd 244 以降が必要です。

#### Web サーバーへの反映も行う: システム単位

[`system/certpull.service`](examples/systemd/system/certpull.service) と [`system/certpull.timer`](examples/systemd/system/certpull.timer) は、root で毎日午前3時に起動する例です。root が管理する `/usr/local/bin/certpull` と `/etc/certpull/certpull.toml` を使います。TOML には `[web_server]` と絶対パスの `output_dir` を設定し、所有者を root、権限を `0600` にします。`web_server.binary` を指定する場合は、root が管理する実行ファイルへの絶対パスを使ってください。

切り替える場合は、先に元の実行アカウントで `systemctl --user disable --now certpull.timer` を実行し、ユーザー単位の `certpull.service` が実行中でないことを確認します。両方のタイマーを同時に有効にしないでください。

```sh
# 編集済みの certpull.toml を新規に配置する場合
sudo install -d -m 0755 -o root -g root /etc/certpull
sudo install -m 0600 -o root -g root certpull.toml /etc/certpull/certpull.toml

# リポジトリのルートから、システム単位の例を配置する
sudo install -m 0644 -o root -g root examples/systemd/system/certpull.service examples/systemd/system/certpull.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

有効化する前に、root で設定検証が成功し、システムサービスの実行環境から AWS に認証でき、保存先に書き込めることを確認してください。Web サーバー側では保存された PEM を読めることも確認します。準備ができたら `sudo systemctl enable certpull.timer` で有効にし、`sudo systemctl start certpull.timer` で開始します。こちらも `Persistent=true` のため、開始直後に実行されることがあります。結果は `sudo journalctl -u certpull.service` で確認します。

### Windows: タスク スケジューラ
------------------

初回配置では、TOML をコピーする**前に**、管理者として開いた PowerShell 7 で `.\examples\windows\initialize-certpull-directory.ps1` を実行します。このスクリプトは `C:\ProgramData\certpull` を親からの継承を切った ACL で作成し、SYSTEM と Administrators だけにフルコントロールを許可します。公開証明書でも、読み取り用に開いたままにすると更新を妨げることがあるため、一般ユーザーには読み取りも許可しません。

既にフォルダーがある場合、スクリプトは変更せずに停止します。既存の設定や PEM をそのまま信頼せず、管理者が所有者、ACL、リンクの有無、内容を確認してください。信頼できない場合は既存のタスクを無効にし、未確認のフォルダーを再利用せず、保護した新しい場所に信頼できる設定から配置し直してください。

管理者として、保護したフォルダーに [`examples/windows/certpull.toml`](examples/windows/certpull.toml) を `certpull.toml` としてコピーし、リージョン、ARN、保存先を編集します。既定の場所から登録するには、TOML の所有者も SYSTEM または Administrators である必要があります。`certpull.exe` の既定の配置先は `C:\Program Files\certpull\certpull.exe` です。

管理者が保存先（既定は `certificates`）を作成し、必要なアカウントにだけ次の権限を追加します。保存先を変更する場合も、親フォルダーを含めて一般ユーザーが読み取りや差し替えをできないことを確認します。

- `Limited` のタスク実行アカウントには、親フォルダー（このフォルダーのみ）と TOML に「読み取りと実行」、保存先とその配下に「変更」を許可します。ログを使う場合はログの書き込み権限も別途設定します。
- 別の Web サーバー実行アカウントには、親フォルダーの通過と、保存先および公開 PEM の読み取りを許可します。更新後の公開 PEM にも継承されるよう、保存先で「このフォルダーとファイルのみ」に「読み取りと実行」を設定します。秘密鍵の読み取りは `server_account` で指定します。これだけでは公開 PEM の権限は変わらないため、アカウント変更時には上記の許可も入れ替えてください。

**旧版からの移行:** タスクを一時停止し、上記の個別権限を設定してから、`C:\ProgramData\certpull` のセキュリティの詳細設定で `BUILTIN\Users`（`S-1-5-32-545`）の許可を削除します。保存先、既存の公開 PEM、バックアップ、TOML にも同グループの許可が残っていないことを確認します。秘密鍵の保護された ACL を上書きしないよう、子オブジェクトのアクセス許可の一括置換は使いません。タスクと Web サーバーの実行アカウントで必要なアクセスを確認してから再開します。

[`register-certpull-task.ps1`](examples/windows/register-certpull-task.ps1) は、毎日午前3時（夏時間への切り替え後もホストのローカル時刻）に、現在のアカウントで実行するタスクを無効な状態で登録します。タスクはバッテリー駆動中も開始でき、実行中にバッテリー駆動へ切り替わっても停止しません。既定の実行レベルは `Limited` です。別の場所に配置した場合は、`-Exe` と `-Config` に絶対パスを指定します。`C:certpull.toml` や `\certpull.toml` のように現在のドライブや作業ディレクトリに依存するパスと、`\\?\` または `\\.\` で始まるデバイスパスは、`-WhatIf` でも拒否します。以下はリポジトリのルートから実行します。

```powershell
# 登録せずに動作を確認する
.\examples\windows\register-certpull-task.ps1 -WhatIf

# 無効なタスクとして登録し、内容を確認する
.\examples\windows\register-certpull-task.ps1
Get-ScheduledTask -TaskName certpull
```

`[web_server]` を使い、管理者の権限で設定検証やサービス操作を行う場合は、実行アカウントで PowerShell を「管理者として実行」し、代わりに次のコマンドで登録します。`-Elevated` はタスクの実行レベルを `Highest` にする指定で、アカウント自体に管理者権限を付与するものではありません。対象サービスの照会・停止・開始権限と設定検証に必要な権限を実行アカウントに委譲済みなら、`Limited` のまま使えます。

```powershell
.\examples\windows\register-certpull-task.ps1 -Elevated -WhatIf
.\examples\windows\register-certpull-task.ps1 -Elevated
(Get-ScheduledTask -TaskName certpull).Principal.RunLevel
```

昇格したタスクでは、`certpull.exe`、TOML、検証用実行ファイルを一般ユーザーが書き換えられないようにします。有効化する前に、タスクと同じアカウント・実行レベルで、設定検証、AWS 認証、保存先への書き込みを確認してください。

登録内容を確認してから `Enable-ScheduledTask -TaskName certpull` で有効にします。`StartWhenAvailable` を設定しているため、有効化後にスリープや電源オフで予定時刻を逃した場合も、実行条件を満たせば後から起動できます。この例では実行アカウントがログオンしている間だけ起動します。ログオフ中にも動かす場合は、タスクのプロパティで「ユーザーがログオンしているかどうかにかかわらず実行する」を設定し、その実行環境で AWS の認証と保存先へのアクセスができることを確認してください。終了コードは `(Get-ScheduledTaskInfo -TaskName certpull).LastTaskResult` で確認できます。
