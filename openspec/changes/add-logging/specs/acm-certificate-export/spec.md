# Spec Delta

## MODIFIED Requirements

### Requirement: 設定の読み込み
ツールは、リージョン、証明書 ARN、保存先ディレクトリを、`--config` で指定した TOML の設定ファイルから読み込まなければならない。(SHALL) `CERTPULL_` で始まる環境変数が同じ項目を指定する場合は、環境変数を優先しなければならない。(SHALL) ログの出力先 (`log_file`) とログレベル (`log_level`) は任意の項目として同じ設定ファイルと環境変数から読み込み、出力先は CLI 引数 `--log` で上書きできなければならない。(SHALL) 詳細は `logging` の仕様に従う。

#### Scenario: 環境変数による上書き
- **WHEN** 設定ファイルと環境変数 `CERTPULL_CERTIFICATE_ARN` の両方が証明書 ARN を指定する
- **THEN** ツールは環境変数の値を使う

#### Scenario: 必須項目がない
- **WHEN** リージョン、証明書 ARN、保存先ディレクトリのいずれかが、どこにも指定されていない
- **THEN** ツールは保存先のファイルを変更せず、不足している項目名をログに出力し、非ゼロの終了コードで終了する

#### Scenario: ログ関連の項目は任意
- **WHEN** `log_file` と `log_level` と `--log` のいずれも指定せず、必須項目だけを指定して実行する
- **THEN** ツールはこれまでと同じ動作で、ログを標準エラー出力へ `info` レベルで出力する

### Requirement: 秘密情報の非出力
ツールは、秘密鍵と passphrase を、ログ (ログファイルを含む)、標準出力、標準エラー出力へ出力してはならない。(MUST NOT) 秘密鍵をファイルに書く場合は、読み取り権限を制限した保存用の一時ファイル、最終ファイル `privkey.pem`、バックアップの `backup/privkey.pem` に限る。(SHALL) passphrase はメモリ内だけで使い、ファイルに保存してはならない。(MUST NOT)

#### Scenario: ログの出力
- **WHEN** ツールが任意のログレベルで動作する
- **THEN** ログに秘密鍵の内容と passphrase が含まれない

#### Scenario: ログファイルへの出力
- **WHEN** ログファイルを指定し、`log_level = "trace"` で証明書一式の保存まで実行する
- **THEN** ログファイルに秘密鍵の内容と passphrase が含まれない

#### Scenario: 秘密情報の保存先
- **WHEN** ツールが証明書一式を保存する
- **THEN** 秘密鍵は権限を制限した一時ファイル、最終ファイル `privkey.pem`、バックアップの `backup/privkey.pem` にだけ書き込まれ、passphrase はどのファイルにも書き込まれない
