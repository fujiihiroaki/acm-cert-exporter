# Spec Delta

## ADDED Requirements

### Requirement: debug レベルの診断ログ
ツールは、ログレベルが `debug` または `trace` の場合、有効な設定 (region、証明書 ARN、保存先、出力ファイル名、サービス操作の設定)、ACM から取得した状態、エクスポート可否、シリアル番号、更新要否の判定結果、実行した各処理 (証明書の確認、エクスポート、バックアップ、保存、設定検証、サービス操作) の開始と完了を `DEBUG` で出力しなければならない。(SHALL)

#### Scenario: 証明書を更新する
- **WHEN** `log_level = "debug"` を指定して、更新された証明書を保存する
- **THEN** ログに、設定、ACM の状態とシリアル番号、更新が必要という判定、エクスポートと保存の開始と完了が `DEBUG` で含まれる

#### Scenario: 証明書に変更がない
- **WHEN** `log_level = "debug"` を指定して、保存済みと同じシリアル番号の証明書を確認する
- **THEN** ログに更新が不要という判定が `DEBUG` で含まれ、エクスポートの開始は含まれない

#### Scenario: 処理が失敗する
- **WHEN** `log_level = "debug"` を指定して、エクスポートが `ExportError::Aws` で失敗する
- **THEN** ログにエクスポートの開始と従来の `ERROR` が含まれ、エクスポートの完了は含まれず、ツールは非ゼロの終了コードで終了する (CLI のため HTTP ステータスは返さない)

#### Scenario: info では出力しない
- **WHEN** `log_level = "info"` で実行する
- **THEN** ログに `DEBUG` と `TRACE` の行は含まれない

### Requirement: trace レベルの診断ログ
ツールは、ログレベルが `trace` の場合、`debug` の内容に加えて、保存とバックアップのファイル単位の操作 (一時ファイルの作成、ファイルの入れ替え、保存中の印の作成と削除) と、ファイル操作の再試行を `TRACE` で出力しなければならない。(SHALL)

#### Scenario: ファイル操作の詳細
- **WHEN** `log_level = "trace"` を指定して、証明書一式を保存する
- **THEN** ログに、4つの出力ファイルそれぞれの一時ファイルの作成と入れ替えが `TRACE` で含まれる

#### Scenario: 再試行
- **WHEN** Windows で `log_level = "trace"` を指定し、ファイル操作が共有違反で失敗して再試行する
- **THEN** ログに再試行の回数と OS のエラーコードが `TRACE` で含まれる

#### Scenario: debug では出力しない
- **WHEN** `log_level = "debug"` で証明書一式を保存する
- **THEN** ログに `TRACE` の行は含まれない

### Requirement: trace レベルのエラー時の呼び出し履歴
ツールは、ログレベルが `trace` の場合、ログの出力先が確定した後に実行が失敗したときは、呼び出し履歴を `TRACE` で1回出力しなければならない。(SHALL) 履歴は `certpull` 側の発生箇所で取得し、`certpull-core` の内部で起きた失敗は呼び出した側の位置とする。履歴の各行は、それぞれ1件のログとして出力しなければならない。(SHALL) 従来の `ERROR` または `WARN` と終了コードは変えてはならない。(MUST NOT)

#### Scenario: AWS の呼び出しに失敗する
- **WHEN** `log_level = "trace"` を指定し、エクスポートが `ExportError::Aws` で失敗する
- **THEN** ログに `certpull` の関数名を含む呼び出し履歴が `TRACE` で1回出力され、従来の `ERROR` が出力され、非ゼロの終了コードで終了する (CLI のため HTTP ステータスは返さない)

#### Scenario: ファイルの書き込みに失敗する
- **WHEN** `log_level = "trace"` を指定し、保存が `ExportError::Write` で失敗する
- **THEN** 呼び出し履歴に、失敗したファイル操作を行う `certpull` の関数が含まれる

#### Scenario: core の内部で失敗する
- **WHEN** `log_level = "trace"` を指定し、実行が `ExportError::NotExportable` で失敗する
- **THEN** 呼び出し側で取得した履歴が `TRACE` で1回出力される

#### Scenario: trace 以外
- **WHEN** `log_level = "debug"` 以上に絞り、実行が失敗する
- **THEN** 呼び出し履歴は出力されない

#### Scenario: リリースビルド
- **WHEN** リリースビルドで `log_level = "trace"` を指定し、実行が失敗する
- **THEN** 呼び出し履歴から `certpull` の関数名を読み取れる

### Requirement: 診断ログに含めない情報
ツールは、`debug` と `trace` のログに、秘密鍵、passphrase、AWS の認証情報、ファイルの内容、AWS の応答本文、設定検証コマンドの出力を含めてはならない。(MUST NOT)

#### Scenario: trace で一式を保存する
- **WHEN** `log_level = "trace"` を指定して、証明書一式の保存まで実行する
- **THEN** ログに秘密鍵の内容、passphrase (生の値と Base64)、認証情報、証明書の PEM が含まれない
