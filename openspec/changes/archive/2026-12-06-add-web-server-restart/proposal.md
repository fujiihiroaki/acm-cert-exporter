# Proposal

## Why

`certpull` は、更新された ACM 証明書、チェーン、秘密鍵をファイルとして保存するところまでを担当する。しかし Apache や nginx は起動時に証明書を読み込むため、再起動または reload をしない限り、古い証明書を提供し続ける。保存後の再起動を手作業や別のスクリプトに任せると、更新の取りこぼしと、保存と再起動の間のずれが起きる。更新の保存に続けて、Web サーバーの再起動までを同じ 1 回の実行で完結させる。

## What Changes

- 証明書一式の保存に成功したときだけ、設定で指定した Apache または nginx のサービスを再起動する。変更なし (`Unchanged`) の場合と保存に失敗した場合は、再起動しない。
- 再起動は設定で有効にしたときだけ行う。設定がない場合の動作は現在と同じで、保存だけを行う。
- 再起動の前に、サーバーの設定検証 (nginx は `nginx -t`、Apache は `apachectl configtest` 相当) を行う。検証に失敗した場合は再起動せず、エラーとして終了する。
- 再起動の方法は OS ごとに決める。Linux は systemd のサービス (`systemctl`)、Windows はサービスコントロールマネージャー (SCM) を使う。設定の `web_server` には、サーバーの種類 (`apache` または `nginx`)、サービス名、動作の種類、設定検証に使う実行ファイルのパスだけを指定させ、任意のコマンドは実行しない。
- 再起動の動作は、完全な再起動 (restart) と、接続を維持する reload のどちらかを設定で選べるようにする。Linux の既定は reload、Windows の既定は restart とする。Windows のサービスには標準の reload がないため、Windows で reload を指定するとエラーにする。
- 保存に成功したが再起動に失敗した場合、証明書ファイルはそのまま残し、非ゼロの終了コードで終了する。次回以降の実行は、証明書が変更なしと判定されれば再起動を再試行しない。再起動をやり直す手順は運用者が行い、README に書く。
- 再起動の成否と対象サービスをログに出力する。秘密鍵と passphrase は出力しない。
- `AGENTS.md` の「Apache/nginx の再起動は対象外」の記述と、`README.md` の設定例を更新する。
- 破壊的変更: なし。CLI 引数 (`--config`) は変わらない。新しい設定項目は任意で、省略すると現在の動作のままである。Windows で設定検証用の `.exe` を指定するときは絶対パスを使う。`certpull-core` の `run` のシグネチャは変わるが、公開の利用者は同じ workspace 内の `certpull` だけである。

対象外: 常駐監視、複数サーバーへの一括配布、Apache/nginx 以外のサーバー、サーバーの起動状態の継続的な監視。

## Capabilities

### New Capabilities
- `web-server-restart`: 証明書の保存後に、設定で指定した Apache または nginx のサービスを検証して再起動 (または reload) する。失敗時は保存済みの証明書を残して異常終了する。

### Modified Capabilities
- `acm-certificate-export`: 「1回実行と終了コード」の要件を変更する。再起動を有効にしている場合、保存の成功に加えて、設定検証と再起動の成功が終了コード 0 の条件になる。

## Impact

- 影響を受ける crate:
  - `certpull-core`: 再起動を表す trait (`ServiceRestarter`) を追加し、`run` の手順と `ExportError` を拡張する。`Outcome` は変更なしと保存成功だけを表す。AWS SDK と OS に依存させない。
  - `certpull`: 設定項目の追加 (`settings.rs`)、Linux と Windows の再起動の実装、`main.rs` での組み立てを行う。
- 設定: 任意の `[web_server]` テーブルを追加する (`kind`、`service`、`action`、`binary`)。環境変数は `CERTPULL_WEB_SERVER__KIND` などで上書きできる。
- 依存関係: `tokio` の `process` feature で外部コマンドを実行する。Linux では、すでに間接依存にある `rustix` の `process` feature を直接使い、タイムアウト時にプロセスグループを終了する。Windows では、既存の `windows` crate に `Win32_System_Services` feature を追加する。
- 権限: `certpull` の実行アカウントに、対象サービスを再起動する権限が必要になる (Linux は root または polkit / sudoers での許可、Windows はサービスの開始・停止権限)。IAM の権限は変わらない。
- テスト: 実サービスは再起動しない。Linux では、`PATH` 上の代替 `systemctl` を使う CLI テストで、設定検証とサービス操作の順序、引数、失敗時の挙動を確認する。Windows では、`Service` trait のモックで SCM の停止・起動の手順と期限を確認する。
- `unsafe`: Windows のサービスコントロールマネージャー呼び出し (FFI) にだけ使う。利用者の承認済みで、範囲は 1 つのモジュールに限る。
- ドキュメント: `AGENTS.md`、`README.md`、`examples/` の設定例と systemd / タスクスケジューラの登録例。
