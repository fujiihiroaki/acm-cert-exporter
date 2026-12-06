# Tasks

## 1. 実機での確認 (スパイク)

実装の前提を確かめる。AWS アカウントと、エクスポート可能として発行した証明書が必要。結果は design.md の該当箇所に追記する。

- [x] 1.1 ACM が任意の passphrase を受け付けるかを確認し、長さと文字の制約を design.md の「passphrase」に記録する
- [x] 1.2 返される秘密鍵の形式と暗号方式を確認し、`pkcs8` クレートで復号できることを、使い捨ての検証コードで確認する。復号できない場合は design.md の Risks に代替案を記録する
- [x] 1.3 更新時に鍵ペアが変わるかを確認し、結果を design.md の「保存手順」に記録する。更新を待つ必要がある場合は、期限が来た時点で確認し、それまでは未確認として残す
- [x] 1.4 ホストごとのエクスポートの課金を、ACM の料金ページで確認し、design.md の Risks に記録する
- [x] 1.5 Rust の AWS SDK が、`credential_process` 経由の認証情報で動くことを、プロファイルで確認する。結果は design.md の Risks に記録する
- [x] 1.6 `DescribeCertificate` が証明書 ARN を指定した IAM ポリシーで許可されることを確認する

## 2. Workspace のセットアップ

- [x] 2.1 リポジトリ直下の単一パッケージを Cargo Workspace に変換し、`crates/certpull` (バイナリ) と `crates/certpull-core` (ライブラリ) を作る。`cargo check --workspace --all-targets` が成功することを確認する
- [x] 2.2 共通の依存を `[workspace.dependencies]` にまとめ、Windows 専用の依存は `[target.'cfg(windows)'.dependencies]` に置く。`certpull-core` が `aws-sdk-acm` に依存していないことを `cargo tree -p certpull-core` で確認する
- [x] 2.3 `cargo test --workspace` が成功することを確認する

## 3. certpull-core: ドメインロジック

- [x] 3.1 `ExportError`、`CertStatus`、`CertificateInfo`、`ExportedCertificate`、`Outcome` を定義し、エラーの表示文に秘密情報が含まれないことを単体テストで確認する
- [x] 3.2 `Passphrase` と `SecretPem` を実装する。`Debug` で伏せ字になり、`Drop` でメモリが消去されることを、単体テストで確認する
- [x] 3.3 実行ごとのランダムな passphrase の生成を実装し、1.1 の制約を満たし、毎回異なる値になることを単体テストで確認する
- [x] 3.4 PEM の証明書からシリアル番号を読み取る処理を実装し、既知の証明書のシリアル番号と一致することを単体テストで確認する
- [x] 3.5 暗号化された秘密鍵の復号を実装し、1.2 で確認した形式の鍵が復号できることと、誤った passphrase で `KeyDecrypt` になることを単体テストで確認する
- [x] 3.6 `fullchain` を `cert` の後に `chain` を連結して作る処理を実装し、内容と順序を単体テストで確認する
- [x] 3.7 非同期の `CertificateSource` と `CertificateStore` の trait と `run` を実装し、モックで次の各ケースを単体テストで確認する: シリアル番号が同じ (変更なし)、異なる、保存先に証明書がない、状態が `ISSUED` でない、エクスポート不可、書き込みの失敗。変更なしと書き込み前の失敗では `write_all` を呼ばず、書き込みが失敗した場合は `write_all` を1回だけ呼び、そのエラーを返すことも確認する
- [x] 3.8 `cargo test -p certpull-core` が成功することを確認する

## 4. certpull: AWS と保存先の実装

- [x] 4.1 `aws-sdk-acm` を使う `CertificateSource` を実装し、標準の認証情報チェーンから認証情報を取得することを、モックした HTTP クライアントを使ったテストで確認する
- [x] 4.2 認証情報が取得できない場合に、保存先を変更せず、認証エラーになることをテストで確認する
- [x] 4.3 保存先の `CertificateStore` を実装し、ファイル操作は `tokio::task::spawn_blocking` で行う。一時ファイルに書き、`chain.pem`、`fullchain.pem`、`privkey.pem`、`cert.pem` の順に rename し、一時ディレクトリ上のテストで、完了後の内容と、途中で失敗した場合に `cert.pem` が古いままであることを確認する
- [x] 4.4 Unix 向けに、鍵を 0600 で作成する処理を実装し、Linux でパーミッションが 0600 であることをテストで確認する
- [x] 4.5 Windows 向けに、鍵の ACL を実行アカウントと `server_account` だけに制限する処理と、rename の再試行を実装する。Windows 上で ACL の内容と、再試行が働くことをテストで確認する
- [x] 4.6 IAM ポリシーの例 (対象の証明書 ARN に `acm:DescribeCertificate` と `acm:ExportCertificate`) を README に書く。記載したポリシーが、1.6 で確認したものと一致することを確認する
- [x] 4.7 `cargo test -p certpull` が成功することを確認する

## 5. certpull: 設定、ログ、CLI

- [x] 5.1 `config` crate で、`--config` の TOML と `CERTPULL_` の環境変数から設定を読み込む処理を実装し、環境変数が優先されることと、必須項目の欠落でエラーになることを、単体テストで確認する
- [x] 5.2 `tracing` によるログを設定し、どのログレベルでも秘密鍵と passphrase が出力されないことを、ログを収集するテストで確認する
- [x] 5.3 `main` を実装する。変更なしと保存成功で終了コード 0、失敗で非ゼロになることを、モックを使った結合テストで確認する
- [x] 5.4 設定ファイルの例と、各項目の説明を README に書き、例の設定でツールが起動して必須項目の検証を通ることを確認する
- [x] 5.5 `cargo test -p certpull` が成功することを確認する

## 6. 運用の例と統合確認

- [x] 6.1 systemd timer と Windows のタスクスケジューラの登録例を README に書き、記載したコマンドと設定が、それぞれの OS で登録できることを確認する
- [x] 6.2 モックした ACM に対して、初回の保存、変更なし、更新後の再保存の流れを通しで実行し、4ファイルの内容と、2回目の実行でファイルが変更されないことを確認する
- [x] 6.3 実際の ACM で、エクスポート可能な証明書を使い、保存されたファイルで `openssl verify` と、鍵と証明書の公開鍵の一致を確認する
- [x] 6.4 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit` をすべて実行し、成功することを確認する。実行できなかったものは理由を報告する
- [x] 6.5 `openspec validate "export-renewed-acm-certificate" --strict` が成功することを確認する

## 7. 更新前のバックアップ

- [x] 7.1 保存先の `CertificateStore` に、置き換え前のバックアップ (`backup/` に直前の1世代、一時ディレクトリで作成してから置き換える、失敗時は中止、シリアル番号が同じ場合は上書きしない、初回は作らない) を実装し、一時ディレクトリ上のテストで確認する
- [x] 7.2 Unix 向けに、`backup/privkey.pem` が 0600 であることをテストで確認する
- [x] 7.3 Windows 向けに、`backup/privkey.pem` が `privkey.pem` と同じ ACL であることをテストで確認する
- [x] 7.4 モックした ACM の CLI 結合テストで、更新時の旧世代の保存、初回は作らないこと、バックアップ失敗時に既存ファイルが変わらず非ゼロで終了すること、途中失敗後の再実行で旧世代が残ることを確認する
- [x] 7.5 README にバックアップの説明を追加し、既存テストの保存先のファイル数の確認を `backup/` を含む内容に更新する
- [x] 7.6 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo audit`、`openspec validate "export-renewed-acm-certificate" --strict` をすべて実行し、成功することを確認する

## 8. レビュー後の修正

- [x] 8.1 現行 PEM が欠けている場合は既存バックアップを保持したまま保存する。不正なファイル種別などのエラーは引き続き中止扱いとし、モック ACM の CLI テストで確認する。
- [x] 8.2 新しいバックアップの公開後に退避分を削除できなければ警告を出し、現行の保存を続ける。退避分を次の更新時に片付けることをテストし、両方の例外を README に記載する。

## Workflow follow-up

- プロジェクトのレビュー要件を満たしてから、変更をアーカイブする。
- アーカイブ結果を検証する。
- Apache/nginx の再起動は、別の変更として扱う。
