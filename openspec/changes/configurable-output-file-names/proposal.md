# Proposal

## Why

保存するファイル名が `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` に固定されている。Apache や nginx の既存設定が別の名前 (例: `server.crt`、`server.key`) を参照している環境では、設定を書き換えるかシンボリックリンクを用意する必要があり、導入の障害になっている。

## What Changes

- 4つの出力ファイル名を、設定ファイルの `[file_names]` テーブルで変更できるようにする。環境変数では指定できない。
- 省略した項目は現行名を使う。
- 設定読み込み時にファイル名を検証する。区切り文字、`..`、空文字、予約名、重複、一時ファイル名との衝突を拒否し、保存先や AWS に触れる前に失敗させる。
- `backup/` でも同じ名前を使う。
- 設定された名前のファイルが1つでもなければ、証明書のシリアル番号が同じでも、次回の実行で4ファイルを保存する。現在の設定で使う名前のファイルは置き換え、使わなくなった旧名のファイルは削除も移行もしない。
- 保存が途中で失敗した場合は、一部のファイルが既に置き換わっていても、次回の実行でやり直す。

## Capabilities

### New Capabilities

なし

### Modified Capabilities

- `acm-certificate-export`: 出力ファイル名を設定ファイルで変更可能にする。更新の検知、保存、バックアップ、秘密鍵の保護、秘密情報の非出力、設定の読み込みの各要件が、固定名ではなく設定した名前を指すようにする。

## Impact

- 破壊的変更: なし。`certpull-core` の既存の公開 API は維持し、`StorageOperations` に追加するメソッドにはデフォルト実装を用意する。CLI 引数と DB スキーマは変更しない。新しい `[file_names]` は任意で、未指定時は従来の出力名を使う。
- `crates/certpull-core/src/storage.rs` の `FileKind` と、`crates/certpull/src/store*` のファイル名定数・バックアップ・復旧処理。
- 設定の読み込みと検証 (`crates/certpull` の config)。
- `README.md`、`examples/certpull.toml`、`examples/windows/certpull.toml`。
- 結合テスト (`crates/certpull/tests/cli.rs`) に、名前を変えた保存、バックアップ、検証エラーのテストを追加する。
- 旧名の秘密鍵ファイルが保存先に残る。利用者が手で削除する必要がある。
