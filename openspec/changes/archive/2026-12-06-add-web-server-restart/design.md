# Design

## Context

- 保存処理は `certpull-core::run` が `CertificateSource` と `CertificateStore` を使って進める。シリアル番号が同じ実行は何も行わない、という現在の性質は変えない。
- 設定は `config` crate で読み、環境変数は `CERTPULL_` 接頭辞、階層の区切りは `__` である (`settings.rs`)。`web_server.kind` は `CERTPULL_WEB_SERVER__KIND` になる。
- `main.rs` は current-thread の tokio ランタイムで `run` を 1 回呼ぶ。ファイル操作は `spawn_blocking` に移している。
- 配置先 OS はビルドターゲットで決まる。実行時の OS 判定はせず、`#[cfg(unix)]` と `#[cfg(windows)]` で切り替える。
- Linux の nginx と Apache は systemd のサービスとして動く前提とする。Windows ではどちらも Windows サービスとして登録されている前提とする。Windows のサービスには、標準の reload の仕組みがない。

## Goals / Non-Goals

**Goals:**
- 再起動の判断を `certpull-core` に置き、OS とコマンドの実装は `certpull` に置く。実サービスを操作せずにテストできる形にする。
- 再起動に失敗しても保存済みの証明書を失わず、失敗を非ゼロの終了コードで確実に知らせる。
- 設定の誤りは、ACM の呼び出しとファイルの書き込みの前に検出する。

**Non-Goals:**
- 再起動に失敗した後の自動の再試行。再起動の未完了を保存先に記録することもしない。
- 再起動の失敗時に、バックアップから証明書を自動で戻すこと。
- 複数サービスの同時操作、サービスの稼働状態の監視、再起動後の接続確認。
- sudo や polkit の設定。権限の付与は運用側の責任とし、README に必要な権限を書く。

## Decisions

### 再起動の手順を `run` に組み込む
```rust
// certpull-core
pub trait ServiceRestarter: Send + Sync {
    fn verify_config(&self) -> impl Future<Output = Result<(), ExportError>> + Send;
    fn apply(&self) -> impl Future<Output = Result<(), ExportError>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome { Unchanged, Exported }

pub async fn run(
    source: &impl CertificateSource,
    store: &impl CertificateStore,
    restarter: &impl ServiceRestarter,
) -> Result<Outcome, ExportError>;
```
`CertificateStore` は変更しない。手順は次のとおり。
1. `describe` → 状態とエクスポート可否の確認 (現行どおり)。
2. シリアル番号が同じ場合は、エクスポートも再起動もせず `Outcome::Unchanged` で終了する。前回の再起動が失敗していても同じである。
3. エクスポートして `write_all` で保存する。
4. `verify_config` → `apply` の順に呼ぶ。再起動が未設定なら実装側で何もしない。成功すれば `Outcome::Exported` を返し、どちらかが失敗したら保存済みのファイルに触れずにエラーを返す。

- 代替案 1: `run` は変更せず、`main` で `Outcome::Exported` を見て再起動する。再起動の前提 (保存が成功したこと) の判断が `main` に分散し、モックで手順を検証しにくくなるため採用しない。
- 代替案 2: 再起動に失敗した場合の再試行のため、保存先に未完了の印を残す。状態ファイルの保存・削除の順序と失敗時の整合を考える必要が生じる。運用者が失敗を検知して手動で再起動する方針とし、採用しない。
- 代替案 3: 再起動に失敗したら `cert.pem` を削除して、次回に必ず更新ありにする。サーバーが証明書を読めなくなる危険と、エクスポートの重複があるため採用しない。

### エラー型
```rust
// ExportError に追加 (thiserror)
#[error("Web サーバーの設定検証に失敗しました: {service}: {detail}")]
ConfigTest { service: String, detail: CommandFailure },
#[error("Web サーバーの {action} に失敗しました: {service}: {detail}")]
Restart { service: String, action: RestartAction, detail: CommandFailure },

pub enum RestartAction { Reload, Restart }
pub enum CommandFailure {
    Spawn(io::Error),
    Wait(io::Error),
    Exited(Option<i32>),
    TimedOut,
    Service { operation: &'static str, code: i32 },
    ServiceSpecific { code: u32 },
}
```
`Debug` は既存と同じく `Display` に委譲し、原因の任意の文字列を出さない。子プロセスの出力は取り込まず、サービス名、操作、終了コードや固定の失敗理由だけをログに出す。

### 設定
```toml
[web_server]
kind = "nginx"        # "apache" | "nginx"
service = "nginx"     # systemd のユニット名、または Windows のサービス名
action = "reload"     # 任意。Linux 既定は reload、Windows 既定は restart
binary = '/usr/sbin/nginx'  # Linux では任意。設定検証に使う実行ファイル
```
- `settings.rs` で `Option<RawWebServer>` として読み、部分指定は不足項目を列挙して失敗させる (必須項目の扱いは既存の `region` などと同じ)。
- `service` は `^[A-Za-z0-9_.@:-]+$` に一致し、`-` で始まらない場合だけ受け付ける。シェルを介さないため引用符の問題はないが、`systemctl` へのオプション注入と、不正なユニット名を防ぐ。
- Windows で `action = "reload"` を指定した場合は設定エラーとする。
- `binary` を省略した場合、Linux は `nginx` または `apachectl` を `PATH` から探す。Windows は `.exe` ファイルへの絶対パスを必須とし、`PATH` や実行時の作業ディレクトリでは探さない。nginx の作業ディレクトリには実行ファイルの親ディレクトリを設定する。
- 代替案: 検証と再起動のコマンド全体を設定文字列にする。柔軟だが、設定ファイルの書き換えで任意のコマンドを実行できるため採用しない。

### Linux の実装
`tokio::process::Command` を使い、シェルを介さずに引数を配列で渡す。
- 検証: nginx は `nginx -t`、Apache は `apachectl configtest`。
- 操作: `systemctl reload -- <service>` または `systemctl restart -- <service>`。CLI テストでは `PATH` 上の代替 `systemctl` を使い、引数と設定検証後の呼び出しを確認する。
- コマンドは専用のプロセスグループで起動する。`tokio::time::timeout` (検証 30 秒、操作 120 秒) を過ぎたら、`rustix` でグループに `SIGKILL` を送り、直接の子プロセスを回収する。`await` が取り消された場合、`kill_on_drop(true)` は直接の子プロセスに働く。
- 標準入力・標準出力・標準エラーは `Stdio::null()` にする。

### Windows の実装
`windows` crate の `Win32_System_Services` を使い、ブロッキング呼び出しを `spawn_blocking` に移す。
- 検証: Linux と同じく子プロセスで `nginx.exe -t` または `httpd.exe -t` を実行する (`binary` を使用)。
- 操作: `OpenSCManagerW` → `OpenServiceW` (`SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS`) → `ControlService(SERVICE_CONTROL_STOP)` → `QueryServiceStatusEx` を 250 ミリ秒間隔でポーリングして `SERVICE_STOPPED` を待つ → `StartServiceW` → `SERVICE_RUNNING` を待つ。全体で 120 秒を超えたら失敗とする。すでに停止している場合は、停止の手順を飛ばして起動する。
- 同じ実行が停止要求を送った場合のみ、120 秒を超えても最大 30 秒は起動に向けた処理を続ける。停止要求を出す前に通常の期限を確認し、復旧の猶予中に新たな停止要求は出さない。猶予中に `SERVICE_RUNNING` を確認できた場合も、実行結果はタイムアウトとする。
- `unsafe`: FFI の呼び出しに必要で、利用者が承認済みである (AGENTS.md の「承認なしに unsafe を導入しない」を満たす)。この変更での承認範囲は `crates/certpull/src/restart/windows.rs` の SCM 呼び出しに限り、ハンドルは `Drop` を持つ RAII の型で閉じる。各 `unsafe` ブロックの直前に、成り立つ前提を `// SAFETY:` コメントで書く。この変更では、ほかのモジュールに `unsafe` を追加しない。
- 代替案: `sc.exe` を子プロセスで呼ぶ。`unsafe` は不要だが、停止の完了待ちの精度が低く、出力の言語依存もあるため採用しない。

### Cargo.toml の変更
```toml
# crates/certpull/Cargo.toml
tokio = { workspace = true, features = ["rt", "process", "time"] }

[target.'cfg(unix)'.dependencies]
rustix = { version = "1", features = ["process"] }

[target.'cfg(windows)'.dependencies]
windows = { version = "0.62", features = [
    "Win32_Security_Authorization",
    "Win32_Storage_FileSystem",
    "Win32_System_Services",
    "Win32_System_Threading",
] }
```
独自の feature flag は追加しない。`certpull-core` の依存は変えない。

### 並行性と Send/Sync
設定検証とサービス操作は順番に行う。`ServiceRestarter` の実装は `Send + Sync` で、各 `Future` は `Send` とする。実装は設定を所有し、コマンドの組み立てには設定を借用する。サービス名は、エラーに含めるときと、Windows で `spawn_blocking` に渡すときに複製する。同期ミューテックスは使わない。

## Risks / Trade-offs

- [再起動に失敗しても、次回の実行は「変更なし」で終了コード 0 になり、サーバーが古い証明書を提供し続ける] → 失敗した実行が非ゼロで終了し、ログに残る。スケジューラの失敗通知や監視で検知し、通常は PEM を残したまま原因を直して手動で復旧する。README には、やむを得ず再取得する場合に、メンテナンス中に定期実行を止め、現行の一式を保護された場所に控えたうえで `cert.pem` を保存先の外に退避し、再実行する手順も書く。成功するまで `cert.pem` はなくなり、`ExportCertificate` の呼び出しも増える。
- [reload や再起動に成功しても、新しい証明書がサーバーに反映されない (対象の virtual host が別のパスを読んでいる等)] → ツールは証明書のパスを検査しない。README に、サーバーの設定が `output_dir` のファイルを指す必要があると書く。
- [証明書は保存済みなのに、設定検証が証明書以外の理由で失敗する] → 非ゼロの終了コードとログで運用者に知らせる。保存済みの証明書は戻さず、必要な場合は `backup/` から手動で戻す。
- [実行アカウントに `systemctl` や SCM の権限がない] → 設定検証や操作が失敗して、非ゼロで終了する。README に、必要な権限 (Linux は root または polkit / sudoers、Windows はサービスの開始・停止権限) を書く。
- [設定検証の出力に機微な情報が含まれる] → 出力はログに転送しない。詳細が必要な場合は、運用者が管理下の端末で検証コマンドを実行する。
- [reload では、鍵ペアが変わった場合に接続中の通信が古い証明書のままになる] → 新しい接続から新しい証明書が使われる。完全な切り替えが必要な運用では `action = "restart"` を指定する。
- [期限を超えたサービス操作が OS 側で継続する] → 期限を過ぎた操作は失敗として扱う。Windows で停止要求を出した場合は、起動のために最大 30 秒まで処理を延長する。それでも停止したままになる場合があり、SCM に渡した操作も取り消せないため、手動復旧前にサービスの状態を確認する。
- [`unsafe` の誤用 (Windows の SCM)] → 1 つのモジュールに閉じ込め、RAII でハンドルを閉じ、`// SAFETY:` コメントを付ける。Windows 上でモックを使って停止・起動の順序と異常時の分岐を確認する。

## Migration Plan

- 既定は無効で、`web_server` を追加するまで動作は変わらない。ロールバックは設定から `web_server` を削除するだけでよい。
- `certpull-core` の `run` のシグネチャが変わるが、利用者は `certpull` だけで、同じ変更の中で更新する。
- 導入の順序: 手動で `nginx -t` と `systemctl reload` を実行できる権限を確認し、`web_server` を設定して 1 回手動で実行し、最後にスケジューラへ登録する。

## Open Questions

- 失敗の種類 (保存の失敗、検証の失敗、再起動の失敗) ごとに終了コードを分けるか。現在の仕様は「非ゼロ」だけを要求しているため、後から追加できる。
