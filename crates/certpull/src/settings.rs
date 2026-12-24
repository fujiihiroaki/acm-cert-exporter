use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use certpull_core::{FileKind, FileNames, RestartAction};
use config::{File, FileFormat, Map, Source, Value, ValueKind};
use tracing::level_filters::LevelFilter;

pub(crate) struct Settings {
    pub(crate) region: String,
    pub(crate) certificate_arn: String,
    pub(crate) output_dir: PathBuf,
    pub(crate) file_names: FileNames,
    pub(crate) web_server: Option<WebServerSettings>,
    pub(crate) log_file: Option<PathBuf>,
    pub(crate) log_level: LevelFilter,
    #[cfg(windows)]
    pub(crate) server_account: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerKind {
    Apache,
    Nginx,
}

#[derive(Debug)]
pub(crate) struct WebServerSettings {
    pub(crate) kind: ServerKind,
    pub(crate) service: String,
    pub(crate) action: RestartAction,
    pub(crate) binary: PathBuf,
}

struct RawWebServer {
    kind: Option<String>,
    service: Option<String>,
    action: Option<String>,
    binary: Option<String>,
}

fn trimmed(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

const LOG_LEVEL_ERROR: &str =
    "log_level には error, warn, info, debug, trace のいずれかを指定してください";

fn log_level(value: Option<&str>) -> Result<LevelFilter> {
    let Some(value) = value else {
        return Ok(LevelFilter::INFO);
    };
    [
        ("error", LevelFilter::ERROR),
        ("warn", LevelFilter::WARN),
        ("info", LevelFilter::INFO),
        ("debug", LevelFilter::DEBUG),
        ("trace", LevelFilter::TRACE),
    ]
    .into_iter()
    .find_map(|(name, level)| value.trim().eq_ignore_ascii_case(name).then_some(level))
    .ok_or_else(|| anyhow!(LOG_LEVEL_ERROR))
}

impl RawWebServer {
    fn validate(self) -> Result<WebServerSettings> {
        let kind = trimmed(&self.kind);
        let service = trimmed(&self.service);
        let binary = trimmed(&self.binary);
        let mut missing = Vec::new();
        if kind.is_none() {
            missing.push("web_server.kind");
        }
        if service.is_none() {
            missing.push("web_server.service");
        }
        #[cfg(windows)]
        if binary.is_none() {
            missing.push("web_server.binary");
        }
        if !missing.is_empty() {
            bail!("必須の設定項目がありません: {}", missing.join(", "));
        }
        let kind = match kind {
            Some("apache") => ServerKind::Apache,
            Some("nginx") => ServerKind::Nginx,
            _ => bail!("web_server.kind は apache または nginx を指定してください"),
        };
        let service = service
            .filter(|name| {
                !name.starts_with('-')
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.@:-".contains(&c))
            })
            .ok_or_else(|| anyhow!("web_server.service に無効なサービス名が指定されました"))?;
        let action = match self.action.as_deref().map(str::trim) {
            #[cfg(unix)]
            None | Some("reload") => RestartAction::Reload,
            #[cfg(windows)]
            Some("reload") => bail!("Windows では web_server.action に reload を指定できません"),
            #[cfg(windows)]
            None => RestartAction::Restart,
            Some("restart") => RestartAction::Restart,
            _ => bail!("web_server.action に無効な操作が指定されました"),
        };
        #[cfg(unix)]
        let binary = match (binary, self.binary.is_some(), kind) {
            (Some(path), _, _) => PathBuf::from(path),
            (None, true, _) => bail!("web_server.binary に空のパスは指定できません"),
            (None, false, ServerKind::Apache) => PathBuf::from("apachectl"),
            (None, false, ServerKind::Nginx) => PathBuf::from("nginx"),
        };
        #[cfg(windows)]
        let binary = {
            let path = binary
                .map(Path::new)
                .filter(|path| {
                    path.is_absolute()
                        && path
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                })
                .ok_or_else(|| {
                    anyhow!("web_server.binary に .exe ファイルへの絶対パスを指定してください")
                })?;
            path.to_path_buf()
        };
        if binary.as_os_str().as_encoded_bytes().contains(&0) {
            bail!("web_server.binary に無効なパスが指定されました");
        }
        Ok(WebServerSettings {
            kind,
            service: service.into(),
            action,
            binary,
        })
    }
}

fn collect_environment(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Result<Table> {
    let mut env = Table::new();
    for (name, value) in vars {
        let Some(name) = name.to_str() else {
            continue;
        };
        let lower = name.to_lowercase();
        let Some(key) = lower.strip_prefix("certpull_") else {
            continue;
        };
        let key = key.replace("__", ".");
        if key == "file_names" || key.starts_with("file_names.") || key.starts_with("file_names_") {
            continue;
        }
        let value = value
            .into_string()
            .map_err(|_| anyhow!("環境変数は Unicode で指定してください: {name:?}"))?;
        env.insert(key, Value::new(None, value));
    }
    Ok(env)
}

pub(crate) fn load(path: &Path) -> Result<Settings> {
    load_with_environment(path, std::env::vars_os())
}

fn load_with_environment(
    path: &Path,
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<Settings> {
    let bytes = fs::read(path).map_err(|error| {
        anyhow!(
            "設定ファイルを読み込めません: {:?}: {error}",
            path.as_os_str()
        )
    })?;
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let toml = std::str::from_utf8(bytes)
        .map_err(|_| anyhow!("設定ファイルを読み込めません。UTF-8 で保存してください"))?;
    let mut file = File::from_str(toml, FileFormat::Toml)
        .collect()
        // TOML のパーサーは設定値を含むソース行をエラーに保持することがある。
        .map_err(|_| anyhow!("設定ファイルを読み込めません。TOML の構文を確認してください"))?;
    let mut env = collect_environment(vars)?;
    let mut take = |key| {
        let value = file.remove(key);
        setting_string(env.remove(key).or(value), key)
    };
    let region = take("region")?;
    let certificate_arn = take("certificate_arn")?;
    let output_dir = take("output_dir")?;
    let log_file = take("log_file")?;
    let level = take("log_level").map_err(|_| anyhow!(LOG_LEVEL_ERROR))?;
    #[cfg(windows)]
    let server_account = take("server_account")?;
    #[cfg(not(windows))]
    {
        file.remove("server_account");
        env.remove("server_account");
    }
    let (region, certificate_arn, output_dir) = (
        trimmed(&region),
        trimmed(&certificate_arn),
        trimmed(&output_dir),
    );
    let (Some(region), Some(certificate_arn), Some(output_dir)) =
        (region, certificate_arn, output_dir)
    else {
        let missing: Vec<_> = [
            ("region", region),
            ("certificate_arn", certificate_arn),
            ("output_dir", output_dir),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.is_none().then_some(name))
        .collect();
        bail!("必須の設定項目がありません: {}", missing.join(", "));
    };
    let web_server = load_web_server(&mut file, &mut env)?;
    let file_names = load_file_names(&mut file)?;
    reject_unknown_keys(&file, "")?;
    if let Some(key) = env.keys().min() {
        let name = format!("CERTPULL_{}", key.replace('.', "__").to_uppercase());
        bail!("未知の環境変数です: {name:?}");
    }
    Ok(Settings {
        region: region.into(),
        certificate_arn: certificate_arn.into(),
        output_dir: PathBuf::from(output_dir),
        file_names,
        web_server,
        log_file: trimmed(&log_file).map(PathBuf::from),
        log_level: log_level(level.as_deref())?,
        #[cfg(windows)]
        server_account: trimmed(&server_account).map(str::to_owned),
    })
}

type Table = Map<String, Value>;

fn setting_string(value: Option<Value>, name: &str) -> Result<Option<String>> {
    match value.map(|value| value.kind) {
        Some(ValueKind::String(value)) => Ok(Some(value)),
        None => Ok(None),
        _ => bail!("{name} には文字列を指定してください"),
    }
}

fn setting_table(file: &mut Table, name: &str) -> Result<Option<Table>> {
    match file.remove(name).map(|value| value.kind) {
        Some(ValueKind::Table(table)) => Ok(Some(table)),
        None => Ok(None),
        _ => bail!("{name} には TOML テーブルを指定してください"),
    }
}

fn reject_unknown_keys(table: &Table, prefix: &str) -> Result<()> {
    if let Some(key) = table.keys().min() {
        let name = format!("{prefix}{key}");
        bail!("未知の設定項目です: {name:?}");
    }
    Ok(())
}

fn load_web_server(file: &mut Table, env: &mut Table) -> Result<Option<WebServerSettings>> {
    const PREFIX: &str = "web_server.";
    if env.remove("web_server").is_some() {
        bail!("web_server には TOML テーブルを指定してください");
    }
    let table = setting_table(file, "web_server")?;
    let has_env = env.keys().any(|key| key.starts_with(PREFIX));
    if table.is_none() && !has_env {
        return Ok(None);
    }
    let mut table = table.unwrap_or_default();
    let mut take = |key| {
        let name = format!("{PREFIX}{key}");
        let value = table.remove(key);
        setting_string(env.remove(&name).or(value), &name)
    };
    let raw = RawWebServer {
        kind: take("kind")?,
        service: take("service")?,
        action: take("action")?,
        binary: take("binary")?,
    };
    let settings = raw.validate()?;
    reject_unknown_keys(&table, PREFIX)?;
    Ok(Some(settings))
}

fn load_file_names(file: &mut Table) -> Result<FileNames> {
    let Some(mut table) = setting_table(file, "file_names")? else {
        return Ok(FileNames::default());
    };
    let mut take = |kind: FileKind| {
        let setting = kind.setting();
        let key = setting
            .strip_prefix("file_names.")
            .ok_or_else(|| anyhow!("出力ファイル名の設定項目が不正です: {setting}"))?;
        setting_string(table.remove(key), setting)
    };
    let names = FileNames::new(
        take(FileKind::Certificate)?,
        take(FileKind::Chain)?,
        take(FileKind::Fullchain)?,
        take(FileKind::PrivateKey)?,
    )?;
    reject_unknown_keys(&table, "file_names.")?;
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_toml(toml: &str, vars: &[(&str, &str)]) -> Result<Settings> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("certpull.toml");
        std::fs::write(&path, toml).unwrap();
        load_with_environment(
            &path,
            vars.iter().map(|&(key, val)| (key.into(), val.into())),
        )
    }

    #[test]
    fn file_names_use_only_toml_and_keep_omitted_defaults() {
        let base = "region='test'\ncertificate_arn='test'\noutput_dir='test'";
        let env = [
            ("CERTPULL_FILE_NAMES_PRIVKEY", "ignored.key"),
            ("CERTPULL_FILE_NAMES__CERT", "ignored.crt"),
        ];
        let defaults = from_toml(base, &env).unwrap();
        assert_eq!(defaults.file_names, FileNames::default());
        let custom = from_toml(&format!("{base}\n[file_names]\ncert='server.crt'"), &env).unwrap();
        assert_eq!(
            FileKind::Certificate.file_name(&custom.file_names),
            "server.crt"
        );
        assert_eq!(
            FileKind::PrivateKey.file_name(&custom.file_names),
            "privkey.pem"
        );
    }

    #[test]
    fn rejects_non_table_file_names_and_non_string_entries() {
        for value in ["'not-a-table'", "42", "[]"] {
            let error = from_toml(&format!("{BASE}file_names = {value}"), &[])
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                "file_names には TOML テーブルを指定してください"
            );
        }
        for key in ["cert", "chain", "fullchain", "privkey"] {
            for value in ["42", "true", "[]"] {
                let error = from_toml(&format!("{BASE}[file_names]\n{key} = {value}"), &[])
                    .err()
                    .unwrap();
                assert_eq!(
                    error.to_string(),
                    format!("file_names.{key} には文字列を指定してください")
                );
            }
        }
    }

    #[test]
    fn environment_overrides_toml_and_preserves_underscores_in_keys() {
        let settings = from_toml(
            "region = 'toml-region'\ncertificate_arn = 'toml-arn'\noutput_dir = 'toml output'",
            &[
                ("CERTPULL_REGION", " env-region\t"),
                ("CERTPULL_CERTIFICATE_ARN", " env-arn "),
                ("CERTPULL_OUTPUT_DIR", " env output "),
                ("CERTPULL_SERVER_ACCOUNT", " server-user "),
            ],
        )
        .unwrap();
        assert_eq!(settings.region, "env-region");
        assert_eq!(settings.certificate_arn, "env-arn");
        assert_eq!(settings.output_dir, Path::new("env output"));
        #[cfg(windows)]
        assert_eq!(settings.server_account.as_deref(), Some("server-user"));
    }

    #[test]
    fn reports_all_missing_or_blank_required_fields() {
        let error = from_toml(
            "region = ' '\noutput_dir = 'toml output'",
            &[("CERTPULL_OUTPUT_DIR", "")],
        )
        .err()
        .unwrap();
        assert_eq!(
            error.to_string(),
            "必須の設定項目がありません: region, certificate_arn, output_dir"
        );
    }

    #[test]
    fn accepts_required_values_split_between_toml_and_environment() {
        let settings = from_toml(
            "region = 'toml-region'\noutput_dir = 'toml output'",
            &[
                ("CERTPULL_CERTIFICATE_ARN", "env-arn"),
                ("AWS_REGION", "ignored"),
            ],
        )
        .unwrap();
        assert_eq!(settings.region, "toml-region");
        assert_eq!(settings.certificate_arn, "env-arn");
        assert_eq!(settings.output_dir, Path::new("toml output"));
    }

    #[test]
    fn malformed_toml_does_not_expose_source_text() {
        let error = from_toml("region = 'synthetic-secret", &[]).err().unwrap();
        assert!(!format!("{error:?}").contains("synthetic-secret"));
    }

    #[test]
    fn reads_utf8_with_a_bom_from_an_extensionless_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("certpull");
        fs::write(
            &path,
            "\u{feff}region = 'test'\ncertificate_arn = 'test'\noutput_dir = '証明書'",
        )
        .unwrap();
        let settings = load_with_environment(&path, []).unwrap();
        assert_eq!(settings.output_dir, Path::new("証明書"));
    }

    const BASE: &str = "region = 'test-region'\ncertificate_arn = 'test-arn'\noutput_dir = 'out'\n";

    #[test]
    fn reports_missing_certificate_arn_before_unknown_keys() {
        for (toml, vars) in [
            (
                "region = 'test'\noutput_dir = 'out'\ncertificate_arm = 'typo'",
                &[][..],
            ),
            (
                "region = 'test'\noutput_dir = 'out'",
                &[("CERTPULL_CERTIFICATE_ARM", "typo")][..],
            ),
        ] {
            let error = from_toml(toml, vars).err().unwrap();
            assert_eq!(
                error.to_string(),
                "必須の設定項目がありません: certificate_arn"
            );
        }
    }

    #[test]
    fn reports_missing_service_before_unknown_web_server_keys() {
        let base = format!("{BASE}[web_server]\nkind = 'nginx'\nbinary = 'C:\\nginx.exe'\n");
        for (toml, vars) in [
            (format!("{base}servce = 'typo'"), &[][..]),
            (base, &[("CERTPULL_WEB_SERVER__SERVCE", "typo")][..]),
        ] {
            let error = from_toml(&toml, vars).err().unwrap();
            assert_eq!(
                error.to_string(),
                "必須の設定項目がありません: web_server.service"
            );
        }
    }

    #[test]
    fn loads_log_settings_and_applies_environment_overrides() {
        let default = from_toml(BASE, &[]).unwrap();
        assert!(default.log_file.is_none());
        assert_eq!(default.log_level, LevelFilter::INFO);

        let toml = format!("{BASE}log_file = ' logs/run.log '\nlog_level = ' warn '\n");
        let settings = from_toml(&toml, &[]).unwrap();
        assert_eq!(
            settings.log_file.as_deref(),
            Some(Path::new("logs/run.log"))
        );
        assert_eq!(settings.log_level, LevelFilter::WARN);

        let settings = from_toml(
            &toml,
            &[
                ("CERTPULL_LOG_FILE", "env.log"),
                ("CERTPULL_LOG_LEVEL", "DEBUG"),
            ],
        )
        .unwrap();
        assert_eq!(settings.log_file.as_deref(), Some(Path::new("env.log")));
        assert_eq!(settings.log_level, LevelFilter::DEBUG);
        let blank = from_toml(&format!("{BASE}log_file = '  '"), &[]).unwrap();
        assert!(blank.log_file.is_none());
    }

    #[test]
    fn validates_log_levels_without_echoing_invalid_values() {
        for (value, expected) in [
            ("'Error'", LevelFilter::ERROR),
            ("'WARN'", LevelFilter::WARN),
            ("'info'", LevelFilter::INFO),
            ("' Debug '", LevelFilter::DEBUG),
            ("'Trace'", LevelFilter::TRACE),
        ] {
            assert_eq!(
                from_toml(&format!("{BASE}log_level = {value}"), &[])
                    .unwrap()
                    .log_level,
                expected
            );
        }
        for invalid in [
            "''",
            "'  '",
            "'off'",
            "'2'",
            "2",
            "[]",
            "'synthetic-invalid'",
        ] {
            let error = from_toml(&format!("{BASE}log_level = {invalid}"), &[])
                .err()
                .unwrap();
            assert_eq!(error.to_string(), LOG_LEVEL_ERROR, "{invalid}");
        }
    }

    #[test]
    fn both_examples_load_the_documented_file_names_when_enabled() {
        for example in [
            include_str!("../../../examples/certpull.toml"),
            include_str!("../../../examples/windows/certpull.toml"),
        ] {
            assert_eq!(
                from_toml(example, &[]).unwrap().file_names,
                FileNames::default()
            );
            let mut enabled = example.to_owned();
            for prefix in [
                "[file_names]",
                "cert =",
                "chain =",
                "fullchain =",
                "privkey =",
            ] {
                enabled = enabled.replace(&format!("# {prefix}"), prefix);
            }
            let settings = from_toml(&enabled, &[]).unwrap();
            assert_eq!(
                FileKind::ALL.map(|kind| kind.file_name(&settings.file_names)),
                ["ca.crt", "bundle.crt", "server.key", "server.crt"]
            );
        }
    }

    #[test]
    fn shipped_examples_load_with_the_optional_section_disabled_or_enabled() {
        #[cfg(unix)]
        let example = include_str!("../../../examples/certpull.toml");
        #[cfg(windows)]
        let example = include_str!("../../../examples/windows/certpull.toml");

        let settings = from_toml(example, &[]).unwrap();
        assert!(settings.web_server.is_none());
        assert!(settings.log_file.is_none());
        assert_eq!(settings.log_level, LevelFilter::INFO);
        let with_log = example
            .replace("# log_file =", "log_file =")
            .replace("# log_level =", "log_level =");
        let settings = from_toml(&with_log, &[]).unwrap();
        assert!(settings.log_file.unwrap().is_absolute());
        assert_eq!(settings.log_level, LevelFilter::INFO);
        let (base, section) = example.split_once("# [web_server]").unwrap();
        let enabled = section
            .lines()
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            from_toml(&format!("{base}[web_server]{enabled}"), &[])
                .unwrap()
                .web_server
                .is_some()
        );
    }

    #[test]
    fn web_server_is_opt_in_and_uses_platform_defaults() {
        assert!(from_toml(BASE, &[]).unwrap().web_server.is_none());
        let settings = from_toml(
            &format!("{BASE}[web_server]\nkind = 'apache'\nservice = 'Apache2.4'"),
            if cfg!(windows) {
                &[("CERTPULL_WEB_SERVER__BINARY", r"C:\Apache24\bin\httpd.exe")]
            } else {
                &[]
            },
        )
        .unwrap()
        .web_server
        .unwrap();
        assert_eq!(settings.kind, ServerKind::Apache);
        assert_eq!(settings.service, "Apache2.4");
        #[cfg(unix)]
        {
            assert_eq!(settings.action, RestartAction::Reload);
            assert_eq!(settings.binary, Path::new("apachectl"));
        }
        #[cfg(windows)]
        {
            assert_eq!(settings.action, RestartAction::Restart);
            assert_eq!(settings.binary, Path::new(r"C:\Apache24\bin\httpd.exe"));
        }
    }

    #[test]
    fn nested_environment_values_override_toml() {
        #[cfg(windows)]
        let binary = r"\\server\share\test directory\nginx.EXE";
        #[cfg(unix)]
        let binary = "test directory/nginx.exe";
        let settings = from_toml(
            &format!("{BASE}[web_server]\nkind = 'apache'\nservice = 'old'\nbinary = 'old.exe'"),
            &[
                ("CERTPULL_WEB_SERVER__KIND", "nginx"),
                ("CERTPULL_WEB_SERVER__SERVICE", " nginx@test.service "),
                ("CERTPULL_WEB_SERVER__ACTION", "restart"),
                ("CERTPULL_WEB_SERVER__BINARY", binary),
            ],
        )
        .unwrap()
        .web_server
        .unwrap();
        assert_eq!(settings.kind, ServerKind::Nginx);
        assert_eq!(settings.service, "nginx@test.service");
        assert_eq!(settings.action, RestartAction::Restart);
        assert_eq!(settings.binary, Path::new(binary));
        let settings = from_toml(
            BASE,
            &[
                ("CERTPULL_WEB_SERVER__KIND", "nginx"),
                ("CERTPULL_WEB_SERVER__SERVICE", "nginx"),
                ("CERTPULL_WEB_SERVER__BINARY", binary),
            ],
        )
        .unwrap();
        assert!(settings.web_server.is_some());
    }

    #[test]
    fn rejects_incomplete_or_invalid_web_server_settings() {
        for (table, field) in [
            ("service = 'nginx'\nbinary = 'nginx.exe'", "kind"),
            ("kind = 'nginx'\nbinary = 'nginx.exe'", "service"),
            (
                "kind = 'other'\nservice = 'nginx'\nbinary = 'nginx.exe'",
                "kind",
            ),
            (
                "kind = 'nginx'\nservice = '-nginx'\nbinary = 'nginx.exe'",
                "service",
            ),
            (
                "kind = 'nginx'\nservice = 'nginx;other'\nbinary = 'nginx.exe'",
                "service",
            ),
            (
                "kind = 'nginx'\nservice = 'nginx'\naction = 'other'\nbinary = 'nginx.exe'",
                "action",
            ),
        ] {
            let error = from_toml(&format!("{BASE}[web_server]\n{table}"), &[])
                .err()
                .unwrap();
            assert!(error.to_string().contains(&format!("web_server.{field}")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_requires_an_absolute_exe_path_and_rejects_reload() {
        let toml = format!("{BASE}[web_server]\nkind = 'nginx'\nservice = 'nginx'\n");
        for (extra, field) in [
            ("", "binary"),
            (r"binary = 'C:\nginx\nginx.cmd'", "binary"),
            ("binary = 'nginx.exe'", "binary"),
            (r"binary = 'bin\nginx.exe'", "binary"),
            (r"binary = '\nginx.exe'", "binary"),
            (r"binary = 'C:nginx.exe'", "binary"),
            ("binary = 'C:/nginx/nginx.exe'\naction = 'reload'", "action"),
        ] {
            let error = from_toml(&format!("{toml}{extra}"), &[]).err().unwrap();
            assert!(error.to_string().contains(&format!("web_server.{field}")));
        }
    }
}
