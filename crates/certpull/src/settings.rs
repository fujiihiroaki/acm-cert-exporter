use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};
use config::{Config, Environment, File, FileFormat};
use serde::Deserialize;

pub(crate) struct Settings {
    pub(crate) region: String,
    pub(crate) certificate_arn: String,
    pub(crate) output_dir: PathBuf,
    #[cfg(windows)]
    pub(crate) server_account: Option<String>,
}

#[derive(Deserialize)]
struct RawSettings {
    region: Option<String>,
    certificate_arn: Option<String>,
    output_dir: Option<String>,
    #[cfg(windows)]
    server_account: Option<String>,
}

fn environment() -> Environment {
    Environment::with_prefix("CERTPULL")
        .prefix_separator("_")
        .separator("__")
}

pub(crate) fn load(path: &Path) -> Result<Settings> {
    load_with_environment(path, environment())
}

fn load_with_environment(path: &Path, env: Environment) -> Result<Settings> {
    let raw: RawSettings = Config::builder()
        .add_source(File::from(path).format(FileFormat::Toml))
        .add_source(env)
        .build()
        // TOML のパーサーは設定値を含むソース行をエラーに保持することがある。
        .map_err(|_| {
            anyhow!("設定ファイルを読み込めません。ファイルのパスと TOML の構文を確認してください")
        })?
        .try_deserialize()
        .map_err(|_| anyhow!("設定項目には文字列を指定してください"))?;
    fn trimmed(value: &Option<String>) -> Option<&str> {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }
    match (
        trimmed(&raw.region),
        trimmed(&raw.certificate_arn),
        trimmed(&raw.output_dir),
    ) {
        (Some(region), Some(certificate_arn), Some(output_dir)) => Ok(Settings {
            region: region.into(),
            certificate_arn: certificate_arn.into(),
            output_dir: PathBuf::from(output_dir),
            #[cfg(windows)]
            server_account: trimmed(&raw.server_account).map(str::to_owned),
        }),
        (region, certificate_arn, output_dir) => {
            let missing: Vec<_> = [
                ("region", region),
                ("certificate_arn", certificate_arn),
                ("output_dir", output_dir),
            ]
            .into_iter()
            .filter_map(|(name, value)| value.is_none().then_some(name))
            .collect();
            bail!("必須の設定項目がありません: {}", missing.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_toml(toml: &str, vars: &[(&str, &str)]) -> Result<Settings> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("certpull.toml");
        std::fs::write(&path, toml).unwrap();
        let vars = vars
            .iter()
            .map(|&(key, val)| (key.into(), val.into()))
            .collect();
        load_with_environment(&path, environment().source(Some(vars)))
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
}
