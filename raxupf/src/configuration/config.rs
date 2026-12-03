use std::path::PathBuf;

use config::builder::DefaultState;
use serde_aux::field_attributes::deserialize_number_from_string;

use crate::configuration::environment::Environment;

#[derive(serde::Deserialize)]
pub struct Configuration {
    pub pfcp: PfcpConfiguration,
    pub gtpu: GtpuConfiguration,
    pub api: ApiConfiguration,
    pub logger: LoggerConfiguration,
}

#[derive(serde::Deserialize)]
pub struct PfcpConfiguration {
    pub node_id: String,
    pub local_addr: String,
    #[serde(deserialize_with = "deserialize_number_from_string")]
    pub local_port: u16,
}

#[derive(serde::Deserialize)]
pub struct GtpuConfiguration {
    pub mode: String,
    pub iface: String,
    pub ipv4_addr: String,
    pub ipv6_addr: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct ApiConfiguration {
    pub addr: String,
    #[serde(deserialize_with = "deserialize_number_from_string")]
    pub port: u16,
    pub prefix: String,
}

#[derive(serde::Deserialize)]
pub struct LoggerConfiguration {
    pub name: String,
    pub level: String,
}

fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("APP_CONFIG_DIR") {
        return PathBuf::from(dir);
    }

    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate directory has a parent")
        .join("config")
}

pub fn get_configuration() -> Result<Configuration, config::ConfigError> {
    let config_directory = config_dir();

    let builder = config::ConfigBuilder::<DefaultState>::default()
        .add_source(config::File::from(config_directory.join("base")).required(true));

    let environment: Environment = std::env::var("APP_ENV")
        .unwrap_or_else(|_| "local".into())
        .try_into()
        .expect("Failed to read APP_ENV");

    let config = builder
        .add_source(config::File::from(config_directory.join(environment.as_str())).required(true))
        .add_source(config::Environment::with_prefix("app").separator("__"))
        .build()?;

    config.try_deserialize::<Configuration>()
}
