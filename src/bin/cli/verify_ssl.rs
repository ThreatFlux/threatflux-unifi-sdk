//! The value of `--verify-ssl` and `UNIFI_VERIFY_SSL`.

use std::ffi::OsStr;

use clap::builder::{FalseyValueParser, PossibleValue, TypedValueParser};
use clap::{Arg, Command, Error};

/// Whether to verify certificates. A blank value is none, as if it was unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifySsl(pub Option<bool>);

/// Parses like [`FalseyValueParser`], except that a blank value isn't `false`:
/// an empty variable must not turn verification off.
#[derive(Debug, Clone)]
pub struct VerifySslParser;

impl TypedValueParser for VerifySslParser {
    type Value = VerifySsl;

    fn parse_ref(
        &self,
        command: &Command,
        arg: Option<&Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, Error> {
        if value.to_str().is_some_and(|value| value.trim().is_empty()) {
            return Ok(VerifySsl(None));
        }
        let verify = FalseyValueParser::new().parse_ref(command, arg, value)?;
        Ok(VerifySsl(Some(verify)))
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(["true", "false"].map(PossibleValue::new).into_iter()))
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, FromArgMatches};

    use threatflux_unifi_sdk::UnifiConfig;

    use super::super::Cli;

    const HOST: &[&str] = &["--host", "192.0.2.1"];
    const API_KEY: &[&str] = &["--api-key", "key"];
    const PASSWORD: &[&str] = &["--username", "user", "--password", "pass"];

    /// The config that these arguments give, without the caller's environment.
    fn config(args: &[&[&str]]) -> anyhow::Result<UnifiConfig> {
        let args = [&["unifi-cli"], args.concat().as_slice(), &["status"]].concat();
        let command = Cli::command().mut_args(|arg| arg.env(None::<&str>));
        Cli::from_arg_matches(&command.get_matches_from(args))?.connection.to_config()
    }

    #[test]
    fn a_blank_value_keeps_the_default() {
        for (login, default) in [(API_KEY, true), (PASSWORD, false)] {
            let verifies = |value: &[&str]| config(&[HOST, login, value]).unwrap().verify_ssl;
            assert_eq!(verifies(&[]), default);
            assert_eq!(verifies(&["--verify-ssl="]), default);
            assert_eq!(verifies(&["--verify-ssl= "]), default);
            assert!(verifies(&["--verify-ssl"]));
            assert!(verifies(&["--verify-ssl=true"]));
            assert!(!verifies(&["--verify-ssl=false"]));
            assert!(!verifies(&["--verify-ssl=0"]));
        }
    }

    #[test]
    fn an_empty_setting_counts_as_unset() {
        assert_eq!(config(&[HOST, API_KEY, &["--site", ""]]).unwrap().site, "default");
        assert_eq!(config(&[HOST, API_KEY, &["--site", "lab"]]).unwrap().site, "lab");
        let error = |args: &[&[&str]]| config(args).unwrap_err().to_string();
        assert!(error(&[&["--host", ""], API_KEY]).contains("--host is required"));
        let no_password = &["--username", "user", "--password", ""];
        assert!(error(&[HOST, no_password]).contains("--password is required"));
    }
}
