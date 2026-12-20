//! Where messages are sent and as whom, read from the environment.

use crate::config::ConfigError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushConfig {
    /// The Firebase project's id.
    pub project: String,
    /// The workload identity provider, as
    /// `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub audience: String,
    /// The email of the service account messages are sent as.
    pub service_account: String,
    /// The AWS region the function runs in, whose STS the signed request is
    /// for.
    pub region: String,
    /// The origins of the services, with no trailing slash. Google calls the
    /// AWS one; the function only signs for it.
    pub aws_sts: String,
    pub google_sts: String,
    pub iam_credentials: String,
    pub fcm: String,
}

impl PushConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the settings through `lookup`, which returns a variable's value.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let set = |name: &str| lookup(name).filter(|value| !value.is_empty());
        let required =
            |name: &str| set(name).ok_or_else(|| ConfigError(format!("{name} is not set")));
        let origin = |name: &str, default: &str| {
            set(name)
                .unwrap_or_else(|| default.to_owned())
                .trim_end_matches('/')
                .to_owned()
        };
        let region = required("AWS_REGION")?;
        Ok(Self {
            project: required("CHORD_PUSH_PROJECT")?,
            audience: required("CHORD_PUSH_AUDIENCE")?,
            service_account: required("CHORD_PUSH_SERVICE_ACCOUNT")?,
            aws_sts: origin(
                "CHORD_PUSH_AWS_STS_URL",
                &format!("https://sts.{region}.amazonaws.com"),
            ),
            google_sts: origin("CHORD_PUSH_GOOGLE_STS_URL", "https://sts.googleapis.com"),
            iam_credentials: origin(
                "CHORD_PUSH_IAM_CREDENTIALS_URL",
                "https://iamcredentials.googleapis.com",
            ),
            fcm: origin("CHORD_PUSH_FCM_URL", "https://fcm.googleapis.com"),
            region,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: [(&str, &str); 4] = [
        ("AWS_REGION", "eu-north-1"),
        ("CHORD_PUSH_PROJECT", "project"),
        ("CHORD_PUSH_AUDIENCE", "//iam.googleapis.com/provider"),
        ("CHORD_PUSH_SERVICE_ACCOUNT", "sender@example.com"),
    ];

    fn config(vars: &[(&str, &str)]) -> Result<PushConfig, ConfigError> {
        PushConfig::from_lookup(|name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn the_endpoints_default_to_the_services() {
        let config = config(&REQUIRED).unwrap();
        assert_eq!(config.aws_sts, "https://sts.eu-north-1.amazonaws.com");
        assert_eq!(config.google_sts, "https://sts.googleapis.com");
        assert_eq!(
            config.iam_credentials,
            "https://iamcredentials.googleapis.com"
        );
        assert_eq!(config.fcm, "https://fcm.googleapis.com");
    }

    #[test]
    fn a_missing_setting_is_an_error() {
        for (missing, _) in REQUIRED {
            let vars: Vec<_> = REQUIRED
                .into_iter()
                .filter(|(name, _)| *name != missing)
                .collect();
            assert!(config(&vars).is_err(), "{missing}");
        }
    }
}
