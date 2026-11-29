use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Structured provisioning failure codes returned by `/api/v1/status` (`last_error.code`)
/// and mapped to user-friendly guidance in the captive portal UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProvisioningErrorCode {
    AuthFailed,
    SsidNotFound,
    DhcpTimeout,
    ConnectivityFailed,
    AssocTimeout,
    UnsupportedSecurity,
    ConnectTimeout,
    InternalError,
}

impl ProvisioningErrorCode {
    pub fn default_message(self) -> &'static str {
        match self {
            Self::AuthFailed => {
                "Authentication failed — please check your Wi-Fi password and try again."
            }
            Self::SsidNotFound => {
                "Network not found in range — make sure your router is powered on and nearby."
            }
            Self::DhcpTimeout => {
                "Associated with the network, but failed to obtain an IP address via DHCP."
            }
            Self::ConnectivityFailed => {
                "Connected to Wi-Fi, but the connectivity validation check failed."
            }
            Self::AssocTimeout => {
                "Timed out associating with the access point — signal may be too weak."
            }
            Self::UnsupportedSecurity => "This security mode is not supported during quick setup.",
            Self::ConnectTimeout => "Timed out waiting for the Wi-Fi connection to become active.",
            Self::InternalError => {
                "A temporary Wi-Fi adapter or NetworkManager error occurred. Please retry."
            }
        }
    }
}

/// Top-level error type for the CandyBar Wi-Fi provisioning service.
#[derive(Debug, Error)]
pub enum CandyBarError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("validation error ({code}): {message}")]
    Validation {
        code: &'static str,
        message: String,
        field: Option<&'static str>,
    },

    #[error("network manager D-Bus error: {0}")]
    NetworkManager(String),

    #[error("no Wi-Fi device available: {0}")]
    NoWifiDevice(String),

    #[error("dnsmasq error: {0}")]
    Dnsmasq(String),

    #[error("firewall error: {0}")]
    Firewall(String),

    #[error("hostname/mDNS error: {0}")]
    Hostname(String),

    #[error("provisioning failed ({code:?}): {message}")]
    ProvisioningFailed {
        code: ProvisioningErrorCode,
        message: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl CandyBarError {
    pub fn validation(
        code: &'static str,
        message: impl Into<String>,
        field: Option<&'static str>,
    ) -> Self {
        Self::Validation {
            code,
            message: message.into(),
            field,
        }
    }
}

/// Map NetworkManager `NMDeviceStateReason` numeric codes to structured provisioning errors.
/// Reference: https://networkmanager.dev/docs/api/latest/nm-dbus-types.html#NMDeviceStateReason
pub fn map_nm_reason(reason: u32) -> (ProvisioningErrorCode, String) {
    match reason {
        // NM_DEVICE_STATE_REASON_NO_SECRETS (7)
        // NM_DEVICE_STATE_REASON_SUPPLICANT_DISCONNECT (8)
        // NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED (9)
        7..=9 => (
            ProvisioningErrorCode::AuthFailed,
            ProvisioningErrorCode::AuthFailed
                .default_message()
                .to_string(),
        ),
        // NM_DEVICE_STATE_REASON_SUPPLICANT_TIMEOUT (11)
        11 => (
            ProvisioningErrorCode::AssocTimeout,
            ProvisioningErrorCode::AssocTimeout
                .default_message()
                .to_string(),
        ),
        // NM_DEVICE_STATE_REASON_SSID_NOT_FOUND (53)
        53 => (
            ProvisioningErrorCode::SsidNotFound,
            ProvisioningErrorCode::SsidNotFound
                .default_message()
                .to_string(),
        ),
        // IP_CONFIG_UNAVAILABLE (5), IP_CONFIG_EXPIRED (6), DHCP_START_FAILED (15),
        // DHCP_ERROR (16), DHCP_FAILED (17)
        5 | 6 | 15 | 16 | 17 => (
            ProvisioningErrorCode::DhcpTimeout,
            ProvisioningErrorCode::DhcpTimeout
                .default_message()
                .to_string(),
        ),
        // SUPPLICANT_FAILED (10), CONFIG_FAILED (4), etc.
        _ => (
            ProvisioningErrorCode::InternalError,
            format!(
                "{} (NM reason code {reason})",
                ProvisioningErrorCode::InternalError.default_message()
            ),
        ),
    }
}

/// Strip ANSI escape sequences and ASCII/Unicode control characters from untrusted
/// strings (such as scanned SSIDs) before writing them to logs.
pub fn sanitize_for_log(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip ANSI CSI sequence ESC [ ... final_byte
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_nm_reason_codes() {
        assert_eq!(map_nm_reason(7).0, ProvisioningErrorCode::AuthFailed);
        assert_eq!(map_nm_reason(8).0, ProvisioningErrorCode::AuthFailed);
        assert_eq!(map_nm_reason(53).0, ProvisioningErrorCode::SsidNotFound);
        assert_eq!(map_nm_reason(16).0, ProvisioningErrorCode::DhcpTimeout);
        assert_eq!(map_nm_reason(11).0, ProvisioningErrorCode::AssocTimeout);
        assert_eq!(map_nm_reason(999).0, ProvisioningErrorCode::InternalError);
    }

    #[test]
    fn strips_ansi_and_newlines_from_logs() {
        let dirty = "Evil\x1b[31mRed\x1b[0m\r\nInjected\x00SSID";
        assert_eq!(sanitize_for_log(dirty), "EvilRedInjectedSSID");
    }
}
