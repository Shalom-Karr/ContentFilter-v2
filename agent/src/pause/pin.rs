use crate::config::FilterConfig;

pub fn verify_pin(input: &str, hash: &str) -> bool {
    bcrypt::verify(input, hash).unwrap_or(false)
}

pub fn check_permission(config: &FilterConfig, permission: &str) -> bool {
    config.pin_permissions.iter().any(|p| p == permission)
}
