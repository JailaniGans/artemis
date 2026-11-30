use url::Url;

/// A single hop in a validated redirect chain.
#[derive(Debug, Clone)]
pub struct RedirectTrace {
    pub from: Url,
    pub to: Url,
    pub status: u16,
    pub allowed: bool,
    pub reason: Option<String>,
}

pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}
