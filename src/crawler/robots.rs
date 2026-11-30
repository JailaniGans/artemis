use regex::Regex;
use url::Url;

/// A single robots.txt rule.
#[derive(Debug, Clone)]
pub struct RobotsRule {
    pub allow: bool,
    pub pattern: String,
    regex: Regex,
    specificity: usize,
}

#[derive(Debug, Clone)]
struct RobotsGroup {
    agents: Vec<String>,
    rules: Vec<RobotsRule>,
    crawl_delay: Option<f64>,
}

/// Parsed robots.txt policy for a single origin and crawler user agent.
#[derive(Debug, Clone)]
pub struct RobotsPolicy {
    groups: Vec<RobotsGroup>,
    selected_rules: Vec<RobotsRule>,
    pub sitemaps: Vec<Url>,
    pub crawl_delay: Option<f64>,
}

impl Default for RobotsPolicy {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            selected_rules: Vec::new(),
            sitemaps: Vec::new(),
            crawl_delay: None,
        }
    }
}

impl RobotsPolicy {
    pub fn allow_all() -> Self {
        Self::default()
    }

    /// Parse a robots.txt body for the given product token.
    ///
    /// Malformed rules are skipped rather than aborting the scan. Sitemap URLs
    /// must be absolute HTTP(S) URLs.
    pub fn parse(text: &str, user_agent: &str) -> Self {
        let product = normalize_agent(user_agent);
        let mut groups: Vec<RobotsGroup> = Vec::new();
        let mut current = RobotsGroup {
            agents: Vec::new(),
            rules: Vec::new(),
            crawl_delay: None,
        };
        let mut saw_directive_for_group = false;
        let mut sitemaps: Vec<Url> = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line
                .trim_start_matches('\u{feff}')
                .split('#')
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();

            match key.as_str() {
                "user-agent" => {
                    if saw_directive_for_group && !current.agents.is_empty() {
                        groups.push(current);
                        current = RobotsGroup {
                            agents: Vec::new(),
                            rules: Vec::new(),
                            crawl_delay: None,
                        };
                        saw_directive_for_group = false;
                    }
                    if !value.is_empty() {
                        current.agents.push(normalize_agent(value));
                    }
                }
                "allow" | "disallow" => {
                    if current.agents.is_empty() {
                        continue;
                    }
                    saw_directive_for_group = true;
                    if value.is_empty() {
                        // An empty disallow means "allow everything"; an empty
                        // allow has no effect.
                        continue;
                    }
                    if let Some(rule) = RobotsRule::new(key == "allow", value) {
                        current.rules.push(rule);
                    }
                }
                "crawl-delay" => {
                    if current.agents.is_empty() {
                        continue;
                    }
                    saw_directive_for_group = true;
                    if let Ok(delay) = value.parse::<f64>() {
                        if delay.is_finite() && delay >= 0.0 && delay <= 3600.0 {
                            current.crawl_delay = Some(delay);
                        }
                    }
                }
                "sitemap" => {
                    if let Ok(url) = Url::parse(value) {
                        if matches!(url.scheme(), "http" | "https")
                            && !sitemaps.iter().any(|existing| existing == &url)
                        {
                            sitemaps.push(url);
                        }
                    }
                }
                _ => {}
            }
        }
        if !current.agents.is_empty() {
            groups.push(current);
        }

        let selected = select_groups(&groups, &product);
        let mut selected_rules = Vec::new();
        let mut crawl_delay: Option<f64> = None;
        for group in selected {
            selected_rules.extend(group.rules.iter().cloned());
            if let Some(delay) = group.crawl_delay {
                crawl_delay = Some(crawl_delay.map_or(delay, |current| current.max(delay)));
            }
        }

        Self {
            groups,
            selected_rules,
            sitemaps,
            crawl_delay,
        }
    }

    pub fn is_allowed(&self, url: &Url) -> bool {
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        self.is_path_allowed(&path)
    }

    pub fn is_path_allowed(&self, path: &str) -> bool {
        let mut best: Option<&RobotsRule> = None;
        for rule in &self.selected_rules {
            if rule.regex.is_match(path) {
                let replace = match best {
                    None => true,
                    Some(current) => {
                        rule.specificity > current.specificity
                            || (rule.specificity == current.specificity
                                && rule.allow
                                && !current.allow)
                    }
                };
                if replace {
                    best = Some(rule);
                }
            }
        }
        best.is_none_or(|rule| rule.allow)
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn rule_counts(&self) -> (usize, usize) {
        let allow = self.selected_rules.iter().filter(|rule| rule.allow).count();
        let disallow = self.selected_rules.len() - allow;
        (allow, disallow)
    }
}

impl RobotsRule {
    fn new(allow: bool, pattern: &str) -> Option<Self> {
        let regex = compile_pattern(pattern)?;
        Some(Self {
            allow,
            pattern: pattern.to_string(),
            regex,
            specificity: pattern.len(),
        })
    }
}

fn select_groups<'a>(groups: &'a [RobotsGroup], product: &str) -> Vec<&'a RobotsGroup> {
    let mut exact = Vec::new();
    let mut wildcard = Vec::new();
    for group in groups {
        let mut matches_exact = false;
        let mut matches_wildcard = false;
        for agent in &group.agents {
            if agent == "*" {
                matches_wildcard = true;
            } else if !agent.is_empty()
                && (product == agent
                    || product.starts_with(&format!("{agent}/"))
                    || product.contains(agent))
            {
                matches_exact = true;
            }
        }
        if matches_exact {
            exact.push(group);
        } else if matches_wildcard {
            wildcard.push(group);
        }
    }
    if exact.is_empty() { wildcard } else { exact }
}

fn normalize_agent(value: &str) -> String {
    value
        .trim()
        .split(['/', ' '])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn compile_pattern(pattern: &str) -> Option<Regex> {
    let mut regex = String::from("^");
    let bytes = pattern.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let ch = pattern[index..].chars().next()?;
        match ch {
            '*' => regex.push_str(".*"),
            '$' if index + ch.len_utf8() == bytes.len() => regex.push('$'),
            other => regex.push_str(&regex::escape(&other.to_string())),
        }
        index += ch.len_utf8();
    }
    if !pattern.ends_with('$') {
        regex.push_str(".*");
    }
    Regex::new(&regex).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
User-agent: *
Disallow: /private
Allow: /private/public
Disallow: /*.json$
Crawl-delay: 1.5
Sitemap: https://example.com/sitemap.xml
"#;

    #[test]
    fn longest_rule_wins_and_allow_wins_ties() {
        let policy = RobotsPolicy::parse(SAMPLE, "artemis/1.0");
        assert!(!policy.is_path_allowed("/private/x"));
        assert!(policy.is_path_allowed("/private/public/x"));
        assert!(!policy.is_path_allowed("/api/data.json"));
        assert!(policy.is_path_allowed("/api/data.json?x=1"));
        assert!(policy.is_path_allowed("/public"));
        assert_eq!(policy.crawl_delay, Some(1.5));
        assert_eq!(policy.sitemaps.len(), 1);
    }

    #[test]
    fn prefers_specific_user_agent_group() {
        let text = "User-agent: *\nDisallow: /\n\nUser-agent: artemis\nAllow: /\n";
        let policy = RobotsPolicy::parse(text, "artemis/1.0");
        assert!(policy.is_path_allowed("/anything"));
    }

    #[test]
    fn empty_disallow_allows() {
        let policy = RobotsPolicy::parse("User-agent: *\nDisallow:\n", "artemis");
        assert!(policy.is_path_allowed("/x"));
    }
}
