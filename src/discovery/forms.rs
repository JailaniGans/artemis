use scraper::Html;
use url::Url;

use crate::discovery::{DiscoveredParameter, FormAnalysis, confidence_for};
use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, FormField, FormRecord, HttpMethod, ParameterType,
};
use crate::utils::normalize::{is_sensitive_param, normalize_url};

/// Parse forms without submitting them.
pub fn extract_forms(document: &Html, page_url: &Url) -> Vec<FormAnalysis> {
    let Ok(form_selector) = scraper::Selector::parse("form") else {
        return Vec::new();
    };
    let Ok(field_selector) =
        scraper::Selector::parse("input[name], select[name], textarea[name], button[name]")
    else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for (form_index, form) in document.select(&form_selector).enumerate() {
        let method_raw = form.value().attr("method").unwrap_or("get").trim();
        let method = method_raw.parse::<HttpMethod>().unwrap_or(HttpMethod::Get);
        let action_raw = form.value().attr("action").unwrap_or("").trim();
        let action_url = if action_raw.is_empty() {
            Some(page_url.clone())
        } else {
            resolve_form_url(page_url, action_raw)
        };
        let action = action_url
            .as_ref()
            .map(|url| normalize_url(url).display)
            .unwrap_or_else(|| action_raw.to_string());

        let mut fields = Vec::new();
        for field in form.select(&field_selector) {
            let Some(name) = field.value().attr("name").map(str::trim) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let field_type = field.value().attr("type").unwrap_or("text").to_string();
            let required = field.value().attr("required").is_some();
            let hidden = field_type.eq_ignore_ascii_case("hidden");
            fields.push(FormField {
                name: name.to_string(),
                field_type,
                required,
                hidden,
            });
        }
        // Avoid duplicate fields while preserving order.
        let mut seen = std::collections::HashSet::new();
        fields.retain(|field| seen.insert(field.name.clone()));

        let parameters = fields
            .iter()
            .map(|field| DiscoveredParameter {
                name: field.name.clone(),
                parameter_type: ParameterType::Form,
                endpoint: Some(action.clone()),
                path_pattern: action_url
                    .as_ref()
                    .map(|url| normalize_url(url).path_pattern),
                source: DiscoverySource::HtmlForm,
                method: Some(method),
                evidence_url: page_url.clone(),
                confidence: confidence_for(DiscoverySource::HtmlForm, true),
                sensitive: is_sensitive_param(&field.name),
                evidence_kind: EvidenceKind::Observed,
            })
            .collect();

        results.push(FormAnalysis {
            form: FormRecord {
                page_url: normalize_url(page_url).display,
                action,
                method,
                enctype: form.value().attr("enctype").map(ToString::to_string),
                id: form.value().attr("id").map(ToString::to_string),
                name: form.value().attr("name").map(ToString::to_string),
                fields,
                evidence_kind: EvidenceKind::Observed,
            },
            parameters,
        });
        let _ = form_index;
    }
    results
}

fn resolve_form_url(base: &Url, raw: &str) -> Option<Url> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("javascript:") || lower.starts_with("data:") {
        return None;
    }
    let mut url = base.join(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_fragment(None);
    if url.username().is_empty() && url.password().is_none() {
        Some(url)
    } else {
        None
    }
}

#[allow(dead_code)]
fn form_confidence() -> Confidence {
    confidence_for(DiscoverySource::HtmlForm, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_form_fields_without_submitting() {
        let html = r#"
            <form action="/login" method="post">
                <input name="username" required>
                <input type="password" name="password">
                <input type="hidden" name="csrf" value="secret">
                <select name="role"></select>
                <button name="submit">Go</button>
            </form>
        "#;
        let document = Html::parse_document(html);
        let url = Url::parse("https://example.com/login").unwrap();
        let forms = extract_forms(&document, &url);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].form.method, HttpMethod::Post);
        assert_eq!(forms[0].form.fields.len(), 5);
        assert!(forms[0].parameters.iter().any(|param| param.sensitive));
    }
}
