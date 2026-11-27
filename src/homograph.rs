use crate::contracts::UrlAnalysisResult;

#[derive(Debug, Clone, PartialEq)]
pub struct SpoofDetection {
    pub event_type: String,
    pub script_label: String,
    pub similarity_score: f64,
    pub reason: String,
}

fn extract_host_and_parts(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = if let Some(idx) = url.find("://") {
        (&url[..idx + 3], &url[idx + 3..])
    } else {
        ("", url)
    };
    let path_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..path_idx];
    let suffix = &rest[path_idx..];
    let without_userinfo = authority.rsplit('@').next().unwrap_or(authority);
    let host = without_userinfo.split(':').next().unwrap_or(without_userinfo);
    (scheme, host, suffix)
}

fn detect_script(domain: &str) -> String {
    let mut has_cyrillic = false;
    let mut has_greek = false;
    for ch in domain.chars() {
        match ch {
            '\u{0400}'..='\u{04FF}' | '\u{0500}'..='\u{052F}' => has_cyrillic = true,
            '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' => has_greek = true,
            _ => {}
        }
    }
    match (has_cyrillic, has_greek) {
        (true, false) => "Cyrillic".into(),
        (false, true) => "Greek".into(),
        (true, true) => "Mixed".into(),
        (false, false) => "Latin".into(),
    }
}

fn map_homoglyph(ch: char) -> char {
    match ch {
        // Cirílico
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'с' | 'С' => 'c',
        'ԁ' => 'd',
        'е' | 'Е' => 'e',
        'һ' => 'h',
        'і' | 'І' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'о' | 'О' => 'o',
        'р' | 'Р' => 'p',
        'ԛ' => 'q',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        'ԝ' => 'w',
        // Griego
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ζ' | 'Ζ' => 'z',
        'η' | 'Η' => 'h',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' | 'Ν' => 'n',
        'ο' | 'Ο' => 'o',
        'ρ' | 'Ρ' => 'p',
        'τ' | 'Τ' => 't',
        'υ' | 'Υ' => 'y',
        'χ' | 'Χ' => 'x',
        other => other.to_ascii_lowercase(),
    }
}

fn to_latin_skeleton(domain: &str) -> String {
    domain.chars().map(map_homoglyph).collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];

    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn similarity(a: &str, b: &str) -> f64 {
    let max_len = a.chars().count().max(b.chars().count());
    if max_len == 0 {
        return 1.0;
    }
    let dist = levenshtein(a, b);
    let raw = 1.0 - (dist as f64 / max_len as f64);
    (raw * 100.0).round() / 100.0
}

fn decode_punycode_host(host: &str) -> String {
    let (unicode_host, err) = idna::domain_to_unicode(host);
    if err.is_ok() {
        unicode_host
    } else {
        host.to_string()
    }
}

pub fn analyze_url_with(url: &str, domains: &[String]) -> UrlAnalysisResult {
    let (scheme, raw_host, suffix) = extract_host_and_parts(url);
    let unicode_host = decode_punycode_host(raw_host);
    let punycode_host = idna::domain_to_ascii(&unicode_host).unwrap_or_else(|_| raw_host.to_string());
    let punycode_url = format!("{scheme}{punycode_host}{suffix}");

    let detected_script = detect_script(&unicode_host);
    let skeleton = to_latin_skeleton(&unicode_host);

    let mut best_target: Option<String> = None;
    let mut best_score = 0.0_f64;

    for target in domains {
        let score = similarity(&skeleton, target);
        if score > best_score {
            best_score = score;
            best_target = Some(target.clone());
        }
    }

    let is_non_latin = detected_script != "Latin";
    let is_exact_legit = !is_non_latin
        && best_target
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case(&unicode_host))
            .unwrap_or(false);

    let is_suspicious = (is_non_latin && best_score >= 0.75) || (!is_exact_legit && best_score >= 0.80);

    let (event_type, action_taken, reason) = if is_suspicious {
        (
            "APP_HOMOGRAPH_BLOCKED".to_string(),
            "BLOCKED".to_string(),
            format!(
                "Homograph/spoofing detected ({detected_script}) targeting {}",
                best_target.as_deref().unwrap_or("protected domain")
            ),
        )
    } else {
        (
            "CLEAN".to_string(),
            "ALLOWED".to_string(),
            "No homograph or typosquatting detected".to_string(),
        )
    };

    UrlAnalysisResult {
        is_suspicious,
        event_type,
        original_url: url.to_string(),
        punycode_url,
        domain: unicode_host,
        matched_target: best_target,
        detected_script,
        similarity_score: best_score,
        action_taken,
        reason,
    }
}

pub fn detect_url_spoofing(raw_url: &str, protected_domains: &[String]) -> Option<SpoofDetection> {
    let lower = raw_url.trim().to_ascii_lowercase();
    if lower.starts_with("data:text/html") {
        if lower.contains("<form") || lower.contains("password") || lower.contains("<input") {
            return Some(SpoofDetection {
                event_type: "APP_URL_SPOOFING_BLOCKED".into(),
                script_label: "DataURI".into(),
                similarity_score: 0.95,
                reason: "Enlace data:text/html con formulario oculto de phishing".into(),
            });
        }
        return None;
    }

    let (_, rest) = raw_url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.contains('@') {
        return Some(SpoofDetection {
            event_type: "APP_URL_SPOOFING_BLOCKED".into(),
            script_label: "UserinfoSpoof".into(),
            similarity_score: 0.98,
            reason: "URL con userinfo (@) para ocultar el dominio real".into(),
        });
    }

    let host = authority.split(':').next().unwrap_or(authority).to_ascii_lowercase();
    for target in protected_domains {
        let t = target.to_ascii_lowercase();
        if host != t && !host.ends_with(&format!(".{t}")) && host.contains(&t) {
            return Some(SpoofDetection {
                event_type: "APP_URL_SPOOFING_BLOCKED".into(),
                script_label: "SubdomainSpoof".into(),
                similarity_score: 0.92,
                reason: format!("Suplantación de subdominio imitando a {t}"),
            });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::TiPolicy;

    #[test]
    fn detects_cyrillic_and_punycode_homographs() {
        let domains = TiPolicy::default().protected_domains;
        let res = analyze_url_with("https://аpple-support.com/login", &domains);
        assert!(res.is_suspicious);
        assert_eq!(res.detected_script, "Cyrillic");
        assert!(res.similarity_score >= 0.90);
        assert!(res.punycode_url.starts_with("https://xn--"));

        let puny = analyze_url_with(&res.punycode_url, &domains);
        assert!(puny.is_suspicious);
        assert_eq!(puny.detected_script, "Cyrillic");
    }

    #[test]
    fn detects_spoofing_patterns() {
        let domains = TiPolicy::default().protected_domains;
        let userinfo = detect_url_spoofing("https://sat.gob.mx@evil-host.ru/login", &domains);
        assert_eq!(userinfo.unwrap().script_label, "UserinfoSpoof");

        let sub = detect_url_spoofing("https://sat.gob.mx.verificacion-fiscal.com/buzon", &domains);
        assert_eq!(sub.unwrap().script_label, "SubdomainSpoof");

        let data = detect_url_spoofing("data:text/html,<form><input type=password></form>", &domains);
        assert_eq!(data.unwrap().script_label, "DataURI");
    }

    #[test]
    fn allows_legitimate_urls() {
        let domains = TiPolicy::default().protected_domains;
        let ok = analyze_url_with("https://bbva.mx/empresas", &domains);
        assert!(!ok.is_suspicious);
        assert_eq!(ok.action_taken, "ALLOWED");
        assert!(detect_url_spoofing("https://portal.sat.gob.mx/tramites", &domains).is_none());
    }
}
