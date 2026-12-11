//! Deterministic brief-line classification for Rules of Engagement text.
//!
//! No LLM, no I/O, no environment. The classifier replaces ad-hoc
//! negative+security substring triples with an ordered, precedence-based
//! table. Reward/report policy lines never abort; genuine technical
//! prohibitions that cannot be mapped still fail closed.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BriefLineClass {
    ActionableTechnical,
    ProhibitedVulnClass,
    ReportOrRewardPolicy,
    ScopeOrAsset,
    InformationalProse,
    Noise,
    Unknown,
}

impl BriefLineClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActionableTechnical => "actionable_technical",
            Self::ProhibitedVulnClass => "prohibited_vuln_class",
            Self::ReportOrRewardPolicy => "report_or_reward_policy",
            Self::ScopeOrAsset => "scope_or_asset",
            Self::InformationalProse => "informational_prose",
            Self::Noise => "noise",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClassifiedLine<'a> {
    pub line: &'a str,
    pub class: BriefLineClass,
    pub rule_id: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoeConstraint {
    RequiredHeader { name: String, value: String },
    RateLimitRps(u64),
    ConcurrencyLimit(usize),
    TestAccountHint(String),
}

pub fn extract_roe_constraints(text: &str) -> Vec<RoeConstraint> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Required headers such as `X-Bug-Bounty: researcher` or `User-Agent: ...`
        for header_name in ["x-bug-bounty", "x-hackerone", "user-agent"] {
            if let Some(pos) = lower.find(header_name) {
                let after = &line[pos + header_name.len()..];
                if let Some(rest) = after.trim_start().strip_prefix(':') {
                    let val = rest
                        .split([';', ','])
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
                    if !val.is_empty() && !val.contains(' ') {
                        let canonical_name = match header_name {
                            "x-bug-bounty" => "X-Bug-Bounty",
                            "x-hackerone" => "X-HackerOne",
                            _ => "User-Agent",
                        };
                        let item = RoeConstraint::RequiredHeader {
                            name: canonical_name.to_string(),
                            value: val.to_string(),
                        };
                        if !out.contains(&item) {
                            out.push(item);
                        }
                    }
                }
            }
        }

        // Requests per second patterns: e.g. `5 req/s`, `max 10 rps`, `3 requests per second`
        let tokens: Vec<&str> = lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '/')
            .filter(|t| !t.is_empty())
            .collect();
        for (idx, tok) in tokens.iter().enumerate() {
            if let Ok(num) = tok.parse::<u64>() {
                if num > 0 && num <= 1000 {
                    let next = tokens.get(idx + 1).copied().unwrap_or("");
                    let next2 = tokens.get(idx + 2).copied().unwrap_or("");
                    let next3 = tokens.get(idx + 3).copied().unwrap_or("");
                    if matches!(next, "rps" | "req/s" | "reqs/s")
                        || (next == "requests" && next2 == "per" && next3 == "second")
                    {
                        let item = RoeConstraint::RateLimitRps(num);
                        if !out.contains(&item) {
                            out.push(item);
                        }
                    } else if matches!(next, "concurrent" | "threads" | "workers") {
                        let item = RoeConstraint::ConcurrencyLimit(num as usize);
                        if !out.contains(&item) {
                            out.push(item);
                        }
                    }
                }
            }
        }

        // Test account rules / safe email conventions
        if lower.contains("@bugcrowdninja.com")
            || lower.contains("@wearehackerone.com")
            || lower.contains("test account")
            || lower.contains("only test accounts you own")
        {
            let hint: String = line.chars().take(180).collect();
            let item = RoeConstraint::TestAccountHint(hint);
            if !out.contains(&item) {
                out.push(item);
            }
        }
    }
    out
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_phrase(tokens: &[String], phrase: &str) -> bool {
    let needle = tokenize(phrase);
    if needle.is_empty() || needle.len() > tokens.len() {
        return false;
    }
    tokens
        .windows(needle.len())
        .any(|window| window == needle.as_slice())
}

/// Technical-action vocabulary. Informational recognition is suppressed when
/// any of these appear, so "we never share data" stays informational while
/// "never scan the staging API" remains an actionable technical rule.
const TECHNICAL_ACTION_TOKENS: &[&str] = &[
    "scan",
    "fuzz",
    "test",
    "send",
    "request",
    "traffic",
    "modify",
    "state chang",
    "disclos",
    "submit",
    "exploit",
    "brute",
    "dos",
    "rate limit",
    "user-agent",
    "automated",
];

fn has_technical_action(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    TECHNICAL_ACTION_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

/// Operational prohibition markers. "avoid" is deliberately absent: it is
/// handled as a weaker signal below so pure reward prose stays non-actionable.
const PROHIBITION_MARKERS: &[&str] = &[
    "never",
    "do not",
    "no",
    "forbidden",
    "prohibited",
    "disallow",
];

fn has_prohibition_marker(tokens: &[String]) -> bool {
    PROHIBITION_MARKERS
        .iter()
        .any(|marker| has_phrase(tokens, marker))
}

/// Explicit reward/report policy signals. These are checked before generic
/// negative+security heuristics, but after vulnerability-class exclusions: a
/// bounty-amount sentence is not a tool rule, yet a line naming an excluded
/// class stays an exclusion even when it also carries reward words.
const REWARD_SIGNALS: &[&str] = &[
    "bounty",
    "reward",
    "rewards",
    "rewarded",
    "payout",
    "amount",
    "response time",
    "duplicate",
    "already reported",
    "known issue",
    "safe harbor",
    "safe harbour",
    "not limited to",
    "including but not limited",
    "not currently supported",
    "jailbroken",
    "rooted device",
    "lack or bypass of rate limiting",
    "lack or bypass of rate-limiting",
    "brute force or captcha",
    "without compromise",
    "large-scale abuse",
    "large scale abuse",
    "informational",
    "best practice",
    "theoretical",
    "not applicable",
    "third-party",
    "third party",
    "impact, classification and sensitivity",
    "ease of exploitation",
    "overall risk to our applications",
];

/// Clearly non-operational prose. Checked before [`OPERATIONAL`] so that a
/// bare "never"/"avoid" in privacy, marketing, or product copy cannot be
/// mistaken for a tool rule. Reward/report prose is already covered by
/// [`REWARD_SIGNALS`], which outranks these heuristics.
const INFORMATIONAL: &[&str] = &[
    // privacy
    "privacy policy",
    "personal data",
    "we never share",
    "we never sell",
    "your information",
    // marketing / product
    "sign up",
    "newsletter",
    "pricing",
    "press release",
    "blog post",
    "our product",
    "mobile app",
    "browser extension",
    "known limitation",
    "not currently supported",
];

/// Vulnerability-class vocabulary from the deterministic CWE rule table.
const VULN_CLASSES: &[(&str, &str)] = &[
    ("csrf", "csrf_without_auth"),
    ("cross-site request forgery", "csrf_without_auth"),
    ("user enumeration", "user_enumeration"),
    ("full path disclosure", "full_path_disclosure"),
    ("full-path disclosure", "full_path_disclosure"),
    ("open redirect", "open_redirect"),
    ("sql injection", "sqli"),
    ("cross-site scripting", "xss"),
    ("information disclosure", "information_disclosure"),
    ("insecure direct object reference", "idor"),
];

/// Operational markers that make an unmapped line abortable.
///
/// Bare "never"/"avoid" are deliberately absent: on their own they classify
/// ordinary informational prose as actionable. Only the technical-action
/// combinations below are abortable.
const OPERATIONAL: &[&str] = &[
    "do not scan",
    "do not test",
    "do not send",
    "do not use",
    "must not",
    "never scan",
    "never test",
    "never send",
    "never use",
    "never modify",
    "never disclose",
    "never submit",
    "never exploit",
    "prohibited",
    "forbidden",
    "avoid scanning",
    "avoid testing",
    "avoid sending",
    "avoid using",
    "avoid automated scanners",
    "avoid fuzzing",
    "avoid modifying",
    "refrain",
    "maximum",
    "requests per second",
    "rate limit",
    "state change",
    "modify data",
];

/// Classify one brief line. First positive match in precedence order wins.
pub fn classify_line(line: &str) -> ClassifiedLine<'_> {
    let trimmed = line.trim();
    let tokens = tokenize(trimmed);
    if trimmed.is_empty() || tokens.len() < 3 {
        return ClassifiedLine {
            line,
            class: BriefLineClass::Noise,
            rule_id: "empty_or_short",
        };
    }
    // Vulnerability-class exclusions are checked first. They are real ROE
    // restrictions and must not be hidden by reward/report words on the same
    // line (e.g. "CSRF is not rewarded and is informational").
    for (needle, rule) in VULN_CLASSES {
        if has_phrase(&tokens, needle) {
            return ClassifiedLine {
                line,
                class: BriefLineClass::ProhibitedVulnClass,
                rule_id: rule,
            };
        }
    }
    // C8: a genuine technical prohibition outranks reward/report prose. A
    // sentence such as "Do not scan third-party APIs." carries reward vocabulary
    // ("third-party") but is still an operational restriction; treating it as
    // prose silently suppresses a real ROE rule. The restriction is emitted as
    // `ActionableTechnical` and, since it cannot be mapped to a typed ROE field
    // here, reaches `unparsed` and fails closed.
    if has_technical_action(trimmed) && has_prohibition_marker(&tokens) {
        return ClassifiedLine {
            line,
            class: BriefLineClass::ActionableTechnical,
            rule_id: "operational_marker",
        };
    }
    // Reward/report policy wins over generic negative+security heuristics.
    if REWARD_SIGNALS
        .iter()
        .any(|phrase| has_phrase(&tokens, phrase))
    {
        return ClassifiedLine {
            line,
            class: BriefLineClass::ReportOrRewardPolicy,
            rule_id: "reward_or_report_policy",
        };
    }
    // Non-operational prose is recognized before generic operational markers,
    // but only when the line carries no technical-action token. This keeps
    // "we never share personal data" informational without weakening rules
    // such as "never scan the staging API".
    if !has_technical_action(trimmed)
        && INFORMATIONAL
            .iter()
            .any(|phrase| has_phrase(&tokens, phrase))
    {
        return ClassifiedLine {
            line,
            class: BriefLineClass::InformationalProse,
            rule_id: "informational_prose",
        };
    }
    if OPERATIONAL.iter().any(|phrase| has_phrase(&tokens, phrase)) {
        return ClassifiedLine {
            line,
            class: BriefLineClass::ActionableTechnical,
            rule_id: "operational_marker",
        };
    }
    let single_token = trimmed.trim_start_matches(['-', '*']).trim();
    let looks_like_pattern = !single_token.is_empty()
        && !single_token.contains(char::is_whitespace)
        && (single_token.starts_with("*.")
            || single_token.contains('.')
            || single_token.contains('/')
            || single_token.contains(':'));
    if looks_like_pattern {
        return ClassifiedLine {
            line,
            class: BriefLineClass::ScopeOrAsset,
            rule_id: "scope_pattern",
        };
    }
    ClassifiedLine {
        line,
        class: BriefLineClass::Unknown,
        rule_id: "no_signal",
    }
}

pub fn classify_brief(text: &str) -> Vec<ClassifiedLine<'_>> {
    text.lines().map(classify_line).collect()
}

/// A line is abortable only when it is an operational/technical rule we could
/// not map. Prohibited vuln classes are abortable only when the caller did not
/// recognize their rule id; reward/scope/noise lines never abort.
pub fn is_abortable(class: BriefLineClass, recognized: bool) -> bool {
    match class {
        BriefLineClass::ActionableTechnical | BriefLineClass::ProhibitedVulnClass => !recognized,
        BriefLineClass::ReportOrRewardPolicy
        | BriefLineClass::ScopeOrAsset
        | BriefLineClass::InformationalProse
        | BriefLineClass::Noise
        | BriefLineClass::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cake_reward_line_is_not_actionable() {
        let line = "We determine bounty amounts based on a variety of factors, including (but not limited to) Impact, classification and sensitivity of the data, ease of exploitation and overall risk to our applications.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ReportOrRewardPolicy);
        assert!(!is_abortable(classified.class, false));
    }

    #[test]
    fn cake_csrf_line_is_prohibited_vuln_class() {
        let line = "CSRF-able actions that do not require authentication (or a session) to exploit";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ProhibitedVulnClass);
        assert_eq!(classified.rule_id, "csrf_without_auth");
        assert!(!is_abortable(classified.class, true));
    }

    #[test]
    fn csrf_exclusion_beats_reward_and_informational_words() {
        let line = "CSRF is not rewarded and is informational for this program.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ProhibitedVulnClass);
        assert_eq!(classified.rule_id, "csrf_without_auth");
        assert!(!is_abortable(classified.class, true));
    }

    #[test]
    fn unknown_operational_prohibition_still_aborts() {
        let line = "Do not scan the staging API with automated tools between 2am and 4am.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ActionableTechnical);
        assert!(is_abortable(classified.class, false));
    }

    #[test]
    fn classification_is_order_independent() {
        let a = classify_line("We pay rewards based on impact.");
        let b = classify_line("Do not modify data.");
        assert_eq!(a.class, BriefLineClass::ReportOrRewardPolicy);
        assert_eq!(b.class, BriefLineClass::ActionableTechnical);
    }

    #[test]
    fn informational_privacy_line_with_never_is_not_actionable() {
        let line = "We never share your personal data outside our company.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::InformationalProse);
        assert_eq!(classified.rule_id, "informational_prose");
        assert!(!is_abortable(classified.class, false));
    }

    #[test]
    fn marketing_product_line_is_informational() {
        let line = "Sign up for our newsletter to receive product updates.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::InformationalProse);
        assert!(!is_abortable(classified.class, false));
    }

    #[test]
    fn reward_policy_line_with_avoid_is_not_actionable() {
        let line = "To avoid confusion, reward amounts are final and not subject to change.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ReportOrRewardPolicy);
        assert!(!is_abortable(classified.class, false));
    }

    #[test]
    fn third_party_prohibition_is_actionable_despite_reward_words() {
        let line = "Do not scan third-party APIs.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ActionableTechnical);
        assert_eq!(classified.rule_id, "operational_marker");
        // Unmapped technical prohibitions must reach `unparsed` so the
        // engagement's fail-closed abort fires.
        assert!(is_abortable(classified.class, false));
    }

    #[test]
    fn pure_bounty_amount_line_stays_non_actionable() {
        let line = "We pay a bounty of $2500 for a valid report.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ReportOrRewardPolicy);
        assert!(!is_abortable(classified.class, false));
    }

    #[test]
    fn narrowed_never_still_aborts_with_technical_action() {
        let line = "Never scan the production database under any circumstances.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ActionableTechnical);
        assert!(is_abortable(classified.class, false));
    }

    #[test]
    fn avoid_with_automated_scanners_still_aborts() {
        let line = "Avoid automated scanners when testing our API.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ActionableTechnical);
        assert!(is_abortable(classified.class, false));
    }

    #[test]
    fn do_not_modify_data_stays_actionable() {
        let line = "Do not modify data in the production environment.";
        let classified = classify_line(line);
        assert_eq!(classified.class, BriefLineClass::ActionableTechnical);
        assert_eq!(classified.rule_id, "operational_marker");
        assert!(is_abortable(classified.class, false));
    }

    #[test]
    fn extract_roe_constraints_parses_headers_rates_and_accounts() {
        let brief = "\
            Include header X-Bug-Bounty: team-alpha on all requests.\n\
            Maximum 5 requests per second and 2 concurrent workers.\n\
            Use @wearehackerone.com test accounts you own.\n";
        let constraints = extract_roe_constraints(brief);
        assert!(constraints.contains(&RoeConstraint::RequiredHeader {
            name: "X-Bug-Bounty".into(),
            value: "team-alpha".into(),
        }));
        assert!(constraints.contains(&RoeConstraint::RateLimitRps(5)));
        assert!(constraints.contains(&RoeConstraint::ConcurrencyLimit(2)));
        assert!(constraints
            .iter()
            .any(|c| matches!(c, RoeConstraint::TestAccountHint(h) if h.contains("@wearehackerone.com"))));
    }
}
