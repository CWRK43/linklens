use linklens_analyzer::{analyze_text, analyze_url, extract_urls, FACTOR_CODES};

/// The same fixture the JS mirror runs (tests/cases.tsv at the repo root).
#[test]
fn shared_cases() {
    let tsv = include_str!("../../../tests/cases.tsv");
    let mut n = 0;
    for line in tsv.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        n += 1;
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "bad fixture line: {line}");
        let (url, min, max, include, exclude) = (
            cols[0],
            cols[1].parse::<u32>().unwrap(),
            cols[2].parse::<u32>().unwrap(),
            cols[3],
            cols[4],
        );
        let r = analyze_url(url);
        let codes: Vec<&str> = r.factors.iter().map(|f| f.code).collect();
        assert!(
            (min..=max).contains(&r.score),
            "{url}: score {} not in {min}..={max}, factors {codes:?}",
            r.score
        );
        if include != "-" {
            for code in include.split(',') {
                assert!(
                    codes.contains(&code),
                    "{url}: missing {code}, got {codes:?}"
                );
            }
        }
        if exclude != "-" {
            for code in exclude.split(',') {
                assert!(
                    !codes.contains(&code),
                    "{url}: unexpected {code}, got {codes:?}"
                );
            }
        }
        for f in &r.factors {
            assert!(FACTOR_CODES.contains(&f.code), "unknown code {}", f.code);
            assert!(f.weight > 0 && f.weight <= 100);
        }
        // Sorted by weight desc, score is the capped sum.
        let sum: u32 = r.factors.iter().map(|f| f.weight).sum();
        assert_eq!(r.score, sum.min(100), "{url}");
        assert!(r.factors.windows(2).all(|w| w[0].weight >= w[1].weight));
    }
    assert!(n >= 60, "fixture shrank unexpectedly: {n}");
}

#[test]
fn extraction_from_text() {
    let text = "check https://example.com/a, and www.google.com or mail a@b.com \
                end (https://bit.ly/x). trick google.com@evil.com done";
    assert_eq!(
        extract_urls(text),
        vec![
            "https://example.com/a",
            "www.google.com",
            "https://bit.ly/x",
            "google.com@evil.com",
        ]
    );
    assert!(extract_urls("no links here at all").is_empty());
    assert!(extract_urls("").is_empty());
    // De-duplicated and capped.
    let many = (0..150)
        .map(|i| format!("https://example.com/{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(extract_urls(&many).len(), 100);
    let dup = "https://example.com https://example.com";
    assert_eq!(extract_urls(dup).len(), 1);
}

#[test]
fn parts_breakdown() {
    let r = analyze_url("https://user@a.b.example.co.uk:8443/path?q=1");
    assert_eq!(r.parts.scheme, "https");
    assert_eq!(r.parts.userinfo, "user");
    assert_eq!(r.parts.subdomain, "a.b");
    assert_eq!(r.parts.domain, "example");
    assert_eq!(r.parts.tld, "co.uk");
    assert_eq!(r.parts.registrable, "example.co.uk");
    assert_eq!(r.parts.port, "8443");
    assert_eq!(r.parts.path, "/path");
    assert_eq!(r.parts.query, "q=1");
}

#[test]
fn analyze_text_scores_each_link() {
    let results = analyze_text("safe https://www.google.com/ bad https://paypa1.com/");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].level, "low");
    assert_eq!(results[1].level, "high");
}

#[test]
fn hostile_input_does_not_panic() {
    for s in [
        "",
        "://",
        "https://",
        "https://[::1",
        "https://%zz/",
        "\u{202e}",
        "https://exam ple.com/",
        "a:b:c:d",
        "https://example.com:99999999999999999999/",
        "https://. . .",
    ] {
        let _ = analyze_url(s);
        let _ = analyze_text(s);
    }
    let long = format!("https://example.com/{}", "a".repeat(100_000));
    assert!(analyze_url(&long).score <= 100);
}
