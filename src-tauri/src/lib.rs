use linklens_analyzer::analyze_text;
use serde::Serialize;

/// DTO shape is identical to the JS mirror's result (ui/analyzer.js),
/// so the same UI renders Rust results on desktop and JS results on web.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FactorDto {
    code: &'static str,
    weight: u32,
    detail: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PartsDto {
    scheme: String,
    userinfo: String,
    subdomain: String,
    domain: String,
    tld: String,
    host: String,
    registrable: String,
    port: String,
    path: String,
    query: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AnalysisDto {
    url: String,
    score: u32,
    level: &'static str,
    parts: PartsDto,
    factors: Vec<FactorDto>,
}

const MAX_INPUT_CHARS: usize = 100_000;

/// The only command. Pure local analysis: no network, no file access.
#[tauri::command]
fn analyze(text: String) -> Result<Vec<AnalysisDto>, String> {
    if text.chars().count() > MAX_INPUT_CHARS {
        return Err("input too large".into());
    }
    Ok(analyze_text(&text)
        .into_iter()
        .map(|r| AnalysisDto {
            url: r.url,
            score: r.score,
            level: r.level,
            parts: PartsDto {
                scheme: r.parts.scheme,
                userinfo: r.parts.userinfo,
                subdomain: r.parts.subdomain,
                domain: r.parts.domain,
                tld: r.parts.tld,
                host: r.parts.host,
                registrable: r.parts.registrable,
                port: r.parts.port,
                path: r.parts.path,
                query: r.parts.query,
            },
            factors: r
                .factors
                .into_iter()
                .map(|f| FactorDto {
                    code: f.code,
                    weight: f.weight,
                    detail: f.detail,
                })
                .collect(),
        })
        .collect())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![analyze])
        .run(tauri::generate_context!())
        .expect("error while running LinkLens");
}
