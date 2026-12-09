//! Lint Solana source for patterns that must change on ACE solana-light.

use regex::Regex;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub severity: Severity,
    pub rule: &'static str,
    pub message: String,
    pub suggestion: String,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    re: Regex,
    message: &'static str,
    suggestion: &'static str,
}

fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "solana-token-program",
            severity: Severity::Error,
            re: Regex::new(r"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap(),
            message: "Solana SPL Token program id",
            suggestion: "use ACE Token [0…02] via ace_svm_light_port::ids::TOKEN_PROGRAM_ID",
        },
        Rule {
            id: "solana-system-program",
            severity: Severity::Error,
            re: Regex::new(r#"["']11111111111111111111111111111111["']"#).unwrap(),
            message: "Solana System program id literal",
            suggestion: "use ACE System [0…01] via ace_svm_light_port::ids::SYSTEM_PROGRAM_ID",
        },
        Rule {
            id: "solana-system-program-const",
            severity: Severity::Warn,
            re: Regex::new(r"system_program::ID|system_program::id\(\)").unwrap(),
            message: "solana_program::system_program ID",
            suggestion: "replace with ACE SYSTEM_PROGRAM_ID ([0…01])",
        },
        Rule {
            id: "solana-pda-domain",
            severity: Severity::Error,
            re: Regex::new(r#"["']ProgramDerivedAddress["']"#).unwrap(),
            message: "Solana PDA domain string",
            suggestion: "off-chain: ace_svm_light_port::pda (domain ace-svm:pda:v1:); on-chain ACE host uses ACE PDA syscall",
        },
        Rule {
            id: "solana-ata",
            severity: Severity::Error,
            re: Regex::new(r"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL").unwrap(),
            message: "Associated Token Account program",
            suggestion: "ATA is not a drop-in on ACE; use owner-balance Token dialect or redesign",
        },
        Rule {
            id: "solana-upgradeable-loader",
            severity: Severity::Error,
            re: Regex::new(r"BPFLoaderUpgradeab1e11111111111111111111111|bpf_loader_upgradeable").unwrap(),
            message: "Upgradeable loader",
            suggestion: "ACE deploy is immutable 0x25; redeploy = new program_id",
        },
        Rule {
            id: "clock-sysvar-account",
            severity: Severity::Warn,
            re: Regex::new(r"sysvar::clock::ID|Clock::id\(\)|clock::Clock").unwrap(),
            message: "Clock sysvar account / ID usage",
            suggestion: "prefer Clock::get() / sol_get_clock_sysvar (ACE shim); do not pass Clock account",
        },
        Rule {
            id: "rent-sysvar-account",
            severity: Severity::Warn,
            re: Regex::new(r"sysvar::rent::ID|Rent::id\(\)|rent::Rent").unwrap(),
            message: "Rent sysvar account / ID usage",
            suggestion: "rent disabled on ACE; Rent::get() returns zeros — drop rent-exempt gates",
        },
        Rule {
            id: "anchor-provider-solana",
            severity: Severity::Info,
            re: Regex::new(r"AnchorProvider|@coral-xyz/anchor|@solana/web3\.js").unwrap(),
            message: "Solana client SDK",
            suggestion: "use ACE submit (ace_submitSignedPayload) + ace-svm-light deploy/invoke CLI",
        },
    ]
}

/// Scan a file tree for portability findings.
pub fn lint_path(root: &Path) -> Result<Vec<Finding>, String> {
    let rules = rules();
    let mut out = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(
            ext,
            "rs" | "ts" | "tsx" | "js" | "jsx" | "toml" | "json" | "md"
        ) {
            continue;
        }
        // Skip build artifacts / lock noise.
        let s = path.to_string_lossy();
        if s.contains("/target/") || s.contains("/node_modules/") || s.ends_with("Cargo.lock") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            for rule in &rules {
                if rule.re.is_match(line) {
                    out.push(Finding {
                        path: path.to_path_buf(),
                        line: idx + 1,
                        severity: rule.severity,
                        rule: rule.id,
                        message: rule.message.into(),
                        suggestion: rule.suggestion.into(),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn format_findings(findings: &[Finding]) -> String {
    let mut s = String::new();
    for f in findings {
        let sev = match f.severity {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "info",
        };
        s.push_str(&format!(
            "{sev}: {}:{} [{}] {}\n  → {}\n",
            f.path.display(),
            f.line,
            f.rule,
            f.message,
            f.suggestion
        ));
    }
    if findings.is_empty() {
        s.push_str("OK: no Solana→ACE portability hits\n");
    } else {
        s.push_str(&format!(
            "\n{} finding(s). Run `ace-svm-light fix <path>` for safe constant rewrites.\n",
            findings.len()
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_tokenkeg_and_pda_domain() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("prog.rs");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(
            f,
            r#"
            let tok = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
            let _ = b"ProgramDerivedAddress";
            "#
        )
        .unwrap();
        let hits = lint_path(dir.path()).unwrap();
        assert!(hits.iter().any(|h| h.rule == "solana-token-program"));
        assert!(hits.iter().any(|h| h.rule == "solana-pda-domain"));
    }

    #[test]
    fn detects_system_ata_loader_clock_rent_and_anchor_client() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("client.ts");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(
            f,
            r#"
            const sys = "11111111111111111111111111111111";
            const ata = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
            const loader = "BPFLoaderUpgradeab1e11111111111111111111111";
            use solana_program::sysvar::clock::ID;
            use solana_program::sysvar::rent::ID as RENT;
            import {{ AnchorProvider }} from "@coral-xyz/anchor";
            "#
        )
        .unwrap();
        let hits = lint_path(dir.path()).unwrap();
        for rule in [
            "solana-system-program",
            "solana-ata",
            "solana-upgradeable-loader",
            "clock-sysvar-account",
            "rent-sysvar-account",
            "anchor-provider-solana",
        ] {
            assert!(
                hits.iter().any(|h| h.rule == rule),
                "missing rule {rule}: {:?}",
                hits.iter().map(|h| h.rule).collect::<Vec<_>>()
            );
        }
        let text = format_findings(&hits);
        assert!(text.contains("error:"));
        assert!(text.contains("warn:"));
    }

    #[test]
    fn skips_target_and_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        let junk = dir.path().join("target/debug/hit.rs");
        std::fs::write(
            &junk,
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\n")
            .unwrap();
        let hits = lint_path(dir.path()).unwrap();
        assert!(hits.is_empty());
        assert!(format_findings(&[]).contains("OK:"));
    }
}
