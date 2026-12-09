//! Safe textual rewrites for the most common Solana→ACE constant mistakes.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::ids::{
    rust_shim_snippet, SOLANA_ATA_PROGRAM_BASE58, SOLANA_SYSTEM_PROGRAM_BASE58,
    SOLANA_TOKEN_PROGRAM_BASE58, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID,
};
use crate::lint::{lint_path, Finding};

#[derive(Debug, Default)]
pub struct FixReport {
    pub files_touched: Vec<PathBuf>,
    pub replacements: usize,
    pub shim_written: Option<PathBuf>,
    pub remaining: Vec<Finding>,
}

/// Apply safe constant substitutions. Does **not** rewrite PDA math or Anchor clients.
pub fn fix_path(root: &Path, dry_run: bool, write_shim: bool) -> Result<FixReport, String> {
    let mut report = FixReport::default();
    let ace_tok = hex::encode(TOKEN_PROGRAM_ID);
    let ace_sys = hex::encode(SYSTEM_PROGRAM_ID);

    // Prefer quoted forms first so we don't split string literals.
    let tok_dq = format!("\"{SOLANA_TOKEN_PROGRAM_BASE58}\"");
    let tok_sq = format!("'{SOLANA_TOKEN_PROGRAM_BASE58}'");
    let sys_dq = format!("\"{SOLANA_SYSTEM_PROGRAM_BASE58}\"");
    let sys_sq = format!("'{SOLANA_SYSTEM_PROGRAM_BASE58}'");
    let ata_dq = format!("\"{SOLANA_ATA_PROGRAM_BASE58}\"");
    let repl: Vec<(String, String)> = vec![
        (
            tok_dq,
            format!("\"{ace_tok}\" /* ACE-PORT: was Tokenkeg… → ACE token [0…02] */"),
        ),
        (
            tok_sq,
            format!("'{ace_tok}' /* ACE-PORT: was Tokenkeg… */"),
        ),
        (
            SOLANA_TOKEN_PROGRAM_BASE58.to_string(),
            format!("{ace_tok} /* ACE-PORT: was Tokenkeg… → ACE token [0…02] */"),
        ),
        (
            sys_dq,
            format!("\"{ace_sys}\" /* ACE-PORT: was Solana system → ACE [0…01] */"),
        ),
        (sys_sq, format!("'{ace_sys}' /* ACE-PORT */")),
        (
            ata_dq,
            format!(
                "\"{ace_tok}\" /* ACE-PORT ERROR: ATA not supported — redesign; placeholder ACE token id */"
            ),
        ),
        (
            SOLANA_ATA_PROGRAM_BASE58.to_string(),
            format!(
                "{ace_tok} /* ACE-PORT ERROR: ATA not supported — redesign */"
            ),
        ),
        (
            "\"ProgramDerivedAddress\"".to_string(),
            "\"ace-svm:pda:v1:\" /* ACE-PORT: PDA domain — prefer ace_svm_light_port::pda off-chain */"
                .to_string(),
        ),
        (
            "b\"ProgramDerivedAddress\"".to_string(),
            "b\"ace-svm:pda:v1:\" /* ACE-PORT: verify off-chain clients use ace PDA helpers */"
                .to_string(),
        ),
    ];

    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "ts" | "tsx" | "js" | "jsx") {
            continue;
        }
        let s = path.to_string_lossy();
        if s.contains("/target/") || s.contains("/node_modules/") {
            continue;
        }
        let Ok(mut text) = std::fs::read_to_string(path) else {
            continue;
        };
        let original = text.clone();
        let mut n = 0usize;
        for (from, to) in &repl {
            if text.contains(from.as_str()) {
                let count = text.matches(from.as_str()).count();
                text = text.replace(from.as_str(), to.as_str());
                n += count;
            }
        }
        if n == 0 || text == original {
            continue;
        }
        report.replacements += n;
        report.files_touched.push(path.to_path_buf());
        if !dry_run {
            std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))?;
        }
    }

    if write_shim {
        let shim_path = root.join("ace_port_shim.rs");
        if !dry_run {
            std::fs::write(&shim_path, rust_shim_snippet())
                .map_err(|e| format!("write shim: {e}"))?;
        }
        report.shim_written = Some(shim_path);
    }

    report.remaining = lint_path(root)?;
    Ok(report)
}

pub fn format_fix_report(report: &FixReport, dry_run: bool) -> String {
    let mut s = String::new();
    if dry_run {
        s.push_str("dry-run: no files written\n");
    }
    s.push_str(&format!(
        "replacements={}, files={}\n",
        report.replacements,
        report.files_touched.len()
    ));
    for p in &report.files_touched {
        s.push_str(&format!("  touched {}\n", p.display()));
    }
    if let Some(p) = &report.shim_written {
        s.push_str(&format!("  shim {}\n", p.display()));
    }
    let errors = report
        .remaining
        .iter()
        .filter(|f| matches!(f.severity, crate::lint::Severity::Error))
        .count();
    s.push_str(&format!(
        "remaining findings={} (errors={})\n",
        report.remaining.len(),
        errors
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rewrites_tokenkeg() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.rs");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "let t = \"{SOLANA_TOKEN_PROGRAM_BASE58}\";").unwrap();
        let report = fix_path(dir.path(), false, true).unwrap();
        assert!(report.replacements >= 1);
        let text = std::fs::read_to_string(&p).unwrap();
        let ace = hex::encode(TOKEN_PROGRAM_ID);
        assert!(text.contains(&format!("\"{ace}\"")));
        assert!(!text.contains(SOLANA_TOKEN_PROGRAM_BASE58));
        // Still a valid Rust string assignment shape.
        assert!(text.contains(&format!("let t = \"{ace}\"")));
        assert!(dir.path().join("ace_port_shim.rs").exists());
    }

    #[test]
    fn quoted_tokenkeg_rewrite_does_not_split_string_literal() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.rs");
        // Adjacent quote + Tokenkeg must become one intact string, not mid-literal splice.
        std::fs::write(
            &p,
            format!("const T: &str = \"{SOLANA_TOKEN_PROGRAM_BASE58}\";\n"),
        )
        .unwrap();
        let report = fix_path(dir.path(), false, false).unwrap();
        assert!(report.replacements >= 1);
        let text = std::fs::read_to_string(&p).unwrap();
        let ace = hex::encode(TOKEN_PROGRAM_ID);
        assert!(
            text.contains(&format!("\"{ace}\"")),
            "broken rewrite: {text}"
        );
        assert!(!text.contains(&format!("\"{SOLANA_TOKEN_PROGRAM_BASE58}")));
        // Comment must sit outside the string.
        assert!(text.contains("/* ACE-PORT"));
        let after_eq = text.split('=').nth(1).unwrap();
        let lit = after_eq.trim().trim_end_matches(';').trim();
        assert!(lit.starts_with('"'), "{lit}");
    }

    #[test]
    fn dry_run_does_not_write_and_format_report() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("y.rs");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "let d = b\"ProgramDerivedAddress\";").unwrap();
        let report = fix_path(dir.path(), true, true).unwrap();
        assert!(report.replacements >= 1);
        assert!(!dir.path().join("ace_port_shim.rs").exists());
        let original = std::fs::read_to_string(&p).unwrap();
        assert!(original.contains("ProgramDerivedAddress"));
        let msg = format_fix_report(&report, true);
        assert!(msg.contains("dry-run"));
        assert!(msg.contains("replacements="));
    }
}

