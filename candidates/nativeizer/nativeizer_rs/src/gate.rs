// Pass a nonempty bed only when each case has a unique ID and an accepted verdict.
// Test suite validation utilities.

use std::collections::HashSet;

pub const TIMEOUT: i32 = -999;
pub const TIMEOUT_TEXT: &str = "TIMEOUT\n";
pub const PASS: &[&str] = &["MATCH", "LOUD-OK", "PASS", "OK"];

/// True when two runs agree and neither timed out: (exit, stdout, ...) tuples, or stdout+exit texts.
pub fn same(got: &(i32, String), want: &(i32, String)) -> bool {
    TIMEOUT != got.0 && TIMEOUT != want.0 && got.0 == want.0 && got.1 == want.1
}

/// Reject duplicate identifiers and empty suites.
/// Returns (success, message).
pub fn finish(verdicts: &[(String, String)]) -> (bool, String) {
    let mut seen = HashSet::new();
    let mut bad = Vec::new();
    
    for (case, verdict) in verdicts {
        if seen.contains(case) {
            bad.push(format!("duplicate {}", case));
        } else {
            let first_word = verdict.split_whitespace().next().unwrap_or("");
            if !PASS.contains(&first_word) {
                bad.push(case.clone());
            }
        }
        seen.insert(case.clone());
    }
    
    let failed = !bad.is_empty() || verdicts.is_empty();
    let pass_count = verdicts.len() - bad.len();
    
    let msg = if failed {
        format!("gate: FAIL, {}/{} pass; failing: {:?}", pass_count, verdicts.len(), bad)
    } else {
        format!("gate: PASS, {}/{} pass", pass_count, verdicts.len())
    };
    
    (!failed, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_same() {
        let a = (0, "output".to_string());
        let b = (0, "output".to_string());
        let c = (1, "output".to_string());
        
        assert!(same(&a, &b));
        assert!(!same(&a, &c));
    }
    
    #[test]
    fn test_finish() {
        let verdicts = vec![
            ("case1".to_string(), "PASS".to_string()),
            ("case2".to_string(), "OK".to_string()),
        ];
        let (success, msg) = finish(&verdicts);
        assert!(success);
        assert!(msg.contains("PASS"));
        
        let verdicts_with_dup = vec![
            ("case1".to_string(), "PASS".to_string()),
            ("case1".to_string(), "PASS".to_string()),
        ];
        let (success, _) = finish(&verdicts_with_dup);
        assert!(!success);
    }
}