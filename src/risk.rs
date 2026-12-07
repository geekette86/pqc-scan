//! A shared, ordered risk level so certificates and endpoints can be compared and sorted.

use std::fmt;

/// Ordered from least to most severe, so `max()` picks the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// Already uses post-quantum cryptography.
    Low,
    /// Quantum-vulnerable, but no attack is possible before a quantum computer exists.
    Medium,
    /// Weak today, or exposed to "harvest now, decrypt later".
    High,
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Risk::Low => "LOW",
            Risk::Medium => "MEDIUM",
            Risk::High => "HIGH",
        })
    }
}

/// A risk level plus the specific findings that explain it (empty when nothing stands out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub risk: Risk,
    pub reasons: Vec<String>,
}

impl fmt::Display for Assessment {
    /// `HIGH` or `HIGH (expired, RSA < 2048)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.reasons.is_empty() {
            write!(f, "{}", self.risk)
        } else {
            write!(f, "{} ({})", self.risk, self.reasons.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risks_are_ordered_by_severity() {
        assert!(Risk::Low < Risk::Medium && Risk::Medium < Risk::High);
        assert_eq!(
            [Risk::Medium, Risk::High, Risk::Low].into_iter().max(),
            Some(Risk::High)
        );
    }

    #[test]
    fn assessment_displays_reasons_in_parentheses() {
        let plain = Assessment {
            risk: Risk::Medium,
            reasons: vec![],
        };
        assert_eq!(plain.to_string(), "MEDIUM");
        let detailed = Assessment {
            risk: Risk::High,
            reasons: vec!["expired".into(), "SHA-1 signature".into()],
        };
        assert_eq!(detailed.to_string(), "HIGH (expired, SHA-1 signature)");
    }
}
