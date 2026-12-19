//! Java/Maven ecosystem: pom.xml parsing and the offline dependency resolver (ADR-005).
//!
//! Skeleton created in plan step P2.1. Functionality arrives in later steps,
//! each after its design document is approved (plan rule R-6).

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_builds() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tameng-java");
    }
}
