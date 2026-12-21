//! Scan-budget limits (ADR-008 D3, design §7).
//!
//! These are the initial values. They are enforced by the bounded reader and
//! the detectors from plan step P2.6 on. The user may change them in the
//! configuration file; the scanned project cannot.

/// Limits for one scan. When a limit is reached, the affected check stops and
/// the result is marked partial, with the reason, in every output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BudgetLimits {
    /// Size of one file read, in bytes.
    pub max_file_bytes: u64,
    /// Total bytes read per scan.
    pub max_total_bytes: u64,
    /// Files per scan.
    pub max_files: u64,
    /// Directory depth below the scan root.
    pub max_dir_depth: u64,
    /// Git objects decompressed per scan.
    pub max_git_objects: u64,
    /// Size of one Git blob, in bytes.
    pub max_git_blob_bytes: u64,
    /// Depth of a POM parent chain.
    pub max_pom_parent_depth: u64,
    /// Depth of BOM imports.
    pub max_bom_import_depth: u64,
    /// Depth of `${…}` property interpolation.
    pub max_interpolation_depth: u64,
    /// Length of one interpolated value, in bytes.
    pub max_interpolated_value_bytes: u64,
    /// Nodes in a dependency graph.
    pub max_graph_nodes: u64,
    /// Call depth followed by SAST data-flow analysis.
    pub max_sast_call_depth: u64,
    /// Findings per scan.
    pub max_findings: u64,
}

const MIB: u64 = 1024 * 1024;

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * MIB,
            max_total_bytes: 2 * 1024 * MIB,
            max_files: 200_000,
            max_dir_depth: 64,
            max_git_objects: 2_000_000,
            max_git_blob_bytes: 8 * MIB,
            max_pom_parent_depth: 32,
            max_bom_import_depth: 32,
            max_interpolation_depth: 32,
            max_interpolated_value_bytes: 64 * 1024,
            max_graph_nodes: 20_000,
            max_sast_call_depth: 8,
            max_findings: 50_000,
        }
    }
}

impl BudgetLimits {
    /// Every setting name, as written in the `[budget]` section.
    pub const KEYS: [&'static str; 13] = [
        "max_file_bytes",
        "max_total_bytes",
        "max_files",
        "max_dir_depth",
        "max_git_objects",
        "max_git_blob_bytes",
        "max_pom_parent_depth",
        "max_bom_import_depth",
        "max_interpolation_depth",
        "max_interpolated_value_bytes",
        "max_graph_nodes",
        "max_sast_call_depth",
        "max_findings",
    ];

    /// The field for a setting name, or `None` for an unknown name.
    pub(crate) fn field_mut(&mut self, key: &str) -> Option<&mut u64> {
        Some(match key {
            "max_file_bytes" => &mut self.max_file_bytes,
            "max_total_bytes" => &mut self.max_total_bytes,
            "max_files" => &mut self.max_files,
            "max_dir_depth" => &mut self.max_dir_depth,
            "max_git_objects" => &mut self.max_git_objects,
            "max_git_blob_bytes" => &mut self.max_git_blob_bytes,
            "max_pom_parent_depth" => &mut self.max_pom_parent_depth,
            "max_bom_import_depth" => &mut self.max_bom_import_depth,
            "max_interpolation_depth" => &mut self.max_interpolation_depth,
            "max_interpolated_value_bytes" => &mut self.max_interpolated_value_bytes,
            "max_graph_nodes" => &mut self.max_graph_nodes,
            "max_sast_call_depth" => &mut self.max_sast_call_depth,
            "max_findings" => &mut self.max_findings,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_has_a_field() {
        let mut limits = BudgetLimits::default();
        for key in BudgetLimits::KEYS {
            assert!(limits.field_mut(key).is_some(), "{key}");
        }
        assert!(limits.field_mut("max_nothing").is_none());
    }

    #[test]
    fn initial_values_match_the_design() {
        let d = BudgetLimits::default();
        assert_eq!(d.max_file_bytes, 8_388_608);
        assert_eq!(d.max_total_bytes, 2_147_483_648);
        assert_eq!(d.max_sast_call_depth, 8);
    }
}
