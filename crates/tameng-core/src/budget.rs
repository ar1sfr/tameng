//! Scan-budget limits (ADR-008 D3, design §7).
//!
//! These are the initial values. The user may change them in the configuration
//! file; the scanned project cannot.

use std::cell::Cell;

use crate::Incompleteness;

/// Limits for one scan. When a limit is reached, the affected check stops and
/// the result is marked partial, with the reason, in every output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BudgetLimits {
    /// Size of one file read, in bytes.
    pub max_file_bytes: u64,
    /// Total bytes read per scan.
    pub max_total_bytes: u64,
    /// Directory entries per scan: files, directories, links and others.
    pub max_entries: u64,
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
    /// Project text kept in findings, in bytes.
    pub max_evidence_bytes: u64,
}

const MIB: u64 = 1024 * 1024;

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * MIB,
            max_total_bytes: 2 * 1024 * MIB,
            max_entries: 200_000,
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
            max_evidence_bytes: 64 * MIB,
        }
    }
}

impl BudgetLimits {
    /// Every setting name, as written in the `[budget]` section.
    pub const KEYS: [&'static str; 14] = [
        "max_file_bytes",
        "max_total_bytes",
        "max_entries",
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
        "max_evidence_bytes",
    ];

    /// The field for a setting name, or `None` for an unknown name.
    pub(crate) fn field_mut(&mut self, key: &str) -> Option<&mut u64> {
        Some(match key {
            "max_file_bytes" => &mut self.max_file_bytes,
            "max_total_bytes" => &mut self.max_total_bytes,
            "max_entries" => &mut self.max_entries,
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
            "max_evidence_bytes" => &mut self.max_evidence_bytes,
            _ => return None,
        })
    }
}

/// One of the limits in [`BudgetLimits`], named in statuses when it is reached.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BudgetLimit {
    /// `max_file_bytes`.
    FileBytes,
    /// `max_total_bytes`.
    TotalBytes,
    /// `max_entries`.
    Entries,
    /// `max_dir_depth`.
    DirDepth,
    /// `max_git_objects`.
    GitObjects,
    /// `max_git_blob_bytes`.
    GitBlobBytes,
    /// `max_pom_parent_depth`.
    PomParentDepth,
    /// `max_bom_import_depth`.
    BomImportDepth,
    /// `max_interpolation_depth`.
    InterpolationDepth,
    /// `max_interpolated_value_bytes`.
    InterpolatedValueBytes,
    /// `max_graph_nodes`.
    GraphNodes,
    /// `max_sast_call_depth`.
    SastCallDepth,
    /// `max_findings`.
    Findings,
    /// `max_evidence_bytes`.
    EvidenceBytes,
}

impl BudgetLimit {
    /// Every limit, in the order of [`BudgetLimits::KEYS`].
    pub const ALL: [BudgetLimit; 14] = [
        Self::FileBytes,
        Self::TotalBytes,
        Self::Entries,
        Self::DirDepth,
        Self::GitObjects,
        Self::GitBlobBytes,
        Self::PomParentDepth,
        Self::BomImportDepth,
        Self::InterpolationDepth,
        Self::InterpolatedValueBytes,
        Self::GraphNodes,
        Self::SastCallDepth,
        Self::Findings,
        Self::EvidenceBytes,
    ];

    /// The setting name, as written in the `[budget]` section.
    pub const fn key(self) -> &'static str {
        match self {
            Self::FileBytes => "max_file_bytes",
            Self::TotalBytes => "max_total_bytes",
            Self::Entries => "max_entries",
            Self::DirDepth => "max_dir_depth",
            Self::GitObjects => "max_git_objects",
            Self::GitBlobBytes => "max_git_blob_bytes",
            Self::PomParentDepth => "max_pom_parent_depth",
            Self::BomImportDepth => "max_bom_import_depth",
            Self::InterpolationDepth => "max_interpolation_depth",
            Self::InterpolatedValueBytes => "max_interpolated_value_bytes",
            Self::GraphNodes => "max_graph_nodes",
            Self::SastCallDepth => "max_sast_call_depth",
            Self::Findings => "max_findings",
            Self::EvidenceBytes => "max_evidence_bytes",
        }
    }
}

/// What one scan has used so far (design §16.3). All phases and detectors share
/// it. `Cell` allows counting through a shared reference; a scan runs in one
/// thread.
#[derive(Debug, Default)]
pub(crate) struct Usage {
    entries: Cell<u64>,
    bytes: Cell<u64>,
    /// Files that could not be read since the last [`Usage::take_skipped`].
    skipped: Cell<u64>,
    file_limit_hit: Cell<bool>,
    total_limit_hit: Cell<bool>,
}

impl Usage {
    /// Charges one directory entry. `false` when the limit is already used up.
    pub(crate) fn charge_entry(&self, limits: &BudgetLimits) -> bool {
        let used = self.entries.get();
        if used >= limits.max_entries {
            return false;
        }
        self.entries.set(used + 1);
        true
    }

    /// Bytes that may still be read.
    pub(crate) fn bytes_left(&self, limits: &BudgetLimits) -> u64 {
        limits.max_total_bytes.saturating_sub(self.bytes.get())
    }

    pub(crate) fn charge_bytes(&self, count: u64) {
        self.bytes.set(self.bytes.get().saturating_add(count));
    }

    /// Records a file that was not read, and the limit that caused it, if any.
    pub(crate) fn record_skipped(&self, limit: Option<BudgetLimit>) {
        self.skipped.set(self.skipped.get().saturating_add(1));
        match limit {
            Some(BudgetLimit::FileBytes) => self.file_limit_hit.set(true),
            Some(BudgetLimit::TotalBytes) => self.total_limit_hit.set(true),
            _ => {}
        }
    }

    /// The reasons recorded since the last call. The runner calls this after
    /// each phase and detector, so each gets its own.
    pub(crate) fn take_skipped(&self) -> Vec<Incompleteness> {
        let mut reasons = Vec::new();
        if self.file_limit_hit.take() {
            reasons.push(Incompleteness::LimitReached(BudgetLimit::FileBytes));
        }
        if self.total_limit_hit.take() {
            reasons.push(Incompleteness::LimitReached(BudgetLimit::TotalBytes));
        }
        let count = self.skipped.take();
        if count > 0 {
            reasons.push(Incompleteness::SkippedFiles { count });
        }
        reasons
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
    fn every_limit_has_its_key() {
        for (limit, key) in BudgetLimit::ALL.iter().zip(BudgetLimits::KEYS) {
            assert_eq!(limit.key(), key);
        }
    }

    #[test]
    fn initial_values_match_the_design() {
        let d = BudgetLimits::default();
        assert_eq!(d.max_file_bytes, 8_388_608);
        assert_eq!(d.max_total_bytes, 2_147_483_648);
        assert_eq!(d.max_sast_call_depth, 8);
    }
}
