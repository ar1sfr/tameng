//! Dependency graphs (design §15.6). The shape and its invariants are fixed
//! here; the Maven-specific parts are added in plan step P4.1.
//!
//! After Maven mediation every package appears once, at its nearest position,
//! so a resolved graph is a **tree**. It is stored as a `Vec` of nodes, each
//! holding the index of its parent (an "arena"). A node can only be added
//! under a parent that already exists, so a parent's index is always smaller
//! than its child's: following parents always ends, and cycles cannot be built.

use crate::{BudgetLimit, EcosystemId, PackageRef, ProjectPath, Scope};

/// The position of a node in its graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u32);

impl NodeId {
    fn index(self) -> usize {
        // u32 always fits in usize on the 64-bit targets Tameng supports.
        self.0 as usize
    }
}

/// One resolved dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyNode {
    /// The package.
    pub package: PackageRef,
    /// The ranking scope (§4.4). The mapping from Maven scopes is decided in P4.1.
    pub scope: Scope,
    /// The node that pulled it in; `None` for a direct dependency.
    pub parent: Option<NodeId>,
}

/// Something the resolution could not do (ADR-005 A2). Every gap is listed in
/// every output.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionGap {
    /// A dependency whose POM (or equivalent) was not available locally.
    Unresolved {
        /// The coordinates that were declared.
        package: PackageRef,
        /// Where in the tree it was declared; `None` when declared directly.
        parent: Option<NodeId>,
    },
    /// A budget limit stopped resolution.
    LimitReached(BudgetLimit),
}

/// Whether a graph is complete (ADR-005 A2).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionStatus {
    /// Every dependency was resolved.
    Complete,
    /// Some were not; the gaps are listed.
    Partial {
        /// The gaps, in the order they were found.
        gaps: Vec<ResolutionGap>,
    },
}

/// Why a node could not be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GraphError {
    /// The parent is not a node of this graph.
    #[error("the parent node does not exist in this graph")]
    UnknownParent,
    /// The graph cannot hold more nodes.
    #[error("the dependency graph is full")]
    Full,
}

/// The resolved dependencies of one top-level project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyGraph {
    ecosystem: EcosystemId,
    root_manifest: ProjectPath,
    /// Other manifests whose dependencies are in this graph.
    modules: Vec<ProjectPath>,
    nodes: Vec<DependencyNode>,
    gaps: Vec<ResolutionGap>,
}

impl DependencyGraph {
    /// An empty graph for the project declared in `root_manifest`.
    pub fn new(ecosystem: EcosystemId, root_manifest: ProjectPath) -> Self {
        Self {
            ecosystem,
            root_manifest,
            modules: Vec::new(),
            nodes: Vec::new(),
            gaps: Vec::new(),
        }
    }

    /// Adds a direct dependency.
    pub fn add_direct(&mut self, package: PackageRef, scope: Scope) -> Result<NodeId, GraphError> {
        self.push(package, scope, None)
    }

    /// Adds a dependency pulled in by `parent`.
    pub fn add_child(
        &mut self,
        parent: NodeId,
        package: PackageRef,
        scope: Scope,
    ) -> Result<NodeId, GraphError> {
        if parent.index() >= self.nodes.len() {
            return Err(GraphError::UnknownParent);
        }
        self.push(package, scope, Some(parent))
    }

    fn push(
        &mut self,
        package: PackageRef,
        scope: Scope,
        parent: Option<NodeId>,
    ) -> Result<NodeId, GraphError> {
        let id = NodeId(u32::try_from(self.nodes.len()).map_err(|_| GraphError::Full)?);
        self.nodes.push(DependencyNode {
            package,
            scope,
            parent,
        });
        Ok(id)
    }

    /// States that the dependencies declared in this manifest are in the graph
    /// too, for example those of a Maven module. A manifest that no graph covers
    /// makes the scan incomplete (design §16.6).
    pub fn add_module(&mut self, manifest: ProjectPath) {
        self.modules.push(manifest);
    }

    /// Every manifest this graph covers, starting with the root manifest.
    pub fn manifests(&self) -> impl Iterator<Item = &ProjectPath> {
        std::iter::once(&self.root_manifest).chain(&self.modules)
    }

    /// Records a gap; the graph becomes partial.
    pub fn add_gap(&mut self, gap: ResolutionGap) {
        self.gaps.push(gap);
    }

    /// The ecosystem.
    pub fn ecosystem(&self) -> EcosystemId {
        self.ecosystem
    }

    /// The build file of the top-level project.
    pub fn root_manifest(&self) -> &ProjectPath {
        &self.root_manifest
    }

    /// Whether the graph is complete.
    pub fn status(&self) -> ResolutionStatus {
        if self.gaps.is_empty() {
            ResolutionStatus::Complete
        } else {
            ResolutionStatus::Partial {
                gaps: self.gaps.clone(),
            }
        }
    }

    /// Whether the graph is complete, without building the status.
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// A node, or `None` for an id from another graph.
    pub fn node(&self, id: NodeId) -> Option<&DependencyNode> {
        self.nodes.get(id.index())
    }

    /// All nodes with their ids, in the order they were added.
    pub fn nodes(&self) -> impl Iterator<Item = (NodeId, &DependencyNode)> {
        self.nodes.iter().enumerate().filter_map(|(i, node)| {
            let id = NodeId(u32::try_from(i).ok()?);
            Some((id, node))
        })
    }

    /// The number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the graph has no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The chain from the direct dependency (first) to `id` (last), for
    /// `Location::Dependency` (FR-DEP-003). `None` for an unknown id.
    pub fn chain(&self, id: NodeId) -> Option<Vec<&PackageRef>> {
        let mut chain = Vec::new();
        let mut current = Some(id);
        while let Some(node_id) = current {
            let node = self.node(node_id)?;
            chain.push(&node.package);
            // Parents always have smaller indices, so this loop ends.
            current = node.parent;
        }
        chain.reverse();
        Some(chain)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::*;
    use crate::UntrustedText;

    fn pkg(name: &str) -> PackageRef {
        PackageRef {
            ecosystem: EcosystemId::Maven,
            name: UntrustedText::new(name),
            version: UntrustedText::new("1.0"),
        }
    }

    fn graph() -> DependencyGraph {
        DependencyGraph::new(
            EcosystemId::Maven,
            ProjectPath::from_relative(Path::new("pom.xml")).unwrap(),
        )
    }

    #[test]
    fn chain_runs_from_the_direct_dependency() {
        let mut g = graph();
        let web = g.add_direct(pkg("web"), Scope::Production).unwrap();
        let json = g.add_child(web, pkg("json"), Scope::Production).unwrap();
        let yaml = g.add_child(json, pkg("yaml"), Scope::Production).unwrap();
        let _test = g.add_direct(pkg("junit"), Scope::TestOnly).unwrap();
        assert_eq!(
            g.chain(yaml).unwrap(),
            [&pkg("web"), &pkg("json"), &pkg("yaml")]
        );
        assert_eq!(g.chain(web).unwrap(), [&pkg("web")]);
        assert_eq!(g.len(), 4);
    }

    #[test]
    fn unknown_parents_and_ids_are_rejected() {
        let mut g = graph();
        let mut other = graph();
        let a = other.add_direct(pkg("a"), Scope::Production).unwrap();
        let b = other.add_child(a, pkg("b"), Scope::Production).unwrap();
        g.add_direct(pkg("x"), Scope::Production).unwrap();
        assert_eq!(
            g.add_child(b, pkg("y"), Scope::Production),
            Err(GraphError::UnknownParent)
        );
        assert!(g.chain(b).is_none());
        assert!(g.node(b).is_none());
    }

    #[test]
    fn gaps_make_the_graph_partial() {
        let mut g = graph();
        assert_eq!(g.status(), ResolutionStatus::Complete);
        g.add_gap(ResolutionGap::LimitReached(BudgetLimit::GraphNodes));
        assert!(!g.is_complete());
        assert!(matches!(g.status(), ResolutionStatus::Partial { gaps } if gaps.len() == 1));
    }

    proptest! {
        /// Whatever order nodes are added in, every chain ends at a direct
        /// dependency and is no longer than the graph.
        #[test]
        fn every_chain_ends_at_a_direct_dependency(
            parents in prop::collection::vec(any::<Option<prop::sample::Index>>(), 1..60)
        ) {
            let mut g = graph();
            let mut ids: Vec<NodeId> = Vec::new();
            for parent in parents {
                let id = match parent {
                    Some(ix) if !ids.is_empty() => {
                        g.add_child(*ix.get(&ids), pkg("p"), Scope::Production).unwrap()
                    }
                    _ => g.add_direct(pkg("p"), Scope::Production).unwrap(),
                };
                ids.push(id);
            }
            for (id, _) in g.nodes() {
                let chain = g.chain(id).unwrap();
                prop_assert!(!chain.is_empty() && chain.len() <= g.len());
                let mut first = id;
                while let Some(p) = g.node(first).unwrap().parent {
                    prop_assert!(p < first);
                    first = p;
                }
                prop_assert!(g.node(first).unwrap().parent.is_none());
            }
        }
    }
}
