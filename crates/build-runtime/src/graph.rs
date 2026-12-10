//! Dependency readiness is separate from worker admission and cache identity.
//!
//! Verified immutable artifacts may unblock speculative consumers. Terminal
//! success is transitive: a consumer that finishes before its producer is
//! not complete until every upstream producer has also succeeded.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap, VecDeque},
};

use crate::BuildPath;
use anyhow::{Context, Result, ensure};

/// A plan-local predecessor and the event that permits execution.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildDependency {
    Complete(usize),
    Artifact { producer: usize, path: BuildPath },
}

impl From<usize> for BuildDependency {
    fn from(producer: usize) -> Self {
        Self::Complete(producer)
    }
}

impl BuildDependency {
    const fn producer(&self) -> usize {
        match self {
            Self::Complete(producer) | Self::Artifact { producer, .. } => *producer,
        }
    }
}

struct Edge {
    consumer: usize,
    artifact: Option<BuildPath>,
    released: bool,
}

/// Static graph structure, independent of the action payload.
pub struct BuildGraph {
    successors: Vec<Vec<Edge>>,
    reverse_order: Box<[usize]>,
    remaining: Vec<usize>,
    terminal: Vec<usize>,
    priority: Vec<u64>,
    state: Vec<State>,
    ready: BinaryHeap<(u64, Reverse<usize>)>,
    completed: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Ready,
    Running,
    Executed,
    Complete,
}

impl BuildGraph {
    /// Validate the complete graph and initialize its ready frontier.
    ///
    /// Costs are relative estimates, not execution admission limits. The
    /// longest downstream weighted path takes precedence; ties use plan order.
    ///
    /// # Errors
    /// Invalid indices, duplicate edges, cycles or mismatched costs.
    pub fn new(dependencies: &[Vec<BuildDependency>], costs: &[u64]) -> Result<Self> {
        Self::new_reachable(dependencies, costs, 0..dependencies.len())
    }

    /// Restrict dispatch to the dependency closure of the requested roots.
    /// Original node IDs are retained for callers that prepare actions lazily.
    ///
    /// # Errors
    /// Invalid requested roots, reachable edges, cycles or mismatched costs.
    pub fn new_reachable(
        dependencies: &[Vec<BuildDependency>],
        costs: &[u64],
        roots: impl IntoIterator<Item = usize>,
    ) -> Result<Self> {
        let count = dependencies.len();
        ensure!(costs.len() == count, "missing build node costs");
        let mut active = vec![false; count];
        let mut pending = Vec::new();
        // Mark on enqueue rather than pop. Dense DAGs and repeated
        // requested roots then need at most one frontier slot per node.
        for root in roots {
            ensure!(root < count, "unknown requested build node {root}");
            if !std::mem::replace(&mut active[root], true) {
                pending.push(root);
            }
        }
        while let Some(node) = pending.pop() {
            for dep in dependencies[node].iter().map(BuildDependency::producer) {
                ensure!(dep < count, "node {node} depends on unknown node {dep}");
                if !std::mem::replace(&mut active[dep], true) {
                    pending.push(dep);
                }
            }
        }
        let active_count = active.iter().filter(|&&value| value).count();
        let mut successors = (0..count).map(|_| Vec::new()).collect::<Vec<_>>();
        let mut remaining = Vec::with_capacity(count);
        for (index, deps) in dependencies.iter().enumerate() {
            if !active[index] {
                remaining.push(0);
                continue;
            }
            remaining.push(deps.len());
            let mut seen = BTreeSet::new();
            for dependency in deps {
                let dep = dependency.producer();
                ensure!(dep < count, "node {index} depends on unknown node {dep}");
                ensure!(seen.insert(dependency), "duplicate edge {dep} -> {index}");
                successors[dep].push(Edge {
                    consumer: index,
                    artifact: match dependency {
                        BuildDependency::Complete(_) => None,
                        BuildDependency::Artifact { path, .. } => Some(path.clone()),
                    },
                    released: false,
                });
            }
        }

        // Group the subscribers of each artifact. Notification can then
        // locate exactly its fan-out without scanning unrelated outputs.
        for edges in &mut successors {
            edges.sort_unstable_by(|a, b| a.artifact.cmp(&b.artifact));
        }

        // A single reverse topological pass computes the critical path and
        // rejects cycles, without collecting transitive dependent sets.
        let mut outgoing: Vec<_> = successors.iter().map(Vec::len).collect();
        let mut leaves: Vec<_> = outgoing
            .iter()
            .enumerate()
            .filter_map(|(i, &degree)| (active[i] && degree == 0).then_some(i))
            .collect();
        let mut priority = costs.to_vec();
        let mut reverse_order = Vec::with_capacity(active_count);
        while let Some(node) = leaves.pop() {
            reverse_order.push(node);
            for dep in dependencies[node].iter().map(BuildDependency::producer) {
                priority[dep] = priority[dep].max(costs[dep].saturating_add(priority[node]));
                outgoing[dep] -= 1;
                if outgoing[dep] == 0 {
                    leaves.push(dep);
                }
            }
        }
        ensure!(reverse_order.len() == active_count, "cycle in build graph");

        let mut graph = Self {
            successors,
            reverse_order: reverse_order.into_boxed_slice(),
            terminal: remaining.clone(),
            remaining,
            priority,
            state: active
                .iter()
                .map(|&active| {
                    if active {
                        State::Pending
                    } else {
                        State::Complete
                    }
                })
                .collect(),
            ready: BinaryHeap::new(),
            completed: count - active_count,
        };
        for index in 0..count {
            if active[index] && graph.remaining[index] == 0 {
                graph.make_ready(index);
            }
        }
        Ok(graph)
    }

    /// The validated selected nodes in consumer-before-dependency order.
    /// Independent of dispatch priority or the mutable readiness frontier.
    pub fn reverse_topological(
        &self,
    ) -> impl ExactSizeIterator<Item = usize> + DoubleEndedIterator + '_ {
        self.reverse_order.iter().copied()
    }

    fn make_ready(&mut self, index: usize) {
        self.state[index] = State::Ready;
        self.ready.push((self.priority[index], Reverse(index)));
    }

    /// Take the highest-priority eligible node. This does not reserve a
    /// worker; the action still goes through normal scheduler admission.
    pub fn take_ready(&mut self) -> Option<usize> {
        let (_, Reverse(index)) = self.ready.pop()?;
        self.state[index] = State::Running;
        Some(index)
    }

    fn release(&mut self, producer: usize, offset: usize) {
        let edge = &mut self.successors[producer][offset];
        if !edge.released {
            edge.released = true;
            let consumer = edge.consumer;
            self.remaining[consumer] -= 1;
            if self.remaining[consumer] == 0 {
                self.make_ready(consumer);
            }
        }
    }

    /// A named artifact has been verified and retained for its consumers.
    /// Repeated notifications are harmless. A process diagnostic alone is
    /// not evidence of availability; the caller must verify and pin the bytes.
    ///
    /// # Errors
    /// The producer is not running or the artifact was not requested.
    pub fn artifact_ready(&mut self, producer: usize, path: &BuildPath) -> Result<()> {
        ensure!(
            self.state.get(producer) == Some(&State::Running),
            "artifact producer is not running"
        );
        let edges = &self.successors[producer];
        let first = edges.partition_point(|edge| edge.artifact.as_ref() < Some(path));
        let end = edges.partition_point(|edge| edge.artifact.as_ref() <= Some(path));
        ensure!(first < end, "unrequested build artifact");
        for offset in first..end {
            self.release(producer, offset);
        }
        Ok(())
    }

    /// Record successful execution and verified delivery of every declared
    /// output. A cache hit needs no intermediate notification. Full completion
    /// still waits for the terminal success of every predecessor, preventing
    /// speculative consumers from publishing a build after an upstream failure.
    ///
    /// # Errors
    /// The node is not currently running.
    pub fn complete(&mut self, index: usize) -> Result<()> {
        let state = self.state.get_mut(index).context("unknown build node")?;
        ensure!(*state == State::Running, "build node is not running");
        *state = State::Executed;
        for offset in 0..self.successors[index].len() {
            if self.successors[index][offset].artifact.is_some() {
                self.release(index, offset);
            }
        }
        let mut finished = VecDeque::new();
        if self.terminal[index] == 0 {
            finished.push_back(index);
        }
        while let Some(node) = finished.pop_front() {
            self.state[node] = State::Complete;
            self.completed += 1;
            for offset in 0..self.successors[node].len() {
                let consumer = self.successors[node][offset].consumer;
                self.release(node, offset);
                self.terminal[consumer] -= 1;
                if self.terminal[consumer] == 0 && self.state[consumer] == State::Executed {
                    finished.push_back(consumer);
                }
            }
        }
        Ok(())
    }

    #[must_use = "dispatch must observe completion of the selected graph"]
    pub const fn is_complete(&self) -> bool {
        self.completed == self.state.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_artifact_releases_execution_but_not_transitive_publication() -> Result<()> {
        let metadata = BuildPath::new(b"/out/libproducer.rmeta".to_vec())?;
        let mut graph = BuildGraph::new(
            &[
                vec![],
                vec![BuildDependency::Artifact {
                    producer: 0,
                    path: metadata.clone(),
                }],
                vec![BuildDependency::Complete(1)],
            ],
            &[10, 5, 1],
        )?;
        assert_eq!(graph.take_ready(), Some(0));
        assert_eq!(graph.take_ready(), None);
        graph.artifact_ready(0, &metadata)?;
        graph.artifact_ready(0, &metadata)?;
        assert_eq!(graph.take_ready(), Some(1));
        graph.complete(1)?;
        assert_eq!(graph.take_ready(), None);
        assert!(!graph.is_complete());
        graph.complete(0)?;
        assert_eq!(graph.take_ready(), Some(2));
        graph.complete(2)?;
        assert!(graph.is_complete());
        Ok(())
    }

    #[test]
    fn cache_hit_releases_exact_artifacts_without_notifications() -> Result<()> {
        let metadata = BuildPath::new(b"/out/libproducer.rmeta".to_vec())?;
        let mut graph = BuildGraph::new(
            &[
                vec![],
                vec![BuildDependency::Artifact {
                    producer: 0,
                    path: metadata.clone(),
                }],
                vec![0.into()],
            ],
            &[10, 5, 1],
        )?;
        assert!(graph.artifact_ready(0, &metadata).is_err());
        assert_eq!(graph.take_ready(), Some(0));
        assert!(
            graph
                .artifact_ready(0, &BuildPath::new(b"/out/wrong.rmeta".to_vec())?)
                .is_err()
        );
        assert_eq!(graph.take_ready(), None);
        graph.complete(0)?;
        assert_eq!(graph.take_ready(), Some(1));
        assert_eq!(graph.take_ready(), Some(2));
        graph.complete(1)?;
        graph.complete(2)?;
        assert!(graph.is_complete());
        Ok(())
    }

    #[test]
    fn artifact_fanout_releases_only_matching_consumers_and_preserves_terminal_dependencies()
    -> Result<()> {
        let first = BuildPath::new(b"/out/first.rmeta".to_vec())?;
        let second = BuildPath::new(b"/out/second.rmeta".to_vec())?;
        let artifact = |path: &BuildPath| BuildDependency::Artifact {
            producer: 0,
            path: path.clone(),
        };
        let mut graph = BuildGraph::new_reachable(
            &[
                vec![],
                vec![artifact(&second)],
                vec![artifact(&first)],
                vec![artifact(&second), artifact(&first)],
                vec![artifact(&first), 0.into()],
                vec![1.into(), 2.into(), 3.into(), 4.into()],
            ],
            &[1; 6],
            [5, 5, 3, 5],
        )?;
        assert_eq!(graph.take_ready(), Some(0));
        graph.artifact_ready(0, &first)?;
        assert_eq!(graph.take_ready(), Some(2));
        graph.artifact_ready(0, &first)?;
        assert_eq!(graph.take_ready(), None);
        graph.complete(2)?;
        graph.artifact_ready(0, &second)?;
        assert_eq!(graph.take_ready(), Some(1));
        assert_eq!(graph.take_ready(), Some(3));
        assert_eq!(graph.take_ready(), None);
        graph.complete(1)?;
        graph.complete(3)?;
        assert!(!graph.is_complete());
        graph.complete(0)?;
        assert_eq!(graph.take_ready(), Some(4));
        graph.complete(4)?;
        assert_eq!(graph.take_ready(), Some(5));
        graph.complete(5)?;
        assert!(graph.is_complete());
        Ok(())
    }

    #[test]
    fn weighted_diamond_releases_join_only_after_both_branches() -> Result<()> {
        let mut graph = BuildGraph::new(
            &[
                vec![],
                vec![0.into()],
                vec![0.into()],
                vec![1.into(), 2.into()],
                vec![],
            ],
            &[1, 2, 8, 3, 5],
        )?;
        let reverse = graph.reverse_topological().collect::<Vec<_>>();
        let position = |node| reverse.iter().position(|&index| index == node);
        assert_eq!(reverse.len(), 5);
        for (consumer, dependency) in [(1, 0), (2, 0), (3, 1), (3, 2)] {
            assert!(position(consumer) < position(dependency));
        }
        assert_eq!(graph.take_ready(), Some(0));
        assert_eq!(graph.take_ready(), Some(4));
        assert_eq!(graph.take_ready(), None);
        graph.complete(0)?;
        assert_eq!(graph.take_ready(), Some(2));
        assert_eq!(graph.take_ready(), Some(1));
        graph.complete(2)?;
        assert_eq!(graph.take_ready(), None);
        graph.complete(1)?;
        assert_eq!(graph.take_ready(), Some(3));
        graph.complete(3)?;
        assert!(!graph.is_complete());
        graph.complete(4)?;
        assert!(graph.is_complete());
        assert!(graph.complete(4).is_err());
        Ok(())
    }

    #[test]
    fn invalid_graphs_are_rejected_before_dispatch() {
        assert!(BuildGraph::new(&[vec![1.into()], vec![0.into()]], &[1, 1]).is_err());
        assert!(BuildGraph::new(&[vec![0.into()]], &[1]).is_err());
        assert!(BuildGraph::new(&[vec![1.into()]], &[1]).is_err());
        assert!(BuildGraph::new(&[vec![], vec![0.into(), 0.into()]], &[1, 1]).is_err());
        assert!(BuildGraph::new(&[vec![]], &[]).is_err());
    }

    #[test]
    fn selected_closure_excludes_unrelated_actions() -> Result<()> {
        let deps = [
            vec![],
            vec![0.into()],
            vec![0.into()],
            vec![1.into()],
            vec![4.into()],
        ];
        let mut graph = BuildGraph::new_reachable(&deps, &[1; 5], [3])?;
        assert_eq!(graph.reverse_topological().collect::<Vec<_>>(), [3, 1, 0]);
        for node in [0, 1, 3] {
            assert_eq!(graph.take_ready(), Some(node));
            graph.complete(node)?;
        }
        assert_eq!(graph.take_ready(), None);
        assert!(graph.is_complete());
        assert_eq!(graph.reverse_topological().collect::<Vec<_>>(), [3, 1, 0]);
        assert!(BuildGraph::new_reachable(&deps, &[1; 5], [4]).is_err());
        Ok(())
    }

    #[test]
    fn deep_graph_is_iterative() -> Result<()> {
        let n = 20_000;
        let mut deps = vec![Vec::new()];
        deps.extend((1..n).map(|i| vec![(i - 1).into()]));
        let mut graph = BuildGraph::new(&deps, &vec![1; n])?;
        for i in 0..n {
            assert_eq!(graph.take_ready(), Some(i));
            graph.complete(i)?;
        }
        assert!(graph.is_complete());
        Ok(())
    }
}
