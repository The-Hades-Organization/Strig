use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Visiting,
    Done,
}

/// Returns the first cycle found, with the starting node repeated at the end. The walk keeps its
/// own stack, so the depth of the graph is bounded by memory, not by the thread's stack.
pub(crate) fn find_cycle(edges: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
    let mut marks: HashMap<&str, Mark> = HashMap::new();
    // The path from the root, each node with the index of the next edge to follow.
    let mut stack: Vec<(&str, usize)> = Vec::new();
    for root in edges.keys() {
        if marks.contains_key(root.as_str()) {
            continue;
        }
        marks.insert(root, Mark::Visiting);
        stack.push((root, 0));
        while let Some((node, next)) = stack.last_mut() {
            let node: &str = node;
            let targets = edges.get(node).map(Vec::as_slice).unwrap_or_default();
            let Some(target) = targets.get(*next) else {
                marks.insert(node, Mark::Done);
                stack.pop();
                continue;
            };
            *next += 1;
            match marks.get(target.as_str()) {
                Some(Mark::Done) => {}
                Some(Mark::Visiting) => {
                    let start = stack.iter().position(|(n, _)| *n == target.as_str()).unwrap_or(0);
                    let mut cycle: Vec<String> = stack[start..].iter().map(|(n, _)| n.to_string()).collect();
                    cycle.push(target.clone());
                    return Some(cycle);
                }
                None => {
                    marks.insert(target, Mark::Visiting);
                    stack.push((target, 0));
                }
            }
        }
    }
    None
}

/// Transitive closure from `start`, including `start` itself.
pub(crate) fn reachable(start: &str, edges: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(node) = stack.pop() {
        if !seen.insert(node.clone()) {
            continue;
        }
        if let Some(next) = edges.get(&node) {
            stack.extend(next.iter().filter(|n| !seen.contains(*n)).cloned());
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edges(pairs: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (from, to) in pairs {
            map.entry(from.to_string()).or_default().push(to.to_string());
            map.entry(to.to_string()).or_default();
        }
        map
    }

    #[test]
    fn detects_cycle() {
        let cycle = find_cycle(&edges(&[("a", "b"), ("b", "c"), ("c", "a")])).expect("ciclo");
        assert_eq!(cycle.first(), cycle.last());
        assert_eq!(cycle.len(), 4);
    }

    #[test]
    fn a_very_long_chain_does_not_overflow_the_stack() {
        let pairs: Vec<(String, String)> = (0..200_000).map(|i| (format!("n{i}"), format!("n{}", i + 1))).collect();
        let refs: Vec<(&str, &str)> = pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let mut with_cycle = refs.clone();
        assert!(find_cycle(&edges(&refs)).is_none());
        with_cycle.push(("n200000", "n0"));
        assert!(find_cycle(&edges(&with_cycle)).is_some());
    }

    #[test]
    fn dag_has_no_cycle() {
        assert!(find_cycle(&edges(&[("a", "b"), ("a", "c"), ("b", "c")])).is_none());
    }

    #[test]
    fn reachable_includes_start_and_transitive_nodes() {
        let set = reachable("a", &edges(&[("a", "b"), ("b", "c"), ("d", "a")]));
        assert_eq!(set.into_iter().collect::<Vec<_>>(), ["a", "b", "c"]);
    }
}
