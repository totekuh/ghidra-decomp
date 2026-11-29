"""Callgraph algorithms and Mermaid rendering."""

from ghidra_decomp.decompiler.graph.callgraph import (
    callgraph_predecessors,
    callgraph_successors,
    condense_graph,
    find_all_paths,
    find_endpoints,
    is_reachable,
    neighborhood_bfs,
    resolve_function,
)
from ghidra_decomp.decompiler.graph.mermaid import (
    mermaid_escape,
    mermaid_node_id,
    render_mermaid_condensed,
    render_mermaid_function,
    render_mermaid_neighborhood,
    render_mermaid_paths,
    render_mermaid_whole,
)

__all__ = [
    "callgraph_predecessors",
    "callgraph_successors",
    "condense_graph",
    "find_all_paths",
    "find_endpoints",
    "is_reachable",
    "mermaid_escape",
    "mermaid_node_id",
    "neighborhood_bfs",
    "render_mermaid_condensed",
    "render_mermaid_function",
    "render_mermaid_neighborhood",
    "render_mermaid_paths",
    "render_mermaid_whole",
    "resolve_function",
]
