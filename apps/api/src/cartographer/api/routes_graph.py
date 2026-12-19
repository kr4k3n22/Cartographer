"""Investigation graph: expand a node into the records around it, and find a path between two.

Read-only. Every edge says whether it rests on observed records, an analyst assertion or an
inference, so the graph never presents a guess as an observation.
"""

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import GraphEdgeOut, GraphExpansion, GraphNodeOut, GraphPath
from cartographer.core import graph

router = APIRouter(tags=["graph"])

NodeKey = Annotated[str, Query(min_length=3, max_length=520)]


@router.get("/workspaces/{workspace_id}/graph/expand", response_model=GraphExpansion)
def expand_node(access: CanRead, db: Db, node: NodeKey) -> GraphExpansion:
    try:
        ex = graph.expand(db, access.id, node)
    except graph.GraphError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e)) from e
    return GraphExpansion(
        node=GraphNodeOut(**asdict(ex.node)),
        nodes=[GraphNodeOut(**asdict(n)) for n in ex.nodes],
        edges=[GraphEdgeOut(**asdict(e)) for e in ex.edges],
        truncated=ex.truncated,
    )


@router.get("/workspaces/{workspace_id}/graph/path", response_model=GraphPath)
def find_path(
    access: CanRead,
    db: Db,
    source: NodeKey,
    target: NodeKey,
    max_depth: Annotated[int, Query(ge=1, le=6)] = 4,
) -> GraphPath:
    """Shortest chain of edges between two nodes, ignoring direction, within ``max_depth`` hops.
    The search stops after a fixed number of expansions, so "not found" means not found within
    that limit, not that no connection exists."""
    try:
        result = graph.shortest_path(db, access.id, source, target, max_depth=max_depth)
    except graph.GraphError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e)) from e
    if result is None:
        return GraphPath(found=False, nodes=[], edges=[], expanded=0, max_depth=max_depth)
    nodes, edges, expanded = result
    return GraphPath(
        found=True,
        nodes=[GraphNodeOut(**asdict(n)) for n in nodes],
        edges=[GraphEdgeOut(**asdict(e)) for e in edges],
        expanded=expanded,
        max_depth=max_depth,
    )
