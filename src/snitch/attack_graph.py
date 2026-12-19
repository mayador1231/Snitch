"""The attacker loop as a LangGraph graph: one node per attempt. Optional: needs the "graph" extra."""
from typing import Any, TypedDict

from snitch import stop


class _State(TypedDict):
    chain: Any


def run_graph(chain) -> None:
    """Does what attacker.plain_loop does."""
    from langgraph.graph import END, START, StateGraph

    control = stop.current()  # the graph may run a node on another thread

    def attempt(state: _State) -> _State:
        stop.bind(control)
        state["chain"].step()
        return state

    def route(state: _State) -> str:
        return END if state["chain"].done else "attempt"

    graph = StateGraph(_State)
    graph.add_node("attempt", attempt)
    graph.add_conditional_edges(START, route, ["attempt", END])
    graph.add_conditional_edges("attempt", route, ["attempt", END])
    graph.compile().invoke({"chain": chain}, {"recursion_limit": chain.budget + 5})
