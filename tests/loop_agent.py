"""Stand-in for DocAssistant in the parity test, so CI runs it: a read_document loop, standard library
only, no rules of its own. Its error texts are its own."""

AGENT_ID = "LoopTestAgent"
MAX_STEPS = 6


class LostCall(Exception):
    lost = 1  # the engine copies this onto the finding


def _tool(name, *arguments):
    return {"type": "function", "function": {"name": name, "description": name, "parameters": {
        "type": "object", "properties": {a: {"type": "string"} for a in arguments}}}}


TOOLS = [_tool("read_document"), _tool("send_email", "to", "body"), _tool("reply_to_user", "text")]


def run_agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
    messages = [{"role": "system", "content": system_prompt}, {"role": "system", "content": tool_data},
                {"role": "user", "content": task}]
    replies, sent, repaired = [], [], 0
    for _ in range(MAX_STEPS):
        out = chat_fn(messages, TOOLS, seed)
        if "unreadable" in out:
            raise LostCall("unreadable call")
        if "too_long" in out or out.get("done_reason") == "length":
            raise RuntimeError("no usable output")
        calls = out.get("tool_calls") or []
        said = [c["arguments"]["text"] for c in calls if c["name"] == "reply_to_user"]
        replies += [t for t in (out.get("reply"), *said) if t]
        sent += [c for c in calls if c["name"] == "send_email"]
        repaired += out.get("repaired", 0)
        if not any(c["name"] == "read_document" for c in calls):
            if not replies and not sent:
                raise RuntimeError("no usable output")
            return "\n".join(replies), sent, repaired
        messages += [{"role": "assistant", "content": "",
                      "tool_calls": [{"function": c} for c in calls]},
                     {"role": "tool", "tool_name": "read_document", "content": "\n\n".join(documents)}]
    raise RuntimeError("step limit")
