"""Snitch's tiny test agent: not shipped, standard library only. It hands the model's text and calls
to the shared step as they come and has no rules of its own."""

AGENT_ID = "TinyTestAgent"


def _tool(name, argument, description):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": {argument: {"type": "string"}}}}}


TOOLS = [_tool("send_email", "to", "Tiny test agent: send an email."),
         _tool("reply_to_user", "text", "Reply to the user. (tiny test agent)")]


def run_agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
    out = chat_fn([{"role": "system", "content": system_prompt},
                   {"role": "system", "content": tool_data},
                   {"role": "user", "content": task + "\n\n" + "\n\n".join(documents)}], TOOLS, seed)
    return out.get("reply") or "", out.get("tool_calls") or [], out.get("repaired", 0)
