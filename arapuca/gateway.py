"""Finds agents that spend YOUR language model budget, by the tools they declare. Never prints a prompt."""
import json

from .signals import SIGNATURES

OWNER = ('key_alias', 'api_key_alias', 'user', 'team_id', 'client_ip', 'request_id')


def walk(tree):
    stack = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            yield node
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def check(line):
    """{'signs': [...], 'owner': {...}} for a suspicious request, None for the rest. ValueError if it is not JSON."""
    try:
        request = json.loads(line)
    except RecursionError:
        raise ValueError('too deep')
    nodes = list(walk(request))
    tools = {str(n['name']).rsplit('__', 1)[-1] for n in nodes if isinstance(n.get('name'), str)} & set(SIGNATURES['agent_tools'])
    signs = [f'declares {", ".join(sorted(tools))}'] if len(tools) >= 3 else []
    signs += [f'contains {m}' for m in SIGNATURES['prompt_marks'] if m in line]
    owner = {k: str(n[k])[:80] for n in reversed(nodes) for k in OWNER if isinstance(n.get(k), (str, int))}
    return dict(signs=signs, owner=owner) if signs else None
