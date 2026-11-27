"""Shared lifetime-aware entry seeds and spill locations for pointer analysis."""
from .ir import Instruction, ObjectCandidate, Operand


class PointerRef(tuple):
    """Current affine offset plus the field origin preceding dynamic arithmetic."""
    def __new__(cls, object_id, offset, dynamic, anchor=None, step_origin=None):
        value = super().__new__(cls, (object_id, offset, dynamic))
        value.anchor = offset if anchor is None else anchor
        value.step_origin = value.anchor if step_origin is None else step_origin
        return value


def derived(ref, offset, dynamic, anchor=None):
    explicit_origin = anchor is not None
    if anchor is None:
        anchor = getattr(ref, "anchor", ref[1]) if ref[2] or dynamic else offset
    return PointerRef(ref[0], offset, dynamic, anchor,
                      anchor if explicit_origin else getattr(ref, "step_origin", ref[1]))


def field_anchor(operand, aliases, offset):
    ref = aliases.get(operand.mem_base)
    if ref is None:
        return offset
    if ref[2]:
        return getattr(ref, "anchor", ref[1])
    if operand.mem_index is not None:
        return ref[1] if ref[1] else offset
    return offset


def stack_key(operand: Operand) -> str | None:
    if operand.is_memory and operand.mem_base in {"rbp", "rsp"} and operand.mem_index is None:
        return f"[{operand.mem_base}{operand.mem_disp:+d}]"
    return None


def heap_member_key(operand: Operand, aliases: dict, objects: list[ObjectCandidate]) -> str | None:
    if (not operand.is_memory or operand.mem_base is None or
            operand.mem_index is not None or operand.size != 8):
        return None
    from .object_recovery import _canonical_reg
    owner = aliases.get(_canonical_reg(operand.mem_base))
    if owner is None or owner[2] or not isinstance(owner[0], str):
        return None
    offset = owner[1] + operand.mem_disp
    for obj in objects:
        if (obj.id == owner[0] and obj.kind == "heap" and obj.size is not None and
                0 <= offset and offset + 8 <= obj.size):
            return f"heapmember:{obj.id}:{offset}"
    return None


def clear_heap_members(aliases: dict) -> None:
    for key in list(aliases):
        if key.startswith("heapmember:"):
            aliases.pop(key, None)


def known_heap_pointer(value, objects: list[ObjectCandidate]) -> bool:
    return (value is not None and isinstance(value[0], str) and
            value[1] == 0 and not value[2] and
            any(obj.id == value[0] and obj.kind == "heap" for obj in objects))


def object_ids(ref):
    return ref[0] if isinstance(ref[0], frozenset) else frozenset((ref[0],))


def ref_matches(ref, object_id):
    return ref is not None and object_id in object_ids(ref)


def entry_aliases(objects: list[ObjectCandidate], group: list[Instruction]) -> dict:
    from .object_recovery import _canonical_reg
    sites = {ins.address for ins in group if ins.mnemonic == "call"}
    state = {}
    for obj in objects:
        if obj.kind == "heap" and obj.id.startswith("heaparg:"):
            reg = obj.id.split(":")[2]
            state[reg] = PointerRef(obj.id, 0, False)
            continue
        if obj.kind != "heap" or obj.allocation_site in sites:
            continue
        reg = _canonical_reg(obj.base_expr)
        if reg and not obj.base_expr.startswith("["):
            state[reg] = PointerRef(obj.id, 0, False)
    return state


def _signature(ref):
    return (*ref, getattr(ref, "anchor", ref[1]), getattr(ref, "step_origin", ref[1]))


def _meet(states, forward_states=(), objects=()):
    if not states:
        return {}
    result = {}
    object_map = {obj.id: obj for obj in objects}
    for key in states[0]:
        values = [state.get(key) for state in states]
        if any(value is None for value in values):
            continue
        first = values[0]
        if all(_signature(value) == _signature(first) for value in values):
            result[key] = first
        elif (len({(value[1], value[2], getattr(value, "anchor", value[1]),
                    getattr(value, "step_origin", value[1])) for value in values}) == 1):
            ids = frozenset().union(*(object_ids(value) for value in values))
            candidates = [object_map.get(object_id) for object_id in ids]
            if (len(ids) <= 8 and all(candidate is not None and candidate.kind == "heap" and
                                      candidate.size is not None for candidate in candidates)
                    and len({(candidate.function, candidate.size) for candidate in candidates}) == 1):
                result[key] = PointerRef(ids, first[1], first[2],
                                         getattr(first, "anchor", first[1]),
                                         getattr(first, "step_origin", first[1]))
        elif (all(value[0] == first[0] and getattr(value, "anchor", value[1]) ==
                  getattr(first, "anchor", first[1]) for value in values)
              and any(value[2] for value in values)):
            # Widen an advancing cursor, never two distinct field origins.
            anchor = getattr(first, "anchor", first[1])
            result[key] = PointerRef(first[0], anchor, True, anchor)
        elif forward_states:
            initial = [state.get(key) for state in forward_states]
            if (all(value is not None for value in initial)
                    and all(_signature(value) == _signature(initial[0]) for value in initial)
                    and all(value[0] == initial[0][0] and
                            (_signature(value) == _signature(initial[0]) or
                             getattr(value, "step_origin", value[1]) == initial[0][1])
                            for value in values)):
                # Constant increments on a backedge retain the pre-loop origin;
                # LEA field selection resets step_origin and cannot use this rule.
                anchor = getattr(initial[0], "anchor", initial[0][1])
                result[key] = PointerRef(first[0], anchor, True, anchor)
    return result


def instruction_states(objects, group, transfer, call_names=None):
    """Must-provenance before each reachable instruction, including backedges.

    Unvisited predecessors start at lattice top. Reprocessing a node after a
    backedge arrives removes aliases that were valid only on its first visit.
    """
    from collections import deque
    from .disasm import build_cfg
    from .object_recovery import _canonical_reg
    import networkx as nx

    if not group:
        return {}
    graph = build_cfg(group)
    by_address = {ins.address: ins for ins in group}
    entry = min(by_address)
    dominators = nx.immediate_dominators(graph, entry)
    dominators[entry] = entry
    children = {node: [] for node in dominators}
    for node, parent in dominators.items():
        if node != parent:
            children[parent].append(node)
    intervals = {}
    clock = 0
    stack = [(entry, False)]
    while stack:
        node, leaving = stack.pop()
        if leaving:
            intervals[node][1] = clock
        else:
            intervals[node] = [clock, 0]
            clock += 1
            stack.append((node, True))
            stack.extend((child, False) for child in children[node])
    def backedge(pred, node):
        return (pred in intervals and intervals[node][0] <= intervals[pred][0]
                and intervals[pred][1] <= intervals[node][1])
    cyclic = {node for component in nx.strongly_connected_components(graph)
              if len(component) > 1 for node in component}
    seeds = entry_aliases(objects, group)
    incoming, outgoing = {}, {}
    pending = deque([entry])
    queued = {entry}
    visits = 0
    while pending:
        address = pending.popleft()
        queued.discard(address)
        predecessors = [outgoing[p] for p in graph.predecessors(address) if p in outgoing]
        forward = [outgoing[p] for p in graph.predecessors(address) if p in outgoing and not backedge(p, address)]
        if address == entry:
            predecessors.append(seeds)
        state = _meet(predecessors, forward if any(backedge(p, address) for p in graph.predecessors(address)) else (), objects)
        incoming[address] = state
        after = dict(state)
        instruction = by_address[address]
        transfer(after, objects, instruction)
        if (instruction.mnemonic == "call" and call_names is not None and
                call_names.get(address) in {"memcpy", "memmove", "memset", "strcpy", "strncpy", "memcpy_chk"} and
                "rdi" in state):
            after["rax"] = state["rdi"]
        explicit = instruction.operands[0] if instruction.operands else None
        destination = _canonical_reg(explicit.reg) if explicit and explicit.kind == "reg" else None
        if address in cyclic and destination in after and len(instruction.operands) > 1:
            src = instruction.operands[1]
            source_reg = None
            if instruction.mnemonic in {"add", "sub"} and src.kind == "imm":
                source_reg = destination
            elif instruction.mnemonic == "lea" and src.is_memory and not src.mem_index and 0 < abs(src.mem_disp) <= 16:
                source_reg = _canonical_reg(src.mem_base)
            if source_reg in state:
                after[destination] = PointerRef(*after[destination],
                    anchor=getattr(after[destination], "anchor", after[destination][1]),
                    step_origin=getattr(state[source_reg], "anchor", state[source_reg][1]))
        for register in instruction.registers_written:
            canonical = _canonical_reg(register)
            if canonical != destination and not (instruction.mnemonic == "call" and canonical == "rax"):
                after.pop(canonical, None)
        changed = address not in outgoing or {
            k: _signature(v) for k, v in after.items()
        } != {k: _signature(v) for k, v in outgoing[address].items()}
        outgoing[address] = after
        visits += 1
        if visits > max(256, len(group) * 64):
            # A budget failure must not retain an optimistic, first-visit state.
            return {ins.address: {} for ins in group}
        if changed:
            for successor in graph.successors(address):
                if successor not in queued:
                    pending.append(successor)
                    queued.add(successor)
    return incoming
