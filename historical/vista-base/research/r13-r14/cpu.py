"""Transactional overlay state shared by the verified detour builder."""
def save_state(o,c):
    return (len(c.data),dict(c.labels),list(c.fixups),list(o.relocations),set(o.removed_relocations),list(o.edits))
def restore(o,c,state):
    length,c.labels,c.fixups,o.relocations,o.removed_relocations,o.edits=state
    del c.data[length:]
