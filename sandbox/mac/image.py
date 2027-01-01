#!/usr/bin/env python3
"""Makes a read-only disk image (EROFS, not compressed) from a tar file, with the owners and
permissions of the tar. The same tar always gives the same image. No root, no other tools.
usage: image.py SYSTEM.tar IMAGE [PATH=FILE ...]      adds FILE as /PATH, executable
"""
import stat, struct, sys, tarfile

BLOCK = 4096
KINDS = {stat.S_IFREG: 1, stat.S_IFDIR: 2, stat.S_IFLNK: 7}


class Node:
    def __init__(self, mode, uid=0, gid=0, data=b""):
        self.mode, self.uid, self.gid, self.data = mode, uid, gid, data
        self.children, self.links, self.number, self.block = {}, 0, 0, 0


def read(path, extra):
    root = Node(stat.S_IFDIR | 0o755)

    def find(name):
        node = root
        for part in name:
            node = node.children.setdefault(part, Node(stat.S_IFDIR | 0o755))
        return node

    def parts(name):
        out = [p for p in name.split("/") if p not in ("", ".")]
        if ".." in out:
            sys.exit(f"not a clean path: {name}")
        return out

    with tarfile.open(path) as tar:
        for m in tar:
            name = parts(m.name)
            if m.isdir():
                node = find(name)
                node.mode, node.uid, node.gid = stat.S_IFDIR | m.mode & 0o7777, m.uid, m.gid
                continue
            if m.islnk():
                node = find(parts(m.linkname))
            elif m.issym():
                node = Node(stat.S_IFLNK | 0o777, m.uid, m.gid, m.linkname.encode(errors="surrogateescape"))
            elif m.isreg():
                node = Node(stat.S_IFREG | m.mode & 0o7777, m.uid, m.gid, tar.extractfile(m).read())
            else:
                continue  # devices: /dev is made by the kernel
            find(name[:-1]).children[name[-1]] = node
    for word in extra:
        name, _, file = word.partition("=")
        *above, last = parts(name)
        with open(file, "rb") as f:
            find(above).children[last] = Node(stat.S_IFREG | 0o755, data=f.read())
    return root


def directory(node, parent):
    """Sorted entries in blocks; each block has its table first, then the names."""
    names = {b".": node, b"..": parent, **{k.encode(errors="surrogateescape"): v for k, v in node.children.items()}}
    blocks, size = [[]], 0
    for item in sorted(names.items()):
        need = 12 + len(item[0])
        if size + need > BLOCK:
            blocks.append([])
            size = 0
        blocks[-1].append(item)
        size += need
    out = b""
    for entries in blocks:
        at, table = 12 * len(entries), b""
        for name, n in entries:
            table += struct.pack("<QHBB", n.number * 2, at, KINDS[stat.S_IFMT(n.mode)], 0)
            at += len(name)
        out += (table + b"".join(name for name, _ in entries)).ljust(BLOCK, b"\0")
    return out


def write(root, path):
    nodes, parents, queue = [], {}, [(root, root)]
    for node, parent in queue:
        node.links += 1
        if node.links == 1:
            node.number = len(nodes)
            nodes.append(node)
            parents[id(node)] = parent
            queue += [(c, node) for _, c in sorted(node.children.items())]
    for n in nodes:
        if stat.S_ISDIR(n.mode):
            n.data = directory(n, parents[id(n)])
            n.links = 2 + sum(stat.S_ISDIR(c.mode) for c in n.children.values())
    blocks = lambda size: (size + BLOCK - 1) // BLOCK
    at = 1 + blocks(64 * len(nodes))
    for n in nodes:
        n.block = at
        at += blocks(len(n.data))
    with open(path, "wb") as f:
        f.write(bytes(1024) + struct.pack(
            "<IIIBBHQQIIII16s16sIHHHBBIQ24x", 0xE0F5E1E2, 0, 0, 12, 0, 0, len(nodes), 0, 0, at, 1, 0,
            b"", b"thrianta", 0, 0, 0, 0, 0, 0, 0, 0))
        f.seek(BLOCK)
        for n in nodes:
            f.write(struct.pack("<HHHHQIIIIQII16x", 1, 0, n.mode, 0, len(n.data), n.block, n.number + 1,
                                n.uid, n.gid, 0, 0, n.links))
        for n in nodes:
            f.seek(n.block * BLOCK)
            f.write(n.data)
        f.truncate(at * BLOCK)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    write(read(sys.argv[1], sys.argv[3:]), sys.argv[2])
