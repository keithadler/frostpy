"""The capability taxonomy: what a Python program can reach for.

Codes are `family.member`. A policy may name a family (`may use the network`)
or a single member (`network.socket`). Keep FAMILIES and MEMBER_CODES in step
with the recognizers - test_capabilities.py enforces it.
"""

FAMILIES: tuple[str, ...] = (
    "codegen",
    "process",
    "network",
    "filesystem",
    "deserialize",
    "importing",
    "native",
    "env",
)

MEMBER_CODES: tuple[str, ...] = (
    # codegen: turning data into code
    "codegen.eval",
    "codegen.exec",
    "codegen.compile",
    # process: running something else
    "process.subprocess",
    "process.system",
    "process.spawn",
    # network: reaching off the machine
    "network.socket",
    "network.http",
    "network.urlopen",
    # filesystem: reading and writing outside memory
    "filesystem.open",
    "filesystem.remove",
    "filesystem.write",
    # deserialize: trusting bytes enough to build objects from them
    "deserialize.pickle",
    "deserialize.marshal",
    "deserialize.yaml",
    "deserialize.shelve",
    # importing: choosing code at runtime
    "importing.dynamic",
    # native: leaving the interpreter's safety
    "native.ctypes",
    # env: the ambient world
    "env.read",
    "env.write",
)

KNOWN_CODES: frozenset[str] = frozenset(FAMILIES) | frozenset(MEMBER_CODES)

#: Plain-English phrases a policy author may write, mapped to a code.
CAPABILITY_PHRASES: dict[str, str] = {
    "everything": "*",
    # codegen
    "code generation": "codegen",
    "eval": "codegen",
    # process
    "subprocesses": "process",
    "running programs": "process",
    "shell commands": "process.system",
    # network
    "the network": "network",
    "network": "network",
    "http requests": "network.http",
    "sockets": "network.socket",
    # filesystem
    "the file system": "filesystem",
    "file access": "filesystem",
    "deleting files": "filesystem.remove",
    # deserialize
    "pickle": "deserialize.pickle",
    "unpickling": "deserialize.pickle",
    "deserialization": "deserialize",
    "yaml loading": "deserialize.yaml",
    # importing
    "dynamic imports": "importing.dynamic",
    # native
    "native code": "native.ctypes",
    "ctypes": "native.ctypes",
    # env
    "environment variables": "env",
    "reading the environment": "env.read",
    "writing the environment": "env.write",
}

#: One line per family, for `frostpy capabilities`.
FAMILY_SUMMARY: dict[str, str] = {
    "codegen": "turns data into code: eval, exec, compile",
    "process": "runs another program: subprocess, os.system, os.spawn*",
    "network": "reaches off the machine: sockets, requests/httpx, urlopen",
    "filesystem": "opens, writes or removes files",
    "deserialize": "builds objects from bytes: pickle, marshal, yaml.load, shelve",
    "importing": "chooses code at runtime: importlib, __import__",
    "native": "leaves the interpreter: ctypes",
    "env": "reads or writes environment variables",
}


def resolve_capability(words: str) -> str | None:
    """Resolve a policy phrase or a bare code to a capability code."""
    key = " ".join(words.strip().lower().split())
    if key in CAPABILITY_PHRASES:
        return CAPABILITY_PHRASES[key]
    if key in KNOWN_CODES:
        return key
    return None


def covers(grant: str, code: str) -> bool:
    """Does a granted code cover a used code? `network` covers `network.http`."""
    return grant == "*" or grant == code or code.startswith(grant + ".")
