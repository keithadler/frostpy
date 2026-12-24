"""The capability taxonomy: what a Python program can reach for.

Codes are `family.member`. A policy may name a family (`may use the network`)
or a single member (`network.socket`). Keep FAMILIES and MEMBER_CODES in step
with the recognizers - tests/test_extract.py enforces it.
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
    "network.protocol",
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
    "eval": "codegen.eval",
    "exec": "codegen.exec",
    # process
    "subprocesses": "process",
    "running programs": "process",
    "shell commands": "process.system",
    # network
    "the network": "network",
    "network": "network",
    "http requests": "network.http",
    "sockets": "network.socket",
    "mail and file transfer": "network.protocol",
    # filesystem
    "the file system": "filesystem",
    "file access": "filesystem",
    "writing files": "filesystem.write",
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
    "network": "reaches off the machine: sockets, HTTP clients, urlopen, mail and file transfer",
    "filesystem": "opens, writes or removes files",
    "deserialize": "builds objects from bytes: pickle, marshal, yaml.load, shelve",
    "importing": "chooses code at runtime: importlib, __import__",
    "native": "leaves the interpreter: ctypes",
    "env": "reads or writes environment variables",
}


#: What triggers each member code, for `frostpy explain`. The complete list is
#: in docs/CAPABILITIES.md, generated from the tables in `extract.py`.
TRIGGERS: dict[str, str] = {
    "codegen.eval": "eval(...)",
    "codegen.exec": "exec(...), code.interact, code.InteractiveInterpreter",
    "codegen.compile": "compile(...)",
    "process.subprocess": "subprocess.run/Popen/call/check_output, asyncio.create_subprocess_*",
    "process.system": "os.system, os.popen, and any subprocess call with shell=True",
    "process.spawn": "os.exec*, os.spawn*, os.posix_spawn, os.fork, pty.spawn",
    "network.socket": "socket.socket, create_connection, name lookups, asyncio.open_connection, servers",
    "network.http": "requests/httpx/aiohttp/urllib3 calls, http.client connections",
    "network.urlopen": "urllib.request.urlopen, urlretrieve, build_opener",
    "network.protocol": "smtplib, ftplib, imaplib, poplib, telnetlib, paramiko connections",
    "filesystem.open": "open(...), os.open, codecs.open, Path.open/read_text/read_bytes",
    "filesystem.remove": "os.remove/unlink/rmdir, shutil.rmtree, Path.unlink/rmdir",
    "filesystem.write": "shutil.copy/move, os.rename/mkdir/chmod, tempfile, Path.write_text/mkdir",
    "deserialize.pickle": "pickle/dill/cloudpickle/joblib load, pandas.read_pickle, numpy.load(allow_pickle)",
    "deserialize.marshal": "marshal.load, marshal.loads",
    "deserialize.yaml": "yaml.load, unsafe_load, full_load - but not with a SafeLoader",
    "deserialize.shelve": "shelve.open",
    "importing.dynamic": "importlib.import_module, __import__, runpy, SourceFileLoader",
    "native.ctypes": "ctypes.CDLL/WinDLL, ctypes.cdll, cffi dlopen",
    "env.read": "os.getenv, os.environ",
    "env.write": "os.environ[...] = ..., os.environ.update/pop, os.putenv, os.unsetenv",
}


def explain(code: str) -> str | None:
    """A paragraph about one capability: what it is, what fires it, how to grant it."""
    resolved = resolve_capability(code)
    if resolved is None or resolved == "*":
        return None
    family = resolved.split(".")[0]
    lines = [resolved, "=" * len(resolved), ""]
    if resolved in FAMILY_SUMMARY:
        lines.append(f"Family: {FAMILY_SUMMARY[resolved]}")
        members = [c for c in MEMBER_CODES if c.startswith(resolved + ".")]
        lines.append("")
        lines.append("Members:")
        lines += [f"  {m:<24} {TRIGGERS.get(m, '')}" for m in members]
    else:
        lines.append(f"Part of `{family}`: {FAMILY_SUMMARY.get(family, '')}")
        lines.append("")
        lines.append(f"Fires on: {TRIGGERS.get(resolved, 'see docs')}")
    phrases = sorted(p for p, c in CAPABILITY_PHRASES.items() if c == resolved)
    lines.append("")
    lines.append("Grant it with:")
    lines.append(f"  may use {resolved}")
    for phrase in phrases:
        lines.append(f"  may use {phrase}")
    lines.append("")
    lines.append("Or refuse it outright:")
    lines.append(f"  forbid {resolved}")
    return "\n".join(lines)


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
