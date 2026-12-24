# Capabilities

Generated from `src/frostpy/capabilities.py` by `scripts/gen_docs.py`.
Do not edit by hand; CI checks that this file matches the code.

A policy may name a family (`may use the network`) or one member
(`may use network.socket`). A family grant covers every member under it.

## `codegen`

turns data into code: eval, exec, compile

| code | fires on | policy phrases |
| --- | --- | --- |
| `codegen.eval` | eval(...) | `eval` |
| `codegen.exec` | exec(...), code.interact, code.InteractiveInterpreter | `exec` |
| `codegen.compile` | compile(...) | - |

Family phrases: `code generation`

## `process`

runs another program: subprocess, os.system, os.spawn*

| code | fires on | policy phrases |
| --- | --- | --- |
| `process.subprocess` | subprocess.run/Popen/call/check_output, asyncio.create_subprocess_* | - |
| `process.system` | os.system, os.popen, and any subprocess call with shell=True | `shell commands` |
| `process.spawn` | os.exec*, os.spawn*, os.posix_spawn, os.fork, pty.spawn | - |

Family phrases: `running programs`, `subprocesses`

## `network`

reaches off the machine: sockets, HTTP clients, urlopen, mail and file transfer

| code | fires on | policy phrases |
| --- | --- | --- |
| `network.socket` | socket.socket, create_connection, name lookups, asyncio.open_connection, servers | `sockets` |
| `network.http` | requests/httpx/aiohttp/urllib3 calls, http.client connections | `http requests` |
| `network.urlopen` | urllib.request.urlopen, urlretrieve, build_opener | - |
| `network.protocol` | smtplib, ftplib, imaplib, poplib, telnetlib, paramiko connections | `mail and file transfer` |

Family phrases: `network`, `the network`

## `filesystem`

opens, writes or removes files

| code | fires on | policy phrases |
| --- | --- | --- |
| `filesystem.open` | open(...), os.open, codecs.open, Path.open/read_text/read_bytes | - |
| `filesystem.remove` | os.remove/unlink/rmdir, shutil.rmtree, Path.unlink/rmdir | `deleting files` |
| `filesystem.write` | shutil.copy/move, os.rename/mkdir/chmod, tempfile, Path.write_text/mkdir | `writing files` |

Family phrases: `file access`, `the file system`

## `deserialize`

builds objects from bytes: pickle, marshal, yaml.load, shelve

| code | fires on | policy phrases |
| --- | --- | --- |
| `deserialize.pickle` | pickle/dill/cloudpickle/joblib load, pandas.read_pickle, numpy.load(allow_pickle) | `pickle`, `unpickling` |
| `deserialize.marshal` | marshal.load, marshal.loads | - |
| `deserialize.yaml` | yaml.load, unsafe_load, full_load - but not with a SafeLoader | `yaml loading` |
| `deserialize.shelve` | shelve.open | - |

Family phrases: `deserialization`

## `importing`

chooses code at runtime: importlib, __import__

| code | fires on | policy phrases |
| --- | --- | --- |
| `importing.dynamic` | importlib.import_module, __import__, runpy, SourceFileLoader | `dynamic imports` |

## `native`

leaves the interpreter: ctypes

| code | fires on | policy phrases |
| --- | --- | --- |
| `native.ctypes` | ctypes.CDLL/WinDLL, ctypes.cdll, cffi dlopen | `ctypes`, `native code` |

## `env`

reads or writes environment variables

| code | fires on | policy phrases |
| --- | --- | --- |
| `env.read` | os.getenv, os.environ | `reading the environment` |
| `env.write` | os.environ[...] = ..., os.environ.update/pop, os.putenv, os.unsetenv | `writing the environment` |

Family phrases: `environment variables`
