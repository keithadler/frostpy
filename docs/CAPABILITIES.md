# Capabilities

Generated from `src/frostpy/capabilities.py` by `scripts/gen_docs.py`.
Do not edit by hand; CI checks that this file matches the code.

A policy may name a family (`may use the network`) or one member
(`may use network.socket`). A family grant covers every member under it.

## `codegen`

turns data into code: eval, exec, compile

| code | fires on | policy phrases |
| --- | --- | --- |
| `codegen.eval` | eval(...) | - |
| `codegen.exec` | exec(...) | - |
| `codegen.compile` | compile(...) | - |

Family phrases: `code generation`, `eval`

## `process`

runs another program: subprocess, os.system, os.spawn*

| code | fires on | policy phrases |
| --- | --- | --- |
| `process.subprocess` | subprocess.run/Popen/call/check_output, asyncio.create_subprocess_* | - |
| `process.system` | os.system, os.popen | `shell commands` |
| `process.spawn` | os.execv*, os.spawn*, os.fork | - |

Family phrases: `running programs`, `subprocesses`

## `network`

reaches off the machine: sockets, requests/httpx, urlopen

| code | fires on | policy phrases |
| --- | --- | --- |
| `network.socket` | socket.socket, socket.create_connection, asyncio.open_connection | `sockets` |
| `network.http` | requests/httpx/aiohttp calls | `http requests` |
| `network.urlopen` | urllib.request.urlopen, urlretrieve | - |

Family phrases: `network`, `the network`

## `filesystem`

opens, writes or removes files

| code | fires on | policy phrases |
| --- | --- | --- |
| `filesystem.open` | open(...) | - |
| `filesystem.remove` | os.remove/unlink/rmdir, shutil.rmtree | `deleting files` |
| `filesystem.write` | shutil.copy/copytree/move | - |

Family phrases: `file access`, `the file system`

## `deserialize`

builds objects from bytes: pickle, marshal, yaml.load, shelve

| code | fires on | policy phrases |
| --- | --- | --- |
| `deserialize.pickle` | pickle/dill/cPickle load and loads | `pickle`, `unpickling` |
| `deserialize.marshal` | marshal.load, marshal.loads | - |
| `deserialize.yaml` | yaml.load, yaml.unsafe_load | `yaml loading` |
| `deserialize.shelve` | shelve.open | - |

Family phrases: `deserialization`

## `importing`

chooses code at runtime: importlib, __import__

| code | fires on | policy phrases |
| --- | --- | --- |
| `importing.dynamic` | importlib.import_module, __import__ | `dynamic imports` |

## `native`

leaves the interpreter: ctypes

| code | fires on | policy phrases |
| --- | --- | --- |
| `native.ctypes` | ctypes.CDLL, WinDLL, cdll | `ctypes`, `native code` |

## `env`

reads or writes environment variables

| code | fires on | policy phrases |
| --- | --- | --- |
| `env.read` | os.getenv, os.environ | `reading the environment` |
| `env.write` | os.putenv, os.unsetenv | `writing the environment` |

Family phrases: `environment variables`
