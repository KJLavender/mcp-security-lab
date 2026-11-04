# MCP Security Lab: breach-to-fix practice log

**English** | [繁體中文](README.zh-TW.md)

This repo holds my work on nine security exercises for MCP servers. MCP (Model Context Protocol) is the standard way an AI app calls tools on a server, and a badly written tool can be tricked into leaking data or running commands. For each exercise I reproduce the attack, write my own fix, and check it with automated tests that call the server directly, with no AI in the loop.

The exercises come from [PawelKozy/mcp-breach-to-fix-labs](https://github.com/PawelKozy/mcp-breach-to-fix-labs). Each one ships three servers: a vulnerable one, an official fixed one, and (here) mine. This repo does not include the lab source code, because the upstream repo has no license. It holds only my fixes, the tests, notes and scripts. When a fix needs the official seed data, it runs `import server as upstream` inside the container and reuses it.

## What is in the repo

| Path | Contents |
|---|---|
| `mine/labNN/server.py` | My fixed MCP server for lab NN |
| `mine/lab04/readonly_role.sql` | The main control for Lab 04: a read-only database role |
| `tests/test_labNN_*.py` | pytest tests for each lab |
| `labctl.sh` | Starts and stops the lab containers (vulnerable, official fix, mine). Ports are bound to 127.0.0.1 only |
| `runtests.sh` | Runs pytest in a throwaway container |
| `run_all.sh` | Rebuilds the containers, runs the tests, removes the containers |
| `inspector_repro.sh` | Reproduces each lab's core attack with the MCP Inspector command-line tool. Raw responses go to `evidence/inspector/` |
| `NOTES.md` | Notes per lab, in Traditional Chinese: attack surface, root cause, my fix, how it differs from the official fix, one-line takeaway |

## How the tests work

Every test runs against three servers:

- `vulnerable`: the attack must succeed. This shows the hole exists and the test really hits it.
- `secure` (the official fix) and `mine` (my fix): the attack must be blocked, and normal use must still work.
- Tests marked `xfail(strict)` cover gaps that are still in the official fixed build. There `secure` is expected to fail and `mine` must pass. If upstream fixes the gap, the test turns red so I notice.

The tests send MCP `tools/call` requests directly. So they check that a control blocks the final call, not whether an AI model would be fooled into making it.

## Run it

You need Docker, and a shell where `docker` works. I use WSL. Clone the upstream labs first. By default the scripts look in `~/mcp-labs/mcp-breach-to-fix-labs`; set `LAB_ROOT` to use another path.

```bash
git clone https://github.com/PawelKozy/mcp-breach-to-fix-labs ~/mcp-labs/mcp-breach-to-fix-labs
./run_all.sh -v          # rebuild all containers, run pytest, remove the containers
KEEP_UP=1 ./run_all.sh   # same, but leave the containers running so you can poke at them with MCP Inspector
```

Arguments after `run_all.sh` go to pytest. Run the tests on freshly started containers: in some official fixed builds the security state lives in the whole process, so leftover state changes the results.

Other commands:

```bash
./labctl.sh up 01 04      # start only some labs (or: up all)
./labctl.sh ps            # list the lab containers
./labctl.sh down          # remove them
./inspector_repro.sh      # needs ./labctl.sh up all first
```

Two things in `labctl.sh` to know about. Lab 01's vulnerable server uses port 8101, because 8001 is taken on my machine. And for Lab 07, the script edits the Dockerfiles in your local clone of the upstream repo to pin `mcp[cli]` below version 2, because the unpinned install pulls MCP 2.x, which renames `FastMCP` and stops the server from starting.

## Results

On fresh containers: 137 passed, 10 xfailed, 0 failed, 0 skipped.

| Lab | Topic | Passed | xfail |
|---|---|---|---|
| 01 | Multi-tenant authorization bypass | 10 | 0 |
| 02 | File path prefix bypass (CVE-2025-53110) | 17 | 0 |
| 03 | Hidden instructions in tool responses | 23 | 0 |
| 04 | Read-only SQL bypass | 17 | 2 |
| 05 | Data exfiltration through web content | 11 | 1 |
| 06 | Log poisoning | 15 | 3 |
| 07 | SQL injection that plants a stored prompt | 11 | 1 |
| 08 | Command injection in CLI wrappers | 25 | 1 |
| 09 | Prompt injection through a public GitHub issue | 8 | 2 |

The 10 xfails are gaps I found in the official fixes. Each is a test that my fix passes:

- Labs 05, 06 and 09: the security state is kept in `threading.local`. But FastMCP 1.x runs sync tools on the event-loop thread, so the state is effectively shared by the whole process. One session reading untrusted content locks out every session (3 tests).
- Lab 09: `grant_admin_permissions()` is a tool the model can call, so an injected agent can raise its own permissions and read the webhook secret.
- Lab 04: it connects as a database superuser, so `SELECT pg_read_file('/etc/passwd')` still reads files on the database host. The semicolon check also rejects valid queries such as `SELECT ';'`.
- Lab 06: the internal-IP check splits strings on `.`, so `0.0.0.0/0` and `::ffff:192.168.1.100` are accepted.
- Lab 07: stored ticket text goes back to the model as raw text, with no boundary between data and instructions.
- Lab 08: running init on a repo with an existing name deletes the old one with `rmtree` first.

With the MCP Inspector, the core attack of every lab succeeds on the vulnerable server and is blocked on mine. On the official fixed server it is blocked in every lab except Lab 04, where `pg_read_file` still works. Details, including each root cause, are in [NOTES.md](NOTES.md#測試結果).

## Not done yet

I haven't tested with a real AI client whether an agent actually falls for these attacks. The tests only check that the controls hold.
