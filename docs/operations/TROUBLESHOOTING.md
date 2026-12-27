# Local install and run troubleshooting

Use this guide when a fresh clone fails while installing the Go toolchain,
checking modules, running tests, or starting the local Decision server. The
commands are the ones in [the README](../../README.md) and
[the CI workflow](../../.github/workflows/ci.yml). This checkout has no root
Makefile. These steps are local development only. They are not a production deployment.
They do not configure a trusted principal resolver, an authoritative snapshot
verifier, or a production PostgreSQL role.

`cmd/agent-decision` is an in-memory loopback process. It does not read
`DATABASE_URL` or the attestation and role-audit variables. PostgreSQL is
required only for the integration tests and for
`cmd/decision-catalog-attest` and `cmd/decision-role-audit`.

Each symptom section ends with source-check lines. A quoted error or quoted
source string is copied from the cited file. `tests/troubleshootingdoc` fails
if one of those strings is missing, if a cited repo-relative path does not
exist, or if a cited command directory, repository flag, or environment name
is absent from this repository.

The checks below were run on a clean clone of `9ed06d368a91ab7aeece3c0507e0eff384bea01a`
with `go1.22.2` (`go env GOVERSION` printed `go1.22.2`). PostgreSQL was not
installed, so a passing catalog attestation, a passing role audit, and a
passing `DATABASE_URL` integration test were not executed. The skip and
failure text below is text that was printed.

## Which section to open

| What you ran | Open |
|---|---|
| `go version` fails, or tests refuse the `go` line | Go toolchain |
| `go mod verify`, `go mod tidy`, or the CI module step | Module graph |
| `go test -race ./...` | Race detector, then PostgreSQL tests |
| `go vet ./...` | Same toolchain and module sections; vet does not add a server flag |
| `go run ./cmd/agent-decision` | Listen port, then HTTP 401 |
| `go run ./cmd/decision-catalog-attest` | Catalog attestation |
| `go run ./cmd/decision-role-audit` | Role audit |
| `gofmt -l .` | gofmt |

- **Paths:** `README.md`, `go.mod`, `go.sum`, `.github/workflows/ci.yml`, `cmd/agent-decision`, `cmd/decision-catalog-attest`, `cmd/decision-role-audit`

## Go toolchain

The current `go.mod` requires Go 1.27.5. CI selects that patch release with
`go-version-file: go.mod` in the setup-go step. Do not use the older Go 1.22
toolchain for current builds. The examples below are historical observations
from the prior clone and preserve its original output; they are not current
version requirements.

- **Quoted source:** `go-version-file: go.mod` in `.github/workflows/ci.yml`
- **Paths:** `go.mod`, `.github/workflows/ci.yml`, `internal/evaluationdataset`

### The go command is not on PATH

**Symptom:** the shell cannot start Go. With `/bin/bash` and a `PATH` that
did not contain `go`, the shell printed:

```text
/bin/bash: line 1: go: command not found
```

The shell exit status was 127.

**Likely cause:** the Go toolchain is not installed, or its `bin` directory
is not on `PATH`.

**How to confirm:**

```sh
command -v go
go version
```

`command -v go` prints a path when the shell can see it. On the machine used
for this guide that path was `/usr/bin/go`, and `go version` printed
`go version go1.22.2 linux/amd64`.

**Fix:** install Go 1.27.5 or newer and put its `bin` directory on
`PATH`. Open a new shell and run `go version` again. The next two sections
cover a Go that starts but is older than `go.mod`.

- **Paths:** `go.mod`

### Local Go is older than go.mod

**Symptom:** In the historical checkout, Go 1.21.13, with toolchain downloads disabled, stopped before
tests ran:

```text
go: go.mod requires go >= 1.22 (running go 1.21.13; GOTOOLCHAIN=local)
```

`go test -count=1 ./internal/evaluationdataset` exited 1. The same test with
the system Go 1.22.2 and `GOTOOLCHAIN=local` exited 0.

**Likely cause:** the `go` binary is older than the version in the current `go.mod`, and
`GOTOOLCHAIN=local` tells that binary not to download a newer toolchain.

**How to confirm:**

```sh
go version
go env GOVERSION
go env GOTOOLCHAIN
```

Compare `go env GOVERSION` with the `go` line in `go.mod`. For current builds,
Go 1.27.5 or newer is required. An older version may download the required
toolchain if automatic downloads are allowed (next section).

**Fix:** install Go 1.27.5 or newer, or unset a `GOTOOLCHAIN=local` override so
the older Go can download the required toolchain. Do not lower the `go` line in
`go.mod` to match an older install. CI reads that line.

- **Paths:** `go.mod`, `.github/workflows/ci.yml`

### Go 1.21 downloads go1.22.0 and continues

**Symptom:** In the historical checkout, Go 1.21.13 with `GOTOOLCHAIN=auto` did not print the error in
the previous section. It printed:

```text
go: downloading go1.22.0 (linux/amd64)
```

`go test -count=1 ./internal/evaluationdataset` then passed. After that
download, `go version` run by the same Go 1.21.13 binary with
`GOTOOLCHAIN=auto` printed `go version go1.22.0 linux/amd64`.

**Likely cause:** Go 1.21 and newer default to `GOTOOLCHAIN=auto`. When
the historical `go.mod` asked for `go 1.22`, that mode downloaded Go 1.22.0
instead of stopping. For the current checkout, the required patch version is
Go 1.27.5.

**How to confirm:** run `go env GOTOOLCHAIN`. `auto` means a download is
allowed. `local` means the previous section applies.

**Fix:** let the download finish when you trust the network, or install Go
1.27.5 or newer yourself and keep using that binary. A failed download is a
toolchain problem, not a Decision test failure. Re-run `go version` and
confirm it reports `go1.27.5` or newer before treating a test failure as a
product bug.

- **Paths:** `go.mod`, `internal/evaluationdataset`

## Module graph

CI runs `go mod tidy` and then fails the job when `go.mod` or `go.sum`
differs from that result. `go mod verify` checks a different thing: the
extracted module cache against the zip hash stored next to it. On a clean
clone, `go mod verify` printed `all modules verified` and exited 0, and
`go mod tidy` followed by `git diff --exit-code -- go.mod go.sum` exited 0.
`go mod tidy` downloaded modules on that first run; it did not change the
two files.

- **Quoted source:** `git diff --exit-code -- go.mod go.sum` in `.github/workflows/ci.yml`
- **Paths:** `go.mod`, `go.sum`, `.github/workflows/ci.yml`

### go mod verify reports a modified module cache

**Symptom:** `go mod verify` exits 1 and names a module directory. After one
file in a disposable module cache for `github.com/jackc/pgx/v5 v5.7.2` was
edited, the command printed:

```text
github.com/jackc/pgx/v5 v5.7.2: dir has been modified (/tmp/ad-repro/modcache/github.com/jackc/pgx/v5@v5.7.2)
```

Editing `go.sum` and leaving the cache alone did not do this. `go mod verify`
still printed `all modules verified`.

**Likely cause:** a file under the module cache was changed after `go mod
download`. `go mod verify` compares that directory with the saved zip hash.
It does not decide whether `go.sum` matches CI.

**How to confirm:** run `go mod verify` from the clone. The directory in the
message is the cache it hashed, not a path in this repository.

**Fix:** leave the cache unmodified. `go mod download` into an empty cache
exited 0. `go clean -modcache`, pointed at that same disposable cache, exited
0 and removed it. Use a clean cache, then `go mod download` again. Do not
hand-edit files under the module cache to silence the message.

- **Paths:** `go.sum`, `go.mod`

### go mod tidy changes go.mod or go.sum

**Symptom:** the CI step "Resolve and verify Go module graph" fails, or
locally `go mod tidy` exits 0 and the next command exits 1:

```sh
go mod tidy
git diff --exit-code -- go.mod go.sum
```

On a clean clone both commands left the tree clean (`git diff` exited 0).
In a disposable clone, deleting the `github.com/jackc/pgx/v5 v5.7.2/go.mod`
line from `go.sum` and committing that edit made `go mod tidy` exit 0 while
`git diff --exit-code -- go.mod go.sum` exited 1. The diff added that sum
line back.

**Likely cause:** `go.mod` or `go.sum` in the commit is not what `go mod tidy`
writes. A partial edit, a dropped sum line, or an import change that was not
followed by tidy all look like this. `go mod verify` does not catch it.

**How to confirm:** run the two commands above from a clean checkout of the
commit you are building. Exit 0 from both means this section is not the
failure. A diff means tidy wants those file changes.

**Fix:** if you changed imports, run `go mod tidy` and keep the `go.mod` and
`go.sum` it writes. If you did not mean to change modules, restore the
committed files:

```sh
git checkout -- go.mod go.sum
```

Then run `go mod tidy` again. `git diff --exit-code -- go.mod go.sum` should
exit 0. Do not delete sum lines by hand.

- **Paths:** `go.mod`, `go.sum`, `.github/workflows/ci.yml`

### go mod tidy stops with a checksum mismatch

**Symptom:** `go mod tidy` exits 1 before it rewrites files. A one-character
edit to the `github.com/jackc/pgx/v5 v5.7.2` hash in `go.sum` produced:

```text
verifying github.com/jackc/pgx/v5@v5.7.2: checksum mismatch
SECURITY ERROR
This download does NOT match an earlier download recorded in go.sum.
The bits may have been replaced on the origin server, or an attacker may
have intercepted the download attempt.
For more information, see 'go help module-auth'.
```

Two hash lines were printed between the mismatch line and `SECURITY ERROR`,
one labeled `downloaded` and one labeled `go.sum`. The downloaded hash was
the committed line. The `go.sum` hash was the edited one. `go mod verify` on
that same edited file had still printed `all modules verified`.

**Likely cause:** a `go.sum` hash does not match the module Go downloaded.
That is a checksum failure, not an ordinary tidy diff.

**How to confirm:** run `go mod tidy` and read the first line. A checksum
mismatch and `SECURITY ERROR` mean this section. A tidy exit of 0 with a
git diff is the previous section.

**Fix:** restore the committed `go.sum` with `git checkout -- go.sum`. Do not
copy the downloaded hash over a sum line you do not trust, and do not delete
`go.sum` to force a new one unless you intend to review every new sum. If
the committed file already mismatches a fresh download, stop and treat it as
a module-authentication problem. Run `go help module-auth` for the toolchain's
own description.

- **Paths:** `go.sum`, `go.mod`

## Race detector and cgo

The README and the CI test step use the race detector:

```sh
go test -race ./...
go vet ./...
```

`go test -race -count=1 ./...` is the same race run with the count set
explicitly. The small package used to capture the messages below was
`./internal/evaluationdataset`. With the system Go, cgo enabled, and `gcc` on
`PATH`, `go test -race -count=1 ./internal/evaluationdataset` printed `ok`.

- **Paths:** `README.md`, `.github/workflows/ci.yml`, `internal/evaluationdataset`

### The race detector requires cgo

**Symptom:** `go test -race` stops before the tests in this repository run:

```text
go: -race requires cgo; enable cgo by setting CGO_ENABLED=1
```

`go test` exited 2. This was printed in two setups: `CGO_ENABLED=0` was
exported, and, separately, `PATH` did not contain `gcc`. In the second setup
`go env CGO_ENABLED` printed `0` even though that variable had not been
exported.

**Likely cause:** the race detector on linux/amd64 needs cgo. Go reports
CGO_ENABLED as 0 when the variable is set to 0 or when it cannot find a C
compiler on `PATH`.

**How to confirm:**

```sh
go env CGO_ENABLED CC GOOS GOARCH
command -v gcc
```

On the successful run, `go env CGO_ENABLED` printed `1` and `go env CC`
printed `gcc`. `command -v gcc` printed `/usr/bin/gcc`. `go env GOOS` and
`go env GOARCH` printed `linux` and `amd64`.

**Fix:** install a C compiler and make sure `command -v gcc` finds it, then
run `go env CGO_ENABLED` again. It should print `1` before
`go test -race ./...`. If you exported `CGO_ENABLED=0`, unset it for the race
run. Do not drop `-race` to match CI; the workflow runs the race detector.

- **Paths:** `README.md`, `.github/workflows/ci.yml`

### The race build cannot find the C compiler

**Symptom:** cgo is forced on, but the compiler cannot be executed. With
`CGO_ENABLED=1` and `CC` set to a path that was not a program, `go test -race
-count=1 ./internal/evaluationdataset` exited 1 and printed:

```text
# runtime/cgo
cgo: C compiler "/tmp/ad-repro/no-such-cc" not found: exec: "/tmp/ad-repro/no-such-cc": stat /tmp/ad-repro/no-such-cc: no such file or directory
FAIL	github.com/avaargsh/agent-decision/internal/evaluationdataset [build failed]
FAIL
```

The compiler path in the message was the `CC` value, not a path from this
repository.

**Likely cause:** `CGO_ENABLED=1` and `CC` name a compiler `go` cannot run.
This is a different message from the previous section, which appears when Go
has already decided that cgo is off.

**How to confirm:** `go env CGO_ENABLED` prints `1`, and `go env CC` prints
the same compiler path named in the `cgo:` line. `command -v` on that path
fails, or the path is not executable.

**Fix:** point `CC` at a real compiler, or unset `CC` so Go uses `gcc`, and
confirm `command -v gcc` succeeds. Then repeat the race command. A `[build
failed]` line here is the compiler lookup, not a failing Decision test.

- **Paths:** `internal/evaluationdataset`

## Development server

The README starts the server with:

```sh
go run ./cmd/agent-decision
```

That command was run. The log line, written with a date and time prefix, was:

```text
2026/12/16 13:32:07 agent-decision dev server on 127.0.0.1:8080; decision calls fail closed until auth and ACP verification are configured
```

`GET http://127.0.0.1:8080/healthz` returned `HTTP/1.1 204 No Content` and an
empty body. The process listens on `127.0.0.1` only. `--port` and `-port`
both select the port. The flag's default is 8080.

`go run` adds its own `exit status N` line when the process exits non-zero,
and the shell status of `go run` was 1 for both an exit 1 usage failure and
an exit 2 flag-package failure. A binary produced by
`go build -o /tmp/agent-decision ./cmd/agent-decision` printed the program's
own log line without that extra `exit status` line. `go build` exited 0.

- **Quoted source:** `agent-decision dev server on %s; decision calls fail closed until auth and ACP verification are configured` in `cmd/agent-decision/main.go`
- **Quoted source:** `loopback HTTP port (0 chooses a free port)` in `cmd/agent-decision/main.go`
- **Quoted source:** `GET /healthz` in `internal/api/http.go`
- **Command:** `agent-decision`
- **Flag:** `--port` on `cmd/agent-decision`
- **Paths:** `cmd/agent-decision/main.go`, `README.md`, `internal/api/http.go`

### The listen port is already in use

**Symptom:** the process exits and the log says it cannot listen. With
something already bound to the port, both `--port` and `-port` printed the
same kind of line. For 8080:

```text
2026/12/16 13:29:20 cannot listen on 127.0.0.1:8080 (choose another --port): listen tcp 127.0.0.1:8080: bind: address already in use
```

The built binary exited 1. `go run ./cmd/agent-decision --port 8080` printed
that log line and then `exit status 1`. The same bind text was printed for
port 8081.

**Likely cause:** another process, often a previous Decision server, is
already listening on that loopback port.

**How to confirm:** read the address in the log. `cannot listen on` plus
`bind: address already in use` is this section. A different operating-system
suffix after the colon is still a listen failure; the prefix is what the
program formats.

**Fix:** stop the process that holds the port, or pick another one. The
README form was run successfully while 8080 was free:

```sh
go run ./cmd/agent-decision --port 8081
```

Its log said `127.0.0.1:8081`, and `GET http://127.0.0.1:8081/healthz` returned
204. `--port 0` asks the program to choose a free port. The log then names
the chosen address, for example `127.0.0.1:45745`. Use the address from that
log line. Do not assume the port.

- **Quoted error:** `cannot listen on %s (choose another --port):` in `cmd/agent-decision/main.go`
- **Command:** `agent-decision`
- **Flag:** `--port` on `cmd/agent-decision`
- **Paths:** `cmd/agent-decision/main.go`, `README.md`

### The port value or extra arguments are rejected

**Symptom:** the server does not listen, and there is no `cannot listen on`
line.

A port outside 0 through 65535, and any extra argument, print the usage line
and exit 1. These three commands all printed it: `--port 65536`, `--port -1`,
and `--port 8080 extra`.

```text
2026/12/16 13:29:20 usage: agent-decision [-port 0..65535]
```

`go run` then printed `exit status 1`.

The flag package, not that usage line, handles a missing or non-numeric
value. `go run ./cmd/agent-decision --port` printed:

```text
flag needs an argument: -port
```

`go run ./cmd/agent-decision --port abc` printed:

```text
invalid value "abc" for flag -port: parse error
```

Both then printed usage for a temporary `go run` binary path, including:

```text
-port int
    loopback HTTP port (0 chooses a free port) (default 8080)
exit status 2
```

The shell status of `go run` was still 1. The help switch on the built
binary exited 0 and printed the same `-port` usage, with the binary path in
place of the temporary `go run` path. It did not print `exit status`.

**Likely cause:** the argument is not an integer port from 0 to 65535, or a
second argument was passed. `go run` forwards every argument after the
package path to the program.

**How to confirm:** if the log contains `usage: agent-decision`, the program
rejected the port or the extra argument. If it contains `flag needs an
argument` or `invalid value`, the flag package rejected the text before the
program's own check.

**Fix:** pass one integer in range. These are the forms that listened:

```sh
go run ./cmd/agent-decision
go run ./cmd/agent-decision --port 8081
go run ./cmd/agent-decision --port 0
```

`-port 8081` is the same flag as `--port 8081`.

- **Quoted error:** `usage: agent-decision [-port 0..65535]` in `cmd/agent-decision/main.go`
- **Command:** `agent-decision`
- **Flag:** `--port` on `cmd/agent-decision`
- **Paths:** `cmd/agent-decision/main.go`

### Decision calls return 401

**Symptom:** the startup log includes `decision calls fail closed`, and
`GET /healthz` returns 204, but a decision call returns 401. This request
was sent to the running server:

```sh
curl -sS -D - -X POST http://127.0.0.1:8080/v1/decisions -H 'Content-Type: application/json' --data '{}'
```

The status line was `HTTP/1.1 401 Unauthorized` and the body was:

```text
{"error":{"code":"UNAUTHENTICATED","message":"trusted principal resolver is required"}}
```

`GET /v1/decisions/dec_` plus 64 `a` characters returned the same status and
body. No database variable changes this. The development process builds its
handler without a principal resolver.

**Likely cause:** this is how `cmd/agent-decision` is written. It is not
waiting for `DATABASE_URL`, and it does not read a flag that turns
authentication on.

**How to confirm:** the startup log contains `decision calls fail closed until
auth and ACP verification are configured`, `/healthz` is 204, and the 401
body contains `trusted principal resolver is required`.

**Fix:** use `/healthz` to confirm the process is up. Treat 401 on
`/v1/decisions` as the development fail-closed behavior, not as a broken
install. This binary cannot be pointed at a resolver by an environment
variable or a flag. Production composition is a different program from the
one `go run ./cmd/agent-decision` builds. See the
[PostgreSQL runbook](postgres-runbook.md) for that boundary; do not expect
this process to enforce it.

- **Quoted error:** `trusted principal resolver is required` in `internal/api/http.go`
- **Command:** `agent-decision`
- **Paths:** `cmd/agent-decision/main.go`, `internal/api/http.go`, `docs/operations/postgres-runbook.md`

### GET /readyz returns 404

**Symptom:** `GET http://127.0.0.1:8080/readyz` on the development server
returned:

```text
HTTP/1.1 404 Not Found
```

The body was `404 page not found`. `/healthz` on the same process returned
204.

**Likely cause:** the development handler registers `/healthz` and the
decision routes. `/readyz` belongs to the separate catalog-guarded handler.
`go run ./cmd/agent-decision` does not build that handler.

**How to confirm:** `/healthz` returns 204 and `/readyz` returns 404 with
`404 page not found`. The startup log is the development server line from
the top of this section.

**Fix:** probe `GET /healthz` for this process. A 404 from `/readyz` does not
mean the catalog attestation command failed. Catalog checks are the next
section, and they are not served by this listener.

- **Quoted source:** `r.URL.Path == "/readyz"` in `internal/api/http.go`
- **Command:** `agent-decision`
- **Paths:** `internal/api/http.go`, `cmd/agent-decision/main.go`

## PostgreSQL tests

Integration tests call `t.Skip` when `DATABASE_URL` is empty. They do not
start PostgreSQL. CI sets `DATABASE_URL` and runs the `postgres:16` service.
Leaving the variable unset is a successful skip, not a successful PostgreSQL
run.

Other tests skip for a different reason even when `DATABASE_URL` is set.
Those strings were printed with `-v` and no variables set:

```text
external real ACP service acceptance only
only the cross-repository actual business Run gate
real source PostgreSQL integration only
```

The first two stay skipped unless their own variables are `1`. They are not
the local PostgreSQL suite.

- **Quoted source:** `image: postgres:16` in `.github/workflows/ci.yml`
- **Quoted error:** `external real ACP service acceptance only` in `internal/decision/acp_publication_external_test.go`
- **Quoted error:** `only the cross-repository actual business Run gate` in `internal/evidenceauthority/external_live_decision_test.go`
- **Quoted error:** `real source PostgreSQL integration only` in `internal/evidenceauthority/registry_integration_test.go`
- **Env:** `DATABASE_URL`
- **Env:** `DECISION_EXTERNAL_ACP_PUBLICATION`
- **Env:** `DECISION_EXTERNAL_LIVE_CORE`
- **Env:** `POSTGRES_USER`
- **Env:** `POSTGRES_PASSWORD`
- **Env:** `POSTGRES_DB`
- **Paths:** `.github/workflows/ci.yml`, `internal/decision/postgres_store_test.go`, `internal/decision/acp_publication_external_test.go`, `internal/evidenceauthority/external_live_decision_test.go`, `internal/evidenceauthority/registry_integration_test.go`

### PostgreSQL tests are skipped

**Symptom:** `go test` passes and never talks to a database. Without `-v`,
this was the whole result for one package:

```text
ok  	github.com/avaargsh/agent-decision/internal/decision	0.003s
```

There is no `SKIP` in that line. With `-v`, the same test printed:

```text
=== RUN   TestPostgresStoreRecordsAreAppendOnly
    postgres_store_test.go:37: DATABASE_URL is not configured; PostgreSQL integration test skipped
--- SKIP: TestPostgresStoreRecordsAreAppendOnly (0.00s)
```

The catalog and role command tests print a shorter skip line:

```text
DATABASE_URL is not configured
```

The package result is still `ok`. The elapsed time on your machine will
differ.

**Likely cause:** `DATABASE_URL` is unset or empty. CI sets it. A local shell
usually does not. `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB` in
the workflow configure the `postgres:16` service; the Go tests read
`DATABASE_URL`, not those three names.

**How to confirm:**

```sh
go test -count=1 -v -run TestPostgresStoreRecordsAreAppendOnly ./internal/decision
```

If the skip text above is present, the variable is empty. `go test` without
`-v` hides it, so a green summary is not evidence that PostgreSQL ran.

**Fix:** export `DATABASE_URL` to a PostgreSQL 16 server you can migrate, using
the variable name CI uses, and run the tests again with `-v`. Do not invent a
server from this guide: none was running for these checks. Unset the variable
again if you only wanted the offline tests. To see the CI value and the
`postgres:16` image, read the workflow. Do not reuse that DSN against a shared
database.

- **Quoted error:** `DATABASE_URL is not configured; PostgreSQL integration test skipped` in `internal/decision/postgres_store_test.go`
- **Quoted error:** `DATABASE_URL is not configured` in `cmd/decision-catalog-attest/main_test.go`
- **Env:** `DATABASE_URL`
- **Paths:** `internal/decision/postgres_store_test.go`, `cmd/decision-catalog-attest/main_test.go`, `cmd/decision-role-audit/main_test.go`, `.github/workflows/ci.yml`

### PostgreSQL tests fail when DATABASE_URL is set

**Symptom:** the test no longer skips. It fails in `Ping` and the failure
text is a driver dial error. With `DATABASE_URL` pointed at `127.0.0.1:1`,
which refused connections, `go test` exited 1 and printed:

```text
failed to connect to `user=agent_decision database=agent_decision_test`: 127.0.0.1:1 (127.0.0.1): dial error: dial tcp 127.0.0.1:1: connect: connection refused
--- FAIL: TestPostgresStoreRecordsAreAppendOnly (0.00s)
```

The password from the DSN was not in the message. The user and database
names were. A different DSN replaces those names and the address.

**Likely cause:** `DATABASE_URL` is set, so the test tries to open PostgreSQL,
and nothing is accepting that connection. A wrong host, port, database, or
a server that is still starting all fail this way. The skip in the previous
section happens only when the variable is empty.

**How to confirm:** the failure contains `failed to connect` and `dial error`,
and `-v` does not print `DATABASE_URL is not configured`. The address in the
message is the address from your DSN.

**Fix:** point `DATABASE_URL` at a PostgreSQL 16 instance that accepts
connections, then rerun the single test with `-v`. CI's image line is
`postgres:16`. This guide's clone did not run that image, so a successful
migration is not one of the captured results. If you do not have a database,
unset `DATABASE_URL` to return to the skip. Unsetting it does not prove the
PostgreSQL tests pass.

- **Env:** `DATABASE_URL`
- **Paths:** `internal/decision/postgres_store_test.go`, `.github/workflows/ci.yml`

## Catalog attestation

`go run ./cmd/decision-catalog-attest` reads `DECISION_ATTEST_DATABASE_URL`
and `DECISION_ATTEST_SCHEMA`. It has no flags. The command context deadline
in source is 20 seconds. Every failure tried below printed only one program
line and exited non-zero. `go run` added `exit status 1`. The cases were:
both variables unset, only the DSN set, only the schema set to `public`,
both set with a DSN whose host refused connections, schema `Public` (which
is not the lowercase schema the checker accepts), and a DSN whose address
did not accept a connection. None of them printed a DSN, a SQLSTATE, or the
sentences cited below.

A passing run was not executed. The success line is in the program source.

- **Quoted source:** `Decision catalog attestation PASS` in `cmd/decision-catalog-attest/main.go`
- **Quoted source:** `20*time.Second` in `cmd/decision-catalog-attest/main.go`
- **Command:** `decision-catalog-attest`
- **Env:** `DECISION_ATTEST_DATABASE_URL`
- **Env:** `DECISION_ATTEST_SCHEMA`
- **Paths:** `cmd/decision-catalog-attest/main.go`, `internal/decision/postgres_attestation.go`, `docs/operations/postgres-runbook.md`

### Catalog attestation prints only FAILED

**Symptom:** the process prints this line and nothing else about the cause:

```text
Decision catalog attestation FAILED; deployment remains blocked
```

**Likely cause:** any error from the command becomes that line. The program
returns more specific errors and then discards the text. Empty or
whitespace-only values fail in this order: missing DSN, then missing schema.
A schema that is not a lowercase deployment name fails later with catalog
drift. A DSN that cannot be opened, or a catalog that does not match, also
fails. The stderr line is the same in every case tried.

**How to confirm:**

```sh
go run ./cmd/decision-catalog-attest
```

Then set the two variables to non-empty values and run it again. If the line
is unchanged, the failure is no longer a missing variable. The specific
sentences, which were not printed by the command, are:

- **Quoted error:** `missing DECISION_ATTEST_DATABASE_URL` in `cmd/decision-catalog-attest/main.go`
- **Quoted error:** `missing explicit DECISION_ATTEST_SCHEMA` in `cmd/decision-catalog-attest/main.go`
- **Quoted error:** `Decision catalog attestation FAILED; deployment remains blocked` in `cmd/decision-catalog-attest/main.go`
- **Quoted error:** `invalid attestation schema` in `internal/decision/postgres_attestation.go`
- **Quoted error:** `Decision PostgreSQL catalog integrity drift` in `internal/decision/postgres_outbox.go`
- **Quoted error:** `open attestation connection:` in `cmd/decision-catalog-attest/main.go`

To see a dial error, point `DATABASE_URL` at the same server and run the
PostgreSQL test in the previous section. That test prints the driver error.
This command will not.

**Fix:** set both variables to non-empty values. `DECISION_ATTEST_SCHEMA` is
the approved schema, such as `public`, not an uppercase name. Use a
read-only DSN for a PostgreSQL 16 database that already has the migrations,
as the [PostgreSQL runbook](postgres-runbook.md) describes. A successful
command prints `Decision catalog attestation PASS`. That line was not
produced in this checkout. Do not use `cmd/agent-decision` as a substitute:
it does not attest a catalog. Do not expect this command to apply migrations
or to repair drift.

- **Command:** `decision-catalog-attest`
- **Env:** `DECISION_ATTEST_DATABASE_URL`
- **Env:** `DECISION_ATTEST_SCHEMA`
- **Paths:** `cmd/decision-catalog-attest/main.go`, `internal/decision/postgres_attestation.go`, `internal/decision/postgres_outbox.go`, `docs/operations/postgres-runbook.md`

## Role audit

`go run ./cmd/decision-role-audit` reads `DECISION_ROLE_DATABASE_URL`,
`DECISION_ROLE_SCHEMA`, and `DECISION_ROLE_KIND`. It has no flags. The
deadline in source is 20 seconds. The accepted kinds are the application and
dispatcher constants. `migrator`, an empty kind, and a missing DSN or schema
were all run. A kind of `application` with a DSN whose host refused
connections was also run. Each attempt printed only:

```text
Decision runtime role audit FAILED; deployment remains blocked
```

`go run` printed `exit status 1`. The command does not print which variable
failed or the driver error. A passing audit was not executed.

- **Quoted source:** `Decision runtime role audit PASS` in `cmd/decision-role-audit/main.go`
- **Quoted source:** `20*time.Second` in `cmd/decision-role-audit/main.go`
- **Quoted source:** `RuntimeRoleApplication RuntimeDatabaseRole = "application"` in `internal/decision/postgres_roles.go`
- **Quoted source:** `RuntimeRoleDispatcher  RuntimeDatabaseRole = "dispatcher"` in `internal/decision/postgres_roles.go`
- **Command:** `decision-role-audit`
- **Env:** `DECISION_ROLE_DATABASE_URL`
- **Env:** `DECISION_ROLE_SCHEMA`
- **Env:** `DECISION_ROLE_KIND`
- **Paths:** `cmd/decision-role-audit/main.go`, `internal/decision/postgres_roles.go`

### Role audit prints only FAILED

**Symptom:** stderr is only `Decision runtime role audit FAILED; deployment remains blocked`.

**Likely cause:** the command folds every error into that line. It checks
the DSN and schema first. If either is empty or whitespace, the unprinted
error is the missing-credentials sentence. If both are set and the kind is
not `application` or `dispatcher`, the unprinted error is the unknown-kind
sentence. Otherwise it opens the database and checks that login's
privileges. A refused connection still prints only the FAILED line.

**How to confirm:** print whether each variable is empty, not its value:

```sh
go run ./cmd/decision-role-audit
```

Run it again only after all three variables are non-empty and the kind is
exactly `application` or `dispatcher`. The source sentences that were not
printed are:

- **Quoted error:** `missing runtime database audit credentials or schema` in `cmd/decision-role-audit/main.go`
- **Quoted error:** `unknown runtime role kind` in `cmd/decision-role-audit/main.go`
- **Quoted error:** `Decision runtime role audit FAILED; deployment remains blocked` in `cmd/decision-role-audit/main.go`
- **Quoted error:** `open role audit connection:` in `cmd/decision-role-audit/main.go`

**Fix:** set `DECISION_ROLE_KIND` to `application` for the application login
and run the command, then set it to `dispatcher` and run the command again
with the dispatcher login. Use that login's DSN, not the migrator or
attestor DSN. Schema is the same approved lowercase schema passed to catalog
attestation. Success prints `Decision runtime role audit PASS`. That line was
not produced here. The development server does not run this audit.

- **Command:** `decision-role-audit`
- **Env:** `DECISION_ROLE_DATABASE_URL`
- **Env:** `DECISION_ROLE_SCHEMA`
- **Env:** `DECISION_ROLE_KIND`
- **Paths:** `cmd/decision-role-audit/main.go`, `internal/decision/postgres_roles.go`, `docs/operations/postgres-runbook.md`

## gofmt

### gofmt lists files and exits 0

**Symptom:** `gofmt -l .` prints a list of `.go` paths and exits 0. On the
clean clone it listed files under `cmd/`, `internal/`, and
`internal/evidenceauthority`, including `cmd/decision-catalog-attest/main_test.go`
and `internal/api/http.go`. The command did not fail.

**Likely cause:** those files are not `gofmt`-clean. CI does not run `gofmt`.
Its Go steps are module tidy, `go test -race`, and `go vet`.

**How to confirm:**

```sh
gofmt -l .
echo "$?"
```

A list of paths with exit status 0 matches this section. `go test` and
`go vet` are separate. A non-zero `gofmt` status means `gofmt` itself could
not run, which is the toolchain section.

**Fix:** do not reformat the tree to get tests to pass, and do not treat the
list as a failed install. Use `go test -race ./...` and `go vet ./...` as the
README does. Format a file only when you are already changing it.

- **Paths:** `cmd/decision-catalog-attest/main_test.go`, `internal/api/http.go`, `.github/workflows/ci.yml`, `README.md`

## Bug report

### Information to attach to a bug report

**Symptom:** a failure remains after the section above that matches the
message, and you need to report it.

**Likely cause:** the remaining output is specific to your toolchain, module
cache, port, or database. The report is useful when it includes that output
and excludes secrets.

**How to confirm:** paste the command and the output you actually got, not a
paraphrase. Include:

```sh
go version
go env GOVERSION GOTOOLCHAIN CGO_ENABLED GOOS GOARCH
git rev-parse HEAD
```

On the clone used to write this guide, `git rev-parse HEAD` printed
`9ed06d368a91ab7aeece3c0507e0eff384bea01a` and `go version` printed
`go version go1.22.2 linux/amd64`. Say whether each of these names is set or
empty, and do not paste the values: `DATABASE_URL`,
`DECISION_ATTEST_DATABASE_URL`, `DECISION_ATTEST_SCHEMA`,
`DECISION_ROLE_DATABASE_URL`, `DECISION_ROLE_SCHEMA`, `DECISION_ROLE_KIND`.
If a test failed, include `go test -count=1 -v` for that test with the DSN
removed. If the server failed, include the log line and the `curl -D -`
status for `/healthz`.

**Fix:** attach the command, the exit status, and the messages above. Redact
DSNs, passwords, and tokens. Name the section of this guide you already
followed and what changed. A skipped PostgreSQL test is not a database
failure. A 401 from the development server is not a regression by itself.
Catalog and role commands that print only their FAILED line need the
variable-empty check from those sections, because the process will not add
the reason for you.

- **Env:** `DATABASE_URL`
- **Env:** `DECISION_ATTEST_DATABASE_URL`
- **Env:** `DECISION_ATTEST_SCHEMA`
- **Env:** `DECISION_ROLE_DATABASE_URL`
- **Env:** `DECISION_ROLE_SCHEMA`
- **Env:** `DECISION_ROLE_KIND`
- **Paths:** `docs/operations/TROUBLESHOOTING.md`, `README.md`, `cmd/agent-decision/main.go`
