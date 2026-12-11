Execution-time native dependency closure (#637)

The distributed action contract adds runtime observation and origin approval,
attempt-scoped descriptor and mutation evidence, incremental preflight guards,
dependency continuation requests and authenticated mesh notifications. Scheduler,
worker, client, and namespace IPC participants must run matching binaries.
The new directory stream semantics and origin-approved early artifact
prefixes are part of the observed receipt contract. Executable chains pin
entry-time descriptor identities and bind the actual installed image to its
attempt-local inode token, including process executable aliases.

Deploy as one coordinated fleet transition after draining active compilation
and continuation sessions. Do not mix old and new binaries. Rollback likewise
requires draining and coordinated restoration of the previous release.
Existing CAS content remains usable; no cache epoch transition is requested.
Schema-change: 6fa194afafff9569f2dbc19275000313ddedb798bbe22288c1bc734d0d44f06e
