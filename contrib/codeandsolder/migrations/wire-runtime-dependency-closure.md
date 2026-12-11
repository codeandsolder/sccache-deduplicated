Execution-time native dependency closure (#637)

The distributed action contract adds runtime observation and origin approval,
attempt-scoped descriptor and mutation evidence, incremental preflight guards,
dependency continuation requests and authenticated mesh notifications. Scheduler,
worker, client, and namespace IPC participants must run matching binaries.
The new directory stream semantics are part of the observed receipt contract.

Deploy as one coordinated fleet transition after draining active compilation
and continuation sessions. Do not mix old and new binaries. Rollback likewise
requires draining and coordinated restoration of the previous release.
Existing CAS content remains usable; no cache epoch transition is requested.
Schema-change: 5fdf9ee2fed2e8a869202b1853333f430b968b099cf2d96e0695a0c9cf6e3d03
