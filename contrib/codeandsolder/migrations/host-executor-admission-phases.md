# Explicit shared executor queue and startup progress

The local IPC compile-progress enum appends ExecutorAdmission and
ExecutorStartup. Bump the local frame generation to SCIPCPC2 and update
local clients and daemons together, rejecting old local frames before
accepting work. Drain local active callers between generations. No
distributed scheduler/worker capability, action identity, result key,
or CAS format changes.

Schema-change: b06b74c00d75fef81034d4587475bfddcc12240c8931adc185771b6c07ced0f8
