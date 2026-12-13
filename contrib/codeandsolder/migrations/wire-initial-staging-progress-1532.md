# Initial input staging milestone

Input watches carry an acknowledgement of the initial staging milestone.
Live dependency actions report the milestone once, then keep the same watch
open for dependency requests and subsequent input transfers. The origin
switches to the execution phase without stopping input observation or
renewing its execution deadline on later dependency traffic.

Drain active actions and transition scheduler, workers and clients together
across wire 44. Rollback requires the same coordinated transition. Local IPC,
persistent CAS and result-key formats are unchanged.

Schema-change: f662fd6651d13b67c0e434f7f37ad2c1075f362eedefce61c9708c6d493b5cf5
