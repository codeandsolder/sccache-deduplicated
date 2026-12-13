Schema-change: eaa4cf2712ed04b77a8a164875dd1ddfd2c76fddfa6eaa31cd3a42deb2297ebc
Reason: ServerDetails is scheduler-local, non-serialized process state. Its monotonic queue_clock anchors advisory phase durations independently of worker liveness; no wire message, persisted format, or cache identity changes.
