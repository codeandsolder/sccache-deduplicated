# Remove runtime compiler observation and retry protocol

The execution specification and scheduler action declaration no longer contain
a runtime dependency mode or opaque historical working producer. The only
continuation is the live linker; its requests append immutable inputs to the
running execution, without restarting compilation. Early outputs do not
require a runtime observation prefix. Runtime retry and approval messages,
preflight, replay seeds and historical working-set substitution are removed.

Drain and update scheduler, workers and clients together to distributed wire
56 and namespace protocol 52. Independent compiler result identities remain valid. Exact generated working-input keys use v2 because the redundant layer role was removed.
The changed linker discovery encoding has its own new identity domain, so
old replay records are not consumed. Provenance journal format v4 and action
provenance v6 require new journal directories. Tree recipes now contain only immutable tree placements; provisional membership promotion and runtime-layer roles are deleted. Composed tree IDs and ordinary CAS content remain compatible. No compatibility decoder is provided.

Schema-change: 772020efbbe77056f81cfe33cdaf2972d2e2b3835e9f390ca9f1a12fbfbe1e3e

Schema-change: 7e425eb3d056bda5f8dae19fd19787662beeea1f6cdbe1190c56e46e3e4b728a

Schema-change: a2bfeafd6d6b02a13fd5b8d6759a33edd17924047de68f698820f918c44d1eed
