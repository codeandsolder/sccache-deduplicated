# Bounded Postcard metadata (wire 26)

Distributed metadata, authenticated mesh messages, RPC route and subprotocol
identities, and local IPC now use the bounded Postcard codec. Upload and
resume headers use explicit fixed wire layouts. Old peers cannot exchange
messages with the new generation. The enrollment registry must be migrated
with the candidate binary while all old services are stopped; public keys,
executor identities and revocations are preserved. Retain the old registry,
configuration and leaf bytes for rollback. Use a drained coordinated fleet
transition; rollback requires restoring these bytes before restarting old
peers. The separate cache migration is required before starting new peers.

Schema-change: ac56b602d6a775054c77a5de52064e71146d943cf96e977ceefa33061acf03f5
