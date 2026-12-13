# Alternate dependency discovery receipts

Native admission now carries a policy including rejected discovery receipt
catalog generations. A discovery hit returns the corresponding generation;
ordinary exact hits carry no generation. Clients and schedulers must agree
on the new admission request and response shape. Drain in-flight jobs and
transition scheduler, worker and client binaries together to wire 35; rollback likewise
requires a coordinated fleet transition.

Discovery receipt manifests remain unchanged. Workers retain each verified
receipt under a distinct action alias; the scheduler charges its secondary
index to the existing result-catalog budget independently of the ordinary
receipt-byte counter. On open it reconciles derived indexes against the
authoritative receipt generations, including retirements made during a
coordinated rollback. Old single-receipt aliases remain eligible for
validation and normal eviction. Existing exact action keys, CAS
representation and result epoch remain unchanged. No storage migration or
cache flush is required.
