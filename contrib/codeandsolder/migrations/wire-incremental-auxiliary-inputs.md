# Declared auxiliary incremental inputs

The optional execution-spec field identifies already admitted files explicitly declared outside rustc's ordinary source/extern dependency graph. It changes incremental seed compatibility only, not the global result or CAS namespaces. Jobs without auxiliary inputs retain their previous compatibility identity. No runtime proof, replay or retry is involved.

Drain and update scheduler, workers and clients together to distributed wire 57. Namespace protocol is unchanged.

Schema-change: 6fdf6c5ac6aeb8f12e704425912f2742e869a2a30bbfcdfb8d6bc7d0570f95bc
