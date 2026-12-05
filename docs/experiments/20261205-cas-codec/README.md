# 2026-12-05 — Shared CAS codec file-boundary probe

Source: sccache-deduplicated 063c07b1, gpu-coprocessing-rs ddeb70850d01119f080f0ca1dfea5d0d774d2a4e. Managed release binary SHA256 ccb5f3b9bf908eaead49a6ced596d18bd1368e697e4b772ab81109e4b10c00be on both hosts. nvCOMP 5.3.0.16. Same verified 31 toolchain artifact prefixes, 22,561,182 bytes and 103 canonical frames, from gpu-coprocessing-rs docs/experiments/20261202-compaction-wyse/toolchain24-manifest.json (cargo-miri and miri unavailable). No live CAS traffic replay.

CPU samples use median service times and GPU samples p90 from the respective 20261205-physical-admission/262144-1-32-0-1-0.log. 128 shared credits, 32-frame read-ahead, two 96-frame GPU arenas. CPU-only uses the same shared executor with identical CPU configuration. RTX 2060 native Linux/event, RTX 3080 WSL/query 10–200 us. Five timed rounds per policy per configuration, alternating order after one warm-up per policy. Both hosts had ordinary fleet load; short runs are noisy. Stream collects physical frames after bounded positional reads. Stage hashes and writes a temporary canonical CAS file and reads it back. No fsync or network in the timed interval. Each output is independently decoded and checked against precomputed content ID and size outside timing.

| Device | Mode | CPU workers | Producers | CPU wall (ms) | Mixed wall (ms) | Wall reduction | Process CPU reduction | Median GPU frames |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| rtx2060 | stage | 1 | 16 | 58.70 | 60.55 | -3.2% | -9.9% | 8 |
| rtx2060 | stage | 1 | 4 | 59.52 | 64.82 | -8.9% | -4.2% | 2 |
| rtx2060 | stage | 4 | 16 | 23.08 | 21.25 | +7.9% | +0.3% | 5 |
| rtx2060 | stage | 4 | 4 | 22.37 | 18.38 | +17.8% | +12.0% | 0 |
| rtx2060 | stream | 1 | 16 | 87.16 | 89.39 | -2.6% | +4.7% | 6 |
| rtx2060 | stream | 1 | 4 | 69.54 | 61.86 | +11.0% | +3.7% | 3 |
| rtx2060 | stream | 4 | 16 | 33.86 | 34.30 | -1.3% | -2.2% | 2 |
| rtx2060 | stream | 4 | 4 | 31.30 | 43.95 | -40.4% | -11.9% | 0 |
| rtx3080 | stage | 1 | 16 | 83.72 | 75.79 | +9.5% | +3.1% | 21 |
| rtx3080 | stage | 1 | 4 | 53.88 | 53.81 | +0.1% | -5.1% | 4 |
| rtx3080 | stage | 4 | 16 | 29.36 | 27.04 | +7.9% | +3.9% | 6 |
| rtx3080 | stage | 4 | 4 | 33.14 | 40.55 | -22.4% | +3.5% | 0 |
| rtx3080 | stream | 1 | 16 | 60.43 | 53.70 | +11.1% | +0.4% | 8 |
| rtx3080 | stream | 1 | 4 | 57.34 | 61.89 | -7.9% | -10.8% | 1 |
| rtx3080 | stream | 4 | 16 | 22.95 | 24.52 | -6.9% | -11.0% | 2 |
| rtx3080 | stream | 4 | 4 | 21.81 | 23.75 | -8.9% | -4.6% | 0 |

All 160 timed executions (4,960 blob verifications, 16,480 frames) passed; zero GPU failures or direct CPU fallback in these runs. Positive reductions mean lower time, not throughput uplift. Zero-GPU configurations illustrate ordinary timing noise; no GPU benefit can be attributed there. Best GPU-active wall reductions in this sweep are about 11% for streaming. The physical-device-aware policy mostly selects CPU on this small corpus, so isolated saturated GPU benchmark throughput is not a prediction of application gain. No production profile is enabled.

Reproduce with the checked-in JSON profiles, adjusting the absolute nvcomp_library path to the locally installed library. Run cargo build --release --locked -p sccache-build --features gpu-cas --example cas_codec_probe, then cas_codec_probe CPU.json MIXED.json CORPUS PRODUCERS 5 stream (or stage). Raw CSV and exact calibration-derived profiles are retained beside this note.
