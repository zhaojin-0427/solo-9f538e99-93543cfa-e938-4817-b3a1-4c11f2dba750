# Ownet self-check report

- Result: **PASS** (22/22 checks passed, 0 failed)
- Duration: 30.1s
- Python: 3.11.2 on linux
- Output directory: `/tmp/solo-check.xvormem1`

## Metrics

- `output_dir`: /tmp/solo-check.xvormem1
- `auto_temp`: True
- `good_package_bytes`: 1884799
- `cut_package_bytes`: 31552
- `idle_rss_bytes`: 23511040
- `batch_200000_seconds`: 9.52
- `rss_after_200k_batch_bytes`: 56561664
- `rss_peak_bytes`: 69607424
- `volume_used_before_restart_bytes`: 1949523
- `restarted_pid`: 3292
- `rss_after_restart_batch_bytes`: 41271296
- `rss_peak_overall_bytes`: 51351552
- `volume_used_final_bytes`: 1949523

## Checks

| # | Check | Result | ms | Detail |
|---|-------|--------|----|--------|
| 1 | 01 attached sample artifacts and size limits | ✅ | 3 | good=1884799B (<=4MiB), cut=31552B (<=128KiB), bad=12 |
| 2 | 02 service starts and /healthz reports subprocess pid | ✅ | 303 | pid=2620 port=59957 |
| 3 | 03 idle resident memory under 80 MiB | ✅ | 2 | rss=22.4 MiB |
| 4 | 04 all 12 structural bad packages rejected (422 + reason) | ✅ | 85 | 12 bad packages all 422 with exact reasons; state unchanged |
| 5 | 05 host-bits/conflict/empty-label/bad-cidr rejected at compile | ✅ | 10 | 6 semantic specs + malformed bodies -> 422; no libraries created |
| 6 | 06 publish 200k dual-stack good package by name | ✅ | 619 | dual rev1 entries=200000 holes=5 bytes=1884799 nodes=380626 |
| 7 | 07 manifest edge/spread probes (single lookup) all match | ✅ | 484 | 600 manifest probes match reference and service |
| 8 | 08 exemption hole returns miss and does not fall back | ✅ | 3 | hole hits return miss at hole CIDR without parent fallback |
| 9 | 09 streaming batch 200000 queries vs independent trie | ✅ | 12344 | 200000 streamed results in 9.5s, all match reference; per-case output in cases/ |
| 10 | 10 resident/peak RSS stays within 80 MiB under 200k batch | ✅ | 1 | rss=53.9 MiB peak=66.4 MiB |
| 11 | 11 publish cut /16 package into fresh library | ✅ | 5 | cut16 published: 31552B, entries=770 |
| 12 | 12 cut sub-package lookup equivalence inside /16 | ✅ | 147 | 1542 in-subnet probes identical between source and cut |
| 13 | 13 cut endpoint reproducibility and publish_as | ✅ | 510 | cut API reproduces attached bytes; publish_as works; empty cut 422 |
| 14 | 14 batch pinned to opening revision across replace + bad package | ✅ | 4806 | paced stream pinned to rev1 through bad upload + rev2 swap; new requests rev2 |
| 15 | 15 batch pinned across offline; unknown library -> 404 | ✅ | 4027 | paced stream survives offline; post-delete requests 404; republish fresh |
| 16 | 16 unknown library returns 404 with reason | ✅ | 4 | stats/lookup/batch on unknown name all 404 library_not_found |
| 17 | 17 volume peak accounting and old-revision GC | ✅ | 5 | volume=1.86 MiB (<=16); one pkg per library; no temps |
| 18 | 18 CLI compile/inspect/cut smoke | ✅ | 981 | CLI compile/inspect/cut all work |
| 19 | 19 restart from same volume restores online libraries | ✅ | 935 | restarted pid=3292; 5 libraries restored; lookups consistent |
| 20 | 20 post-restart batch + RSS budget | ✅ | 800 | post-restart 20k batch ok; rss=39.4 MiB peak=49.0 MiB |
| 21 | 21 final volume usage within 16 MiB | ✅ | 0 | final volume=1.86 MiB (<=16) |
| 22 | 22 docker compose (optional, pass --with-docker) | ✅ | 0 | skipped: --with-docker not given; compose files are in repo root |
