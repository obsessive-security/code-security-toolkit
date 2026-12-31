# Retained reference check

Among 300 representative links drawn from 1,682 distinct patch IDs, 62 have matching retained reference evidence classified reused; 238 are inconclusive. Evidence includes 10 exact extra-reference URLs, 36 scoped tracker matches, and 20 same-repository PR matches; these counts overlap. Digest-verified retained publisher records cover an alias for 35 of the 300 sampled rows; none contained an exact matching commit URL. Evidence for one representative does not establish evidence for other advisory links sharing its patch ID. A missing direct reference does not refute a link.

The check records 216 matching retained candidate rows and 84 cases without a matching candidate. The evidence distinguishes a candidate selected by a matching manifest fix's candidate ID from a retained candidate whose selection is not established. Extra references were available to selection, so their repetition is not independent corroboration. Tracker namespaces and alternate official mappings were not exhaustively assessed; the result is a partial evidence check, not an estimate of correctness or absence of external support.

Sample SHA-256 `3cf3b747562e8357afd556f2543b239cd5f03e97efb770f5e78e16c211f0f17e`; cohort `ba06ffddceb74600cf2aa2f151bcc1b105970afd3e5f8dcfe85d732eafa2471b`; results `0ab258ea75798f5a8aeff250cea97c736a2d01d342e7e9e6e94353628b08e154`; evidence `179b2f567430434aa29216041cacccaec8fc49a940ee6e3385bd236d47dd88c7`. Offline replay matched both outputs byte-for-byte:

```sh
python3 researches/datasources-comparison/refresh/gap/corroboration/check.py workspace/runs/comparison/refresh/gap/corroboration-replay
```
