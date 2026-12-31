# Offline metadata review

Of 300 sampled links, 116 have a matching advisory identifier or recognized tracker/PR reference and are classified supported; 184 are inconclusive. The initial narrower tracker mapping yielded 65 supported and 235 inconclusive. Metadata may have been used for selection and is not independent confirmation. Four commit messages were unavailable; 30 had a matching advisory identifier. An empty available message is distinguished from an unavailable message. There are 27 matching same-repository PR references and 69 matching recognized tracker references; these overlap and are not distinct-link counts.

Tracker mappings require project ownership and host: Jenkins SECURITY, XWiki XWIKI, RESTEasy RESTEASY, Liferay LPS/LPE, selected JBoss project tickets, Apache and OpenDaylight. Apache's host mapping remains owner-wide rather than individually project-scoped and should be reviewed. Other namespaces are unverified. Fixed-version checks produced 88 ancestor results, 79 non-ancestor-or-unknown results and 450 unavailable mappings per version. Generic tags are omitted for multiple or unknown packages; single-package generic tags remain exploratory, not proof of support.

Sample SHA-256 `a7e24f08e0ecdcd0bf040c5281c3959126226fe1a78a091e4be4e096df972a4a`; baseline `9bbd3ba82b37d694cfe16d10fd5d7e953e452c59db46a27032dea04034404370`; results `abb9f081852f4bd37b2bd8ed3e4a9160fcbfeaeae5bb3d691993e07d0a35b4d6`; evidence `b9915c94e9385ad8b81917590a83ee66553a46f8cc445ef0abe704136e91139e`. Both CSVs replayed byte-for-byte, using local mirrors with lazy fetch and replacement objects disabled:

```sh
python3 researches/datasources-comparison/refresh/corroboration/check.py workspace/runs/comparison/refresh/corroboration-replay
```
