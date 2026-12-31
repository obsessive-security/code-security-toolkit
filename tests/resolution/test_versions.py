from osvtool.resolution.versions import match_tag, next_tag_after, tag_names, version_key, vhash


def test_vhash():
    assert vhash("1234.v5678abcdef12") == "5678abcdef12"
    assert vhash("1234.v5678abcdef12-2") == "5678abcdef12"
    assert vhash("1.2.3") is None
    assert vhash("1.vABCDEF1") is None
    assert vhash("1.v123456") is None  # too short


def test_tag_names_order_and_content():
    names = tag_names("2.3.1", "commons-text", "commons-text")
    assert names[:5] == ["2.3.1", "v2.3.1", "commons-text-2.3.1",
                         "rel/commons-text-2.3.1", "release-2.3.1"]
    assert "2.3.1.Final" in names
    assert "2.3.1.RELEASE" in names
    assert len(names) == len(set(names))


def test_tag_names_repo_name():
    names = tag_names("1.0", "core", "myrepo")
    assert "myrepo-1.0" in names and "rel/myrepo-1.0" in names


def test_match_tag_exact_first():
    assert match_tag("2.3.1", ["V2.3.1", "v2.3.1", "2.3.1"], "a", "r") == "2.3.1"


def test_match_tag_case_insensitive():
    assert match_tag("2.3.1", ["V2.3.1"], "a", "r") == "V2.3.1"
    assert match_tag("2.3.1", ["Commons-Text-2.3.1"], "commons-text", "r") == "Commons-Text-2.3.1"


def test_match_tag_underscore():
    assert match_tag("2.3.1", ["2_3_1"], "a", "r") == "2_3_1"
    assert match_tag("2.3.1", ["X_2_3_1"], "a", "r") is None


def test_match_tag_none():
    assert match_tag("2.3.1", ["v2.3.0", "v2.3.2"], "a", "r") is None
    assert match_tag("2.3.1", [], "a", "r") is None


def test_version_key_order():
    k = version_key
    assert k("1.2.3-RC1") < k("1.2.3")
    assert k("1.2") < k("1.2.1")
    assert k("1.2.3.Final") == k("1.2.3")
    assert k("1.2.3-alpha1") < k("1.2.3-beta1") < k("1.2.3-RC1") < k("1.2.3")
    assert k("1.2.3-RC1") < k("1.2.3-RC2")
    assert k("1.2.3") < k("1.2.3.sp1") < k("1.2.4")
    assert k("1.2.3-SNAPSHOT") < k("1.2.3")
    assert k("1.9") < k("1.10")
    assert k("7.4.3.fp11") < k("7.4.3.fp12") < k("7.4.4")
    assert k("7.4.3") < k("7.4.3.fp1")
    assert k("2024.q1.3") < k("2024.q1.10") < k("2024.q2.0")


def test_version_key_never_raises():
    for s in ["", "abc", "....", "1" * 5000, "-", "\x00", "1.2.3-" + "a" * 10000, None]:
        version_key(s)
    assert version_key("x" * 10) == version_key("x" * 10)


def test_next_tag_after_same_line():
    assert next_tag_after("2.3.1", ["v2.3.0", "v2.3.2", "v2.4.0"], "a", "r") == "v2.3.2"
    assert next_tag_after("2.3.1", ["v2.3.0", "v2.4.0", "v2.3.9", "v2.3.2"], "a", "r") == "v2.3.2"


def test_next_tag_after_fallback_overall():
    assert next_tag_after("2.3.1", ["v2.3.0", "v3.0.0", "v2.4.0"], "a", "r") == "v2.4.0"
    assert next_tag_after("2.3.1", ["v2.3.0", "v2.3.1"], "a", "r") is None


def test_next_tag_after_prefixes_and_unparseable():
    tags = ["nightly", "commons-text-2.3.2", "foo-bar", "rel/commons-text-2.3.3", "2_3_4"]
    assert next_tag_after("2.3.1", tags, "commons-text", "r") == "commons-text-2.3.2"
    assert next_tag_after("2.3.2", tags, "commons-text", "r") == "rel/commons-text-2.3.3"
    assert next_tag_after("2.3.3", tags, "commons-text", "r") == "2_3_4"


def test_prerelease_before_zero_suffixed_release():
    k = version_key
    assert k("1.0.0-RC1") < k("1.0.0")
    assert k("1.0.0-RC1") < k("1.0")
    assert k("1.0-RC1") < k("1.0")
    assert k("2.0.0-beta1") < k("2.0")
    assert k("1.2.0-RC1") < k("1.2")
    assert k("1.2-RC1") < k("1.2.0")
    assert k("1.0.1") > k("1.0")


def test_next_tag_after_prefers_release():
    assert next_tag_after("1.2.3", ["v1.2.4-RC1", "v1.2.4"], "a", "r") == "v1.2.4"
    assert next_tag_after("1.2.3", ["v1.2.4-RC1"], "a", "r") == "v1.2.4-RC1"
    assert next_tag_after("1.2.3", ["v1.2.4-RC1", "v1.3.0"], "a", "r") == "v1.3.0"


def test_unknown_qualifier_sorts_just_after_release():
    k = version_key
    assert k("1.0.0-foo") < k("1.0.1")
    assert k("1.0-foo") < k("1.0.1")
    assert k("1.0.0") < k("1.0.0-foo")


def test_unified_model():
    k = version_key
    assert k("1.0-foo") < k("1.0.0.1")
    assert k("1.0.0-foo") == k("1.0-foo")
    assert k("1.0.0-RC1") == k("1.0-RC1")
    assert k("1.0.0") == k("1")
    assert k("1.0") < k("1.0-foo") < k("1.0.0.1")


def test_sort_consistent_with_pairwise_compare():
    import functools
    import itertools
    vs = ["1.0", "1.0.0", "1.0.0-RC1", "1.0-RC1", "1.0-foo", "1.0.0-foo", "1.0.0.1",
          "1.0.1", "1.2", "1.2-RC1", "1.2.0-RC1", "1.2.3", "1.2.3.Final", "1.2.3-RC2",
          "1.2.3-alpha1", "1.2.3-beta1", "1.2.3-SNAPSHOT", "1.2.3.sp1", "1.2.4", "1.9",
          "1.10", "2.0.0-beta1", "2.0", "7.4.3", "7.4.3.fp1", "7.4.3.fp12", "7.4.4",
          "2024.q1.3", "2024.q1.10", "2024.q2.0", "", "abc"]
    keys = [version_key(v) for v in vs]
    cmp = lambda a, b: -1 if a < b else (1 if b < a else 0)  # noqa: E731
    ordered = sorted(keys, key=functools.cmp_to_key(cmp))
    assert ordered == sorted(keys)
    pos = {id(x): i for i, x in enumerate(ordered)}
    for a, b in itertools.product(keys, keys):
        if a < b:
            assert pos[id(a)] < pos[id(b)]
    for a, b, c in itertools.product(keys, repeat=3):
        if a < b and b < c:
            assert a < c


def test_prev_tag_before():
    from osvtool.resolution.versions import prev_tag_before
    tags = ["v1.0", "v1.0.1", "v1.1", "v2.0-RC1", "v1.2", "v0.9"]
    assert prev_tag_before("1.1", tags, "a", "r") == "v1.0.1"
    assert prev_tag_before("1.0.2", tags, "a", "r") == "v1.0.1"
    assert prev_tag_before("2.0", tags, "a", "r") == "v1.2"  # pre-release skipped
    assert prev_tag_before("0.9", tags, "a", "r") is None


def test_tag_schemes_seen_in_the_dataset():
    from osvtool.resolution.versions import match_tag, prev_tag_before
    shiro = ["shiro-root-1.5.1", "shiro-root-1.5.2", "shiro-root-1.5.2-release-vote1", "shiro-root-1.4.2"]
    assert match_tag("1.5.2", shiro, "shiro-core", "shiro") == "shiro-root-1.5.2"
    assert prev_tag_before("1.5.2", shiro, "shiro-core", "shiro") == "shiro-root-1.5.1"
    struts = ["STRUTS_2_3_16_3", "STRUTS_2_3_20", "STRUTS_2_3_20_1"]
    assert match_tag("2.3.20", struts, "struts2-core", "struts") == "STRUTS_2_3_20"
    assert prev_tag_before("2.3.20", struts, "struts2-core", "struts") == "STRUTS_2_3_16_3"
    solr = ["releases/lucene-solr/8.5.2", "releases/lucene-solr/8.6.0", "releases/solr/9.0.0"]
    assert match_tag("8.6.0", solr, "solr-parent", "solr") == "releases/lucene-solr/8.6.0"
    assert prev_tag_before("8.6.0", solr, "solr-parent", "solr") == "releases/lucene-solr/8.5.2"
    liferay = ["7.3.4-ga5", "7.3.5-ga6", "7.3.10-ga1"]
    assert match_tag("7.3.5", liferay, "release.portal.bom", "liferay-portal") == "7.3.5-ga6"
    jenkins = ["6.848.ve3b_fd7839a_81", "6.815.v0dd5a_cb_40e0e", "cloudbees-folder-6.0.0"]
    assert match_tag("6.848.ve3b", jenkins, "cloudbees-folder", "cloudbees-folder-plugin") == "6.848.ve3b_fd7839a_81"
    # another module's tags are not this package's releases
    assert match_tag("1.2", ["other-module-1.2"], "mine", "repo") is None
    assert match_tag("1.2", ["1.2.1"], "a", "r") is None


def test_jenkins_incremental_and_attached_prefixes():
    from osvtool.resolution.versions import match_tag, prev_tag_before, version_key
    assert version_key("852.v8d35f0960a_43") < version_key("853.v4a_1a_dd947520")
    tags = ["852.v8d35f0960a_43", "853.v4a_1a_dd947520", "851.vabc1234567"]
    assert match_tag("853.v4a", tags, "azure-vm-agents", "azure-vm-agents-plugin") == "853.v4a_1a_dd947520"
    assert prev_tag_before("853.v4a", tags, "azure-vm-agents", "azure-vm-agents-plugin") == "852.v8d35f0960a_43"
    pg = ["REL42.2.27", "REL42.2.28", "REL42.3.9"]
    assert match_tag("42.2.28", pg, "postgresql", "pgjdbc") == "REL42.2.28"
    assert prev_tag_before("42.2.28", pg, "postgresql", "pgjdbc") == "REL42.2.27"
    dk = ["de.tudarmstadt.ukp.dkpro.core-1.10.0", "de.tudarmstadt.ukp.dkpro.core-1.11.0"]
    assert match_tag("1.11.0", dk, "de.tudarmstadt.ukp.dkpro.core.api.datasets-asl", "dkpro-core") == dk[1]
    vote = ["shiro-root-1.5.1", "shiro-root-1.5.1-release-vote2", "shiro-root-1.5.2"]
    assert prev_tag_before("1.5.2", vote, "shiro-core", "shiro") == "shiro-root-1.5.1"


def test_prev_and_next_tag_lines():
    from osvtool.resolution.versions import next_tag_after, prev_tag_before
    cas = ["cassandra-3.11.19", "cassandra-4.0-beta1", "cassandra-4.0-beta2"]
    assert prev_tag_before("4.0-beta2", cas, "cassandra-all", "cassandra") == "cassandra-4.0-beta1"
    tom = ["8.5.100", "9.0.0", "9.0.1"]
    assert next_tag_after("8.5.100", tom, "tomcat", "tomcat") is None  # never across majors
    assert next_tag_after("9.0.0", tom, "tomcat", "tomcat") == "9.0.1"


def test_more_tag_schemes():
    from osvtool.resolution.versions import match_tag, prev_tag_before
    hive = ["rel/release-2.3.0", "rel/release-2.3.1", "rel/storage-release-2.3.1"]
    assert match_tag("2.3.1", hive, "hive", "hive") == "rel/release-2.3.1"
    assert prev_tag_before("2.3.1", hive, "hive", "hive") == "rel/release-2.3.0"
    bc = ["r1rv63", "r1rv64", "r1rv64v1"]
    assert match_tag("1.64", bc, "bcprov-jdk14", "bc-java") == "r1rv64"
    assert prev_tag_before("1.64", bc, "bcprov-jdk14", "bc-java") == "r1rv63"
    oc = [f"build_{n}_0_0" for n in range(10, 17)]  # the repo-wide scheme (dominant prefix)
    assert match_tag("16.0", oc, "opencms-core", "opencms-core") == "build_16_0_0"
    inl = ["1.2.0-incubating-RC0", "1.3.0-RC0", "1.3.0-RC1"]
    assert match_tag("1.3.0", inl, "inlong-common", "inlong") == "1.3.0-RC1"
    atlas = ["release-0.7-rc2", "release-0.7.1-rc0", "release-0.7.1-rc3"]
    assert match_tag("0.7.1-incubating", atlas, "atlas-common", "atlas") == "release-0.7.1-rc3"
    assert prev_tag_before("0.7.1-incubating", atlas, "atlas-common", "atlas") == "release-0.7-rc2"


def test_suffix_and_build_tags():
    from osvtool.resolution.versions import match_tag
    assert match_tag("1.5.2.1", ["v1.5.2.0-PN", "v1.5.2.1-PN"], "x", "y") == "v1.5.2.1-PN"
    assert match_tag("3.21.2", ["release-3.21.0-05", "release-3.21.2-03"], "x", "y") == "release-3.21.2-03"
    assert match_tag("21.0.2", ["21.0.2+0", "21.0.2-ga", "21.0.1+6"], "javafx", "jfx21u") == "21.0.2-ga"


def test_prerelease_fix_skips_its_own_votes():
    from osvtool.resolution.versions import prev_tag_before
    tags = ["2.11.0.M4", "2.11.0.M5-RC2", "2.11.0.M5-RC3", "2.11.0.M5"]
    assert prev_tag_before("2.11.0.M5", tags, "xwiki-platform-oldcore", "xwiki-platform") == "2.11.0.M4"


def test_vhash_underscores_and_history_tags():
    from osvtool.resolution.versions import match_tag, vhash
    assert vhash("588.v576c103a_ff86") == "576c103aff86"
    assert vhash("587.588.v850a_20a_30162") == "850a20a30162"
    assert vhash("205.v4cb") is None
    assert match_tag("5.3", ["history/branches/lucene-solr/lucene_solr_5_3", "releases/lucene-solr/5.3.0"],
                     "solr-core", "solr") == "releases/lucene-solr/5.3.0"


def test_platform_version_prefix():
    from osvtool.resolution.versions import match_tag, prev_tag_before
    tags = ["v1.20.1-1.118.0", "v1.20.1-1.119.0", "v1.21.1-1.119.0", "v26.1.2-1.119.0"]
    assert match_tag("1.119.0", tags, "cc-tweaked-1.20.1-core", "CC-Tweaked") == "v1.20.1-1.119.0"
    assert prev_tag_before("1.119.0", tags, "cc-tweaked-1.20.1-core", "CC-Tweaked") == "v1.20.1-1.118.0"


def test_round3_tag_rules():
    from osvtool.resolution.versions import next_tag_after, prev_tag_before, vhash
    # a Go sub-module's tags are not the Java releases; RC-only releases above the last release
    tags = ["inlong-sdk/dataproxy-sdk-twins/dataproxy-sdk-golang/v1.0.8", "1.5.0-RC0", "1.6.0-RC0", "1.6.0-RC1"]
    assert prev_tag_before("1.6.0", tags, "inlong-manager", "inlong") == "1.5.0-RC0"
    assert prev_tag_before("2.8.0", ["V0.30", "2.6.0-rc1", "2.7.0-rc1", "2.8.0-rc1"], "hop", "hop") == "2.7.0-rc1"
    assert prev_tag_before("4.0.2", ["3.3.0", "4.0.1RC1", "4.0.2"], "openmeetings", "openmeetings") == "4.0.1RC1"
    # releases over builds of the same version
    assert prev_tag_before("17.0.1", ["17.0.0-6", "17.0.0", "17.0.1"], "keycloak-core", "keycloak") == "17.0.0"
    kotlin = [f"build-1.4.20-{i}" for i in range(300, 310)] + ["v1.4.20", "v1.4.21"]
    assert prev_tag_before("1.4.21", kotlin, "kotlin-stdlib", "kotlin") == "v1.4.20"
    assert vhash("9.4.11.v20180605") is None
    # no abandoned pre-release of another line as the "next" release
    assert next_tag_after("1.2.17", ["log4j-1.2.17", "v1_3alpha_1"], "log4j", "logging-log4j1") is None


def test_staged_release_prefix():
    from osvtool.resolution.versions import match_tag
    tags = ["release-1.0.7", "staged-release-1.0.8", "delivery-pipeline-plugin-1.0.7"]
    assert match_tag("1.0.8", tags, "delivery-pipeline-plugin", "delivery-pipeline-plugin") == "staged-release-1.0.8"
