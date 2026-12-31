import json

from osvtool import cli
from osvtool.repositories import repomap


def adv(refs=(), pkgs=("org.x:lib",), withdrawn=False):
    rec = {
        "id": "GHSA-x", "modified": "m",
        "affected": [{"package": {"ecosystem": "Maven", "name": n}} for n in pkgs],
        "references": [{"type": t, "url": u} for t, u in refs],
    }
    if withdrawn:
        rec["withdrawn"] = "2024-01-01T00:00:00Z"
    return rec


def test_package_first_then_commit_repo():
    osv = adv([("WEB", "https://github.com/o/r2/commit/" + "a" * 40),
               ("PACKAGE", "https://github.com/o/r")])
    assert repomap.select_repos(osv, {}) == [
        ("https://github.com/o/r", "package_ref"),
        ("https://github.com/o/r2", "commit_ref"),
    ]


def test_dedupe_case_insensitive_and_advisory_repo():
    osv = adv([("PACKAGE", "https://github.com/O/R"),
               ("WEB", "https://github.com/o/r/commit/" + "b" * 40),
               ("WEB", "https://github.com/o/r3/security/advisories/GHSA-aaaa-bbbb-cccc")])
    assert repomap.select_repos(osv, {}) == [
        ("https://github.com/O/R", "package_ref"),
        ("https://github.com/o/r3", "advisory_repo"),
    ]


def test_denied_repo_never_returned():
    osv = adv([("WEB", "https://github.com/pypa/advisory-database/commit/" + "c" * 40),
               ("PACKAGE", "https://github.com/pypa/advisory-database")])
    assert repomap.select_repos(osv, {}) == []


def test_learned_package_when_no_links():
    m = {"package": {"org.x:lib": "https://github.com/x/lib"}, "group": {"org.x": "https://github.com/x/all"}}
    assert repomap.select_repos(adv(), m) == [
        ("https://github.com/x/lib", "learned_package"),
        ("https://github.com/x/all", "learned_group"),
    ]


def test_learned_not_used_when_links_exist():
    m = {"package": {"org.x:lib": "https://github.com/x/lib"}, "group": {}}
    osv = adv([("PACKAGE", "https://github.com/o/r")])
    assert repomap.select_repos(osv, m) == [("https://github.com/o/r", "package_ref")]


def test_group_rule_jenkins_plugin():
    got = repomap.select_repos(adv(pkgs=("org.jenkins-ci.plugins:foo",)), {})
    assert got == [
        ("https://github.com/jenkinsci/foo-plugin", "group_rule"),
        ("https://github.com/jenkinsci/foo", "group_rule"),
    ]


def test_group_rule_apache_and_unsafe_artifact():
    got = [r for r, _ in repomap.select_repos(adv(pkgs=("org.apache.commons:commons-text",)), {})]
    assert got == ["https://github.com/apache/commons-text", "https://github.com/apache/commons"]
    assert repomap.select_repos(adv(pkgs=("org.jenkins-ci.plugins:../evil",)), {}) == []


def test_non_maven_packages_ignored():
    osv = adv()
    osv["affected"].append({"package": {"ecosystem": "npm", "name": "org.jenkins-ci.plugins:foo"}})
    assert repomap.select_repos(osv, {}) == []


def _write(ds, name, rec):
    d = ds / name
    d.mkdir(parents=True)
    (d / "osv.json").write_text(json.dumps(rec))


def test_build_repo_map_majority(tmp_path):
    ds = tmp_path / "Maven"
    _write(ds, "A", adv([("PACKAGE", "https://github.com/o/r")], pkgs=("org.g:a",)))
    _write(ds, "B", adv([("PACKAGE", "https://github.com/o/r")], pkgs=("org.g:a",)))
    _write(ds, "C", adv([("PACKAGE", "https://github.com/o/other")], pkgs=("org.g:a",)))
    _write(ds, "D", adv([("PACKAGE", "https://github.com/o/z")], pkgs=("org.h:b",), withdrawn=True))
    m = repomap.build_repo_map(ds)
    assert m["package"] == {"org.g:a": "https://github.com/o/r"}
    assert m["group"] == {}  # o/r has 2/3 < 80% of org.g votes


def test_build_repo_map_group_threshold(tmp_path):
    ds = tmp_path / "Maven"
    for i in range(4):
        _write(ds, f"A{i}", adv([("PACKAGE", "https://github.com/o/r")], pkgs=(f"org.g:a{i}",)))
    _write(ds, "B", adv([("PACKAGE", "https://github.com/o/x")], pkgs=("org.g:b",)))
    m = repomap.build_repo_map(ds)
    assert m["group"] == {"org.g": "https://github.com/o/r"}  # 4/5 = 80%


def test_cli_build_repo_map(tmp_path):
    ds = tmp_path / "Maven"
    _write(ds, "A", adv([("PACKAGE", "https://github.com/o/r")]))
    assert cli.main(["build-repo-map", "--dataset", str(ds)]) == 0
    m = json.loads((ds / "_repo_map.json").read_text())
    assert m["package"] == {"org.x:lib": "https://github.com/o/r"}


def test_dead_package_ref_falls_back_and_web_ref_matches_package():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "io.spray:spray-json_2.11"}}],
           "references": [{"type": "PACKAGE", "url": "https://github.com/spray/spray-jso"},
                          {"type": "WEB", "url": "https://github.com/spray/spray-json/issues/277"},
                          {"type": "WEB", "url": "https://github.com/someone/Disclosures/blob/master/x.md"}]}
    assert select_repos(osv, {})[0] == ("https://github.com/spray/spray-jso", "package_ref")
    alive = lambda u: not u.endswith("spray-jso")  # noqa: E731
    assert select_repos(osv, {}, alive)[0] == ("https://github.com/spray/spray-json", "web_ref")
    assert all("Disclosures" not in u for u, _ in select_repos(osv, {}, alive))


def test_no_plugin_plugin_guess():
    from osvtool.repositories.repomap import _rule_repos
    assert "https://github.com/jenkinsci/youtrack-plugin-plugin" not in _rule_repos("org.jenkins-ci.plugins:youtrack-plugin")
    assert "https://github.com/jenkinsci/youtrack-plugin" in _rule_repos("org.jenkins-ci.plugins:youtrack-plugin")


def test_parent_group_fallback():
    m = {"package": {}, "group": {"org.apache.axis2": "https://github.com/apache/axis-axis2-java-core"}}
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.axis2.wso2:axis2"}}]}
    assert repomap.select_repos(osv, m)[0] == ("https://github.com/apache/axis-axis2-java-core", "learned_group")
    m2 = {"package": {}, "group": {"org.apache": "https://github.com/apache/x"}}  # never a 2-part parent
    osv2 = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.zzz:a"}}]}
    assert ("https://github.com/apache/x", "learned_group") not in repomap.select_repos(osv2, m2)


def test_jenkins_advisory_with_custom_group():
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "com.soasta.jenkins:cloudtest"}}],
           "references": [{"type": "WEB", "url": "https://jenkins.io/security/advisory/2019-04-03/#SECURITY-1054"}]}
    urls = [u for u, _ in repomap.select_repos(osv, {})]
    assert urls[:2] == ["https://github.com/jenkinsci/cloudtest-plugin", "https://github.com/jenkinsci/cloudtest"]


def test_known_project_rules():
    from osvtool.repositories.repomap import _rule_repos
    assert _rule_repos("org.springframework.cloud:spring-cloud-openfeign-core")[0] == \
        "https://github.com/spring-cloud/spring-cloud-openfeign"
    assert "https://github.com/jenkinsci/jclouds-plugin" in _rule_repos("org.jenkins-ci.plugins:jclouds-jenkins")
    assert _rule_repos("org.mongodb:mongodb-driver-sync") == ["https://github.com/mongodb/mongo-java-driver"]


def test_round3_repo_rules():
    from osvtool.repositories.repomap import select_repos
    def osv(name, refs):
        return {"affected": [{"package": {"ecosystem": "Maven", "name": name}}],
                "references": [{"type": t, "url": u} for t, u in refs]}
    got = [u for u, _ in select_repos(osv("org.apache.sling:org.apache.sling.api", []), {})]
    assert got[0] == "https://github.com/apache/sling-org-apache-sling-api"
    got = [u for u, _ in select_repos(osv("org.jeecgframework.jimureport:jimureport-spring-boot-starter",
                                          [("PACKAGE", "https://github.com/jeecgboot/JeecgBoot"),
                                           ("WEB", "https://github.com/jeecgboot/jimureport/releases/tag/v2.5.4")]), {})]
    assert "https://github.com/jeecgboot/jimureport" in got
    got = [u for u, _ in select_repos(osv("com.ruoyi:ruoyi", [("WEB", "https://github.com/x/RuoYi-v4.6-vulnerability")]), {})]
    assert not any("vulnerability" in u for u in got)


def test_imported_links_never_displace_the_package_repo():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "com.acme:widget"}}],
           "references": [{"type": "FIX", "url": "https://github.com/other/unrelated/commit/" + "a" * 40, "source": "nvd"}]}
    got = select_repos(osv, {"package": {"com.acme:widget": "https://github.com/acme/widget"}})
    assert got == [("https://github.com/acme/widget", "learned_package")]  # other owner: not this package's
    osv["references"].append({"type": "FIX", "url": "https://github.com/acme/widget-core/commit/" + "b" * 40, "source": "pkb"})
    got = select_repos(osv, {"package": {"com.acme:widget": "https://github.com/acme/widget"}})
    assert got == [("https://github.com/acme/widget", "learned_package"),
                   ("https://github.com/acme/widget-core", "extra_ref")]


def test_siblings_case_insensitive_and_on_fallback_paths():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.tomcat:tomcat"}}],
           "references": [{"type": "PACKAGE", "url": "https://github.com/Apache/Tomcat"}]}
    assert [u for u, _ in select_repos(osv, {})][1:] == ["https://github.com/apache/tomcat80", "https://github.com/apache/tomcat55"]
    osv["references"] = []
    got = select_repos(osv, {"package": {"org.apache.tomcat:tomcat": "https://github.com/apache/tomcat"}})
    assert [u for u, _ in got][:3] == ["https://github.com/apache/tomcat", "https://github.com/apache/tomcat80",
                                       "https://github.com/apache/tomcat55"]


def test_imported_issue_link_selects_its_repo():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "com.acme:widget"}}],
           "references": [{"type": "FIX", "url": "https://github.com/acme/widget/issues/42", "source": "glad"}]}
    assert select_repos(osv, {}) == [("https://github.com/acme/widget", "extra_ref")]


def test_imported_issue_link_ignored_when_advisory_has_a_repo():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.solr:solr-core"}}],
           "references": [{"type": "PACKAGE", "url": "https://github.com/apache/solr"},
                          {"type": "WEB", "url": "https://github.com/someone/poc/issues/3", "source": "nvd"}]}
    assert "https://github.com/someone/poc" not in [u for u, _ in select_repos(osv, {})]


def test_imported_link_kept_for_moved_repo_upstream_or_artifact_repo():
    from osvtool.repositories.repomap import select_repos
    def osv(pkg, url):
        return {"affected": [{"package": {"ecosystem": "Maven", "name": pkg}}],
                "references": [{"type": "PACKAGE", "url": "https://github.com/own/" + pkg.split(":")[1]},
                               {"type": "FIX", "url": url + "/commit/" + "a" * 40, "source": "pkb"}]}
    moved = select_repos(osv("org.glassfish:mojarra", "https://github.com/javaserverfaces/mojarra"), {})
    assert ("https://github.com/javaserverfaces/mojarra", "extra_ref") in moved
    art = select_repos(osv("org.springframework.security:spring-security-core",
                           "https://github.com/spring-projects/spring-security"), {})
    assert ("https://github.com/spring-projects/spring-security", "extra_ref") in art
    generic = select_repos(osv("io.netty:netty-codec-http2", "https://github.com/kazu-yamamoto/http2"), {})
    assert all(s != "extra_ref" for _, s in generic)


def test_imported_link_generic_repo_name_never_related():
    from osvtool.repositories.repomap import select_repos
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "com.vendor:widget-server"}}],
           "references": [{"type": "PACKAGE", "url": "https://github.com/vendor/server"},
                          {"type": "FIX", "url": "https://github.com/other/server/commit/" + "a" * 40, "source": "nvd"}]}
    assert all(s != "extra_ref" for _, s in select_repos(osv, {}))
