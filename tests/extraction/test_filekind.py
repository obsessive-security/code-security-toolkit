import pytest

from osvtool.extraction.filekind import file_kind, is_test, language


@pytest.mark.parametrize("path,kind", [
    ("src/main/java/a/Foo.java", "java"),
    ("src/main/kotlin/A.kt", "kotlin"),
    ("src/test/java/a/FooTest.java", "test"),
    ("core/src/it/X.java", "test"),
    ("a/FooTests.kt", "test"),
    ("test/Foo.java", "test"),
    ("src/test/kotlin/X.kt", "test"),
    ("src/main/resources/x/index.jelly", "view"),
    ("web/a.jsp", "view"),
    ("x.vm", "view"),
    ("x.ftl", "view"),
    ("src/main/webapp/js/a.js", "view"),
    ("conf/web.xml", "config"),
    ("a.properties", "config"),
    ("a.yml", "config"),
    ("pom.xml", "build"),
    ("mod/pom.xml", "build"),
    ("build.gradle", "build"),
    ("settings.gradle.kts", "build"),
    ("README.md", "other"),
    ("native/a.c", "other"),
])
def test_file_kind_table(path, kind):
    assert file_kind(path) == kind


@pytest.mark.parametrize("path,lang", [
    ("A.java", "java"), ("A.kt", "kotlin"), ("a.kts", "kotlin"),
    ("A.scala", "scala"), ("A.groovy", "groovy"), ("a.clj", "clojure"),
    ("a.js", "js"), ("a.rb", "ruby"), ("a.c", "c"), ("a.h", "c"),
    ("a.cpp", "c"), ("a.jelly", "other"),
])
def test_language_table(path, lang):
    assert language(path) == lang


def test_is_test():
    assert is_test("src/test/java/X.kt")
    assert not is_test("src/main/java/X.java")
