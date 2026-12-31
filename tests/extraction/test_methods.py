import threading

from osvtool.extraction.methods import extract, overlapping, safe_filename

JAVA = b"""package org.x;

import java.util.*;

public class Outer {
    public Outer(int a) {
        this.a = a;
    }

    void foo(int x) {}

    void foo(String s) {}

    @Override
    public void run() {
        Runnable r = new Runnable() {
            public void run() {
                System.out.println("inner");
            }
        };
    }

    <T> void gen(List<Map<String,  Integer>> m, int... rest) {}

    static class Inner {
        void deep() {}
    }

    interface Api {
        void call(long id);
    }

    enum Kind {
        A;
        void k() {}
    }
}
"""

KOTLIN = b"""package a.b

class Foo(val y: Int) {
    constructor(s: String) : this(1) {}

    fun bar(x: Int): Int {
        val r = object : Runnable {
            override fun run() {}
        }
        fun local() {}
        return x
    }

    class Inner {
        fun h(m: Map<String, List<Int>>, vararg z: Int) {}
    }

    companion object {
        fun c() {}
    }
}

object Single {
    fun g() {}
}

fun String.esc(): String = this

fun util(s: String) {
    val l = { y: Int -> y }
}
"""


def sigs(ms):
    return [m.signature for m in ms]


def test_java_methods():
    ms = extract(JAVA, "java")
    s = sigs(ms)
    assert "org.x.Outer#<init>(int)" in s
    assert "org.x.Outer#foo(int)" in s and "org.x.Outer#foo(String)" in s
    assert "org.x.Outer#gen(List<Map<String, Integer>>, int...)" in s
    assert "org.x.Outer$Inner#deep()" in s
    assert "org.x.Outer$Api#call(long)" in s
    assert "org.x.Outer$Kind#k()" in s
    runs = [m for m in ms if m.signature == "org.x.Outer#run()"]
    assert len(runs) == 1  # anonymous Runnable.run is not separate
    run = runs[0]
    assert run.cls == "org.x.Outer"
    assert run.start_line == 14 and run.end_line == 21  # includes the @Override line
    assert run.text.startswith("@Override") and "inner" in run.text


def test_kotlin_methods():
    ms = extract(KOTLIN, "kotlin", filename="Utils.kt")
    s = sigs(ms)
    assert "a.b.Foo#<init>(String)" in s
    assert "a.b.Foo#bar(Int)" in s
    assert "a.b.Foo$Inner#h(Map<String, List<Int>>, Int)" in s
    assert "a.b.Foo$Companion#c()" in s
    assert "a.b.Single#g()" in s
    assert "a.b.UtilsKt#util(String)" in s
    ext = [m for m in ms if m.signature == "a.b.UtilsKt#String.esc()"]
    assert ext and ext[0].cls == "a.b.UtilsKt"
    # object literal / local function inside bar are not separate entries
    assert not any(x.endswith("#run()") or x.endswith("#local()") for x in s)
    assert len([x for x in s if x.startswith("a.b.Foo#")]) == 2


def test_no_package_and_missing_filename():
    ms = extract(b"class A {\n  void f() {}\n}\n", "java")
    assert sigs(ms) == ["A#f()"]
    assert sigs(extract(b"fun top() {}\n", "kotlin")) == ["FileKt#top()"]


def test_broken_file_keeps_earlier_methods():
    broken = b"package p;\nclass B {\n  void ok() {}\n  void bad( {\n"
    assert "p.B#ok()" in sigs(extract(broken, "java"))


def test_overlapping():
    ms = extract(JAVA, "java")
    hit = overlapping(ms, [(18, 18)])  # inside anonymous run -> enclosing run()
    assert sigs(hit) == ["org.x.Outer#run()"]
    assert sigs(overlapping(ms, [(1, 3)])) == []
    assert "org.x.Outer#foo(int)" in sigs(overlapping(ms, [(10, 12)]))


def test_safe_filename():
    assert safe_filename("a.B#f(int)", "java") == "a.B#f(int).java"
    assert safe_filename("a.B#f(List<String>)", "kotlin") == "a.B#f(List<String>).kt"
    assert safe_filename("x/y#f(\0)", "java") == "x_y#f(_).java"
    long = "a.B#f(" + ", ".join(["VeryLongTypeName"] * 20) + ")"
    n1, n2 = safe_filename(long, "java"), safe_filename(long, "java")
    assert n1 == n2 and len(n1.encode()) <= 200 and "~" in n1 and n1.endswith(".java")
    assert safe_filename(long + "x", "java") != n1


def test_i1_extract_is_thread_safe():
    src = b"package p;\nclass A {\n" + b"".join(b"  void m%d() { int x = %d; }\n" % (i, i) for i in range(3000)) + b"}\n"
    errors = []

    def work():
        try:
            for _ in range(5):
                assert len(extract(src, "java")) == 3000
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []
