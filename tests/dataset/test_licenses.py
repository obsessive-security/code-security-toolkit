from __future__ import annotations

from pathlib import Path

from osvtool.repositories.gitrepo import Repo
from osvtool.dataset.licenses import (
    classify_name,
    classify_text,
    is_license_filename,
    pom_licenses,
    resolve_repo_licenses,
)


def test_is_license_filename_filters_code_and_third_party():
    assert is_license_filename("LICENSE")
    assert is_license_filename("LICENSE.txt")
    assert is_license_filename("LICENCE.md")
    assert is_license_filename("COPYING")
    assert is_license_filename("LICENSING.md")
    assert is_license_filename("LICENSE-2.0.txt")
    assert is_license_filename("copyright.txt")
    assert not is_license_filename("LICENSE.java")
    assert not is_license_filename("license.jsp")
    assert not is_license_filename("LICENSE-3rd-PARTIES.txt")
    assert not is_license_filename("LICENSE-3rdparty.csv")
    assert not is_license_filename("LICENSE-binary")
    assert not is_license_filename("COPYING.protobuf")
    assert not is_license_filename("README.md")


def test_classify_text_earliest_match_and_variants():
    apache_plus_mit = (
        "Apache License\nVersion 2.0, January 2004\n\n"
        "Third-party component:\n"
        "Permission is hereby granted, free of charge, to any person obtaining a copy"
    )
    assert classify_text(apache_plus_mit) == "Apache-2.0"
    assert classify_text("Permission is hereby granted, free of charge, to any person obtaining a copy") == "MIT"
    assert classify_text("Eclipse Public License - v 2.0") == "EPL-2.0"
    assert classify_text("GNU Lesser General Public License\nVersion 2.1, February 1999") == "LGPL-2.1"
    assert classify_text("GNU General Public License version 2 with Classpath Exception") == "GPL-2.0-with-classpath-exception"
    assert classify_text(
        "Redistribution and use in source and binary forms, with or without modification.\n"
        "Neither the name of the copyright holder nor the names of its contributors..."
    ) == "BSD-3-Clause"
    assert classify_text("Redistribution and use in source and binary forms, with or without modification.") == "BSD-2-Clause"
    assert classify_text("Proprietary all rights reserved") == "NOASSERTION"


def test_classify_name_word_boundaries_and_pom():
    assert classify_name("The Apache Software License, Version 2.0") == "Apache-2.0"
    assert classify_name("MIT License") == "MIT"
    # "mit" must not match inside "permitted"
    assert classify_name("Redistribution is not permitted") == "NOASSERTION"
    assert classify_name("LGPL") == "LicenseRef-LGPL-unversioned"
    assert classify_name("GNU Lesser General Public License v2.1") == "LGPL-2.1"

    pom = """<project><licenses>
      <license><name>Eclipse Public License 2.0</name><url>https://www.eclipse.org/legal/epl-2.0/</url></license>
      <license><name>GNU General Public License, version 2 with the GNU Classpath Exception</name></license>
    </licenses></project>"""
    assert pom_licenses(pom) == ["EPL-2.0", "GPL-2.0-with-classpath-exception"]


def test_resolve_repo_licenses_from_fixture_repo(make_repo, tmp_path: Path):
    src, shas = make_repo([
        {
            "files": {
                "LICENSE": "Apache License\nVersion 2.0, January 2004\n",
                "sub/LICENSE.txt": "The MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy",
                "src/Foo.java": "class Foo {}",
                "sub/Bar.java": "class Bar {}",
            },
            "message": "init",
        },
        {
            "files": {
                "LICENSE": None,
                "pom.xml": "<project><licenses><license><name>EPL-2.0</name></license></licenses></project>",
            },
            "message": "drop root license, keep pom",
        },
    ])
    repo = Repo(src / ".git", "https://github.com/example/demo")
    store = tmp_path / "_licenses"
    store.mkdir()

    res = resolve_repo_licenses(
        repo,
        [
            (shas[0], "src/Foo.java"),
            (shas[0], "sub/Bar.java"),
            (shas[1], "src/Foo.java"),
        ],
        store,
        fetch=False,
    )
    assert res[(shas[0], "src/Foo.java")]["spdx"] == "Apache-2.0"
    assert res[(shas[0], "src/Foo.java")]["source"] == "license_file"
    assert res[(shas[0], "sub/Bar.java")]["spdx"] == "MIT"
    assert res[(shas[1], "src/Foo.java")]["spdx"] == "EPL-2.0"
    assert res[(shas[1], "src/Foo.java")]["source"] == "pom"
    assert len(list(store.glob("*.txt"))) == 2


def test_unrecognized_license_titles():
    assert classify_text("木兰宽松许可证, 第2版") == "MulanPSL-2.0"
    assert classify_text("Eclipse Public License -v 1.0") == "EPL-1.0"
    assert classify_text("Common Public License Version 1.0") == "CPL-1.0"
    assert classify_text("Vaadin Commercial License and Service Terms") == "NOASSERTION"


def test_relative_parent_pom_requires_matching_coordinates(make_repo, tmp_path):
    parent = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <parent><groupId>org.demo</groupId><artifactId>bom</artifactId><version>1</version></parent>
      <artifactId>base</artifactId>
      <licenses><license><name>Apache License 2.0</name></license></licenses></project>"""
    child = """<project><parent><groupId>org.demo</groupId><artifactId>base</artifactId>
      <version>1</version><relativePath>../base/pom.xml</relativePath></parent></project>"""
    src, (commit,) = make_repo([{"message": "parent", "files": {
        "base/pom.xml": parent, "app/pom.xml": child,
        "other/pom.xml": child.replace("version>1", "version>2"),
        "private/pom.xml": child.replace("</project>", "<licenses><license><name>Commercial</name></license></licenses></project>"),
    }}])
    queries = [(commit, f"{d}/A.java") for d in ("app", "other", "private")]
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert res[queries[0]]["spdx"] == "Apache-2.0"
    assert res[queries[0]]["files"][0]["path"] == "base/pom.xml"
    assert res[queries[1]]["spdx"] == res[queries[2]]["spdx"] == "NOASSERTION"


def test_license_link_follows_commit_and_uses_target_blob(make_repo, git, tmp_path):
    src, _ = make_repo([{"files": {"legal/terms": "The MIT License"}}])
    (src / "LICENSE").symlink_to("legal/terms")
    git(src, "add", "LICENSE")
    git(src, "commit", "-m", "link")
    first = git(src, "rev-parse", "HEAD")
    (src / "legal/terms").write_text("Vaadin Commercial License and Service Terms")
    git(src, "commit", "-am", "change terms")
    second = git(src, "rev-parse", "HEAD")
    queries = [(c, "A.java") for c in (first, second)]
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert res[queries[0]]["spdx"] == "MIT"
    assert res[queries[1]]["spdx"] == "NOASSERTION"
    sha = git(src, "rev-parse", f"{first}:legal/terms")
    assert res[queries[0]]["files"][0]["blob"] == sha
    assert (tmp_path / f"{sha}.txt").read_text() == "The MIT License"


def test_explicit_header_only_for_missing_evidence(make_repo, tmp_path):
    header = '/*\n * Licensed under the Apache License, Version 2.0 (the "License");\n */\n'
    src, (commit,) = make_repo([{"files": {
        "pom.xml": "<project/>", "A.java": header + "class A {}",
        "B.java": "class B {}\n" + header,
        "private/LICENSE": "Vaadin Commercial License and Service Terms",
        "private/A.java": header,
    }}])
    queries = [(commit, p) for p in ("A.java", "B.java", "private/A.java")]
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert res[queries[0]] == {"spdx": "Apache-2.0", "source": "file_header", "files": []}
    assert res[queries[1]]["spdx"] == res[queries[2]]["spdx"] == "NOASSERTION"


def test_header_grants_and_broken_link(make_repo, git, tmp_path):
    src, _ = make_repo([{"files": {
        "A.java": "/* The ASF licenses this file to You under the Apache License, Version 2.0 */",
        "B.java": """/* Permission is hereby granted, free of charge, to any person obtaining a copy
            * of this software and associated documentation files (the "Software"), to deal
            * in the Software without restriction, including without limitation the rights
            * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
            * copies of the Software */""",
        "C.java": "/* Not licensed under the Apache License, Version 2.0 */",
    }}])
    (src / "LICENSE").symlink_to("missing/LICENSE.txt")
    git(src, "add", "LICENSE")
    git(src, "commit", "-m", "broken link")
    commit = git(src, "rev-parse", "HEAD")
    queries = [(commit, f"{name}.java") for name in "ABC"]
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert [res[q]["spdx"] for q in queries] == ["Apache-2.0", "MIT", "NOASSERTION"]


def test_new_titles_must_be_primary_not_embedded_mentions():
    assert classify_text("Commercial terms. Third party: Common Public License version 1.0") == "NOASSERTION"


def test_parent_cannot_supply_an_unversioned_license(make_repo, tmp_path):
    parent = """<project><groupId>g</groupId><artifactId>p</artifactId><version>1</version>
        <licenses><license><name>LGPL</name></license></licenses></project>"""
    child = """<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version>
        <relativePath>../base/pom.xml</relativePath></parent></project>"""
    src, (commit,) = make_repo([{"files": {"app/pom.xml": child, "base/pom.xml": parent}}])
    q = (commit, "app/A.java")
    result = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), [q], tmp_path, fetch=False)
    assert result[q]["spdx"] == "NOASSERTION"


def test_license_link_cannot_publish_source_as_license_text(make_repo, git, tmp_path):
    src, _ = make_repo([{"files": {"src/A.java": "/* The MIT License */ class A {}"}}])
    (src / "LICENSE").symlink_to("src/A.java")
    git(src, "add", "LICENSE")
    git(src, "commit", "-m", "source link")
    q = (git(src, "rev-parse", "HEAD"), "src/A.java")
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), [q], tmp_path, fetch=False)
    assert res[q]["spdx"] == "NOASSERTION"
    assert not list(tmp_path.glob("*.txt"))


def test_historical_header_formats(make_repo, tmp_path):
    mit = ("Permission is hereby granted, free of charge, to any person obtaining a copy\n"
           "of this software to use, copy, modify, merge, publish, distribute, sublicense, and/or sell")
    lgpl = ("under the terms of the GNU Lesser General Public License as published by the Free Software Foundation; "
            "either version 2.1 of the License, or (at your option) any later version.")
    cases = {
        "A.jelly": ("<!--\n - " + mit.replace("\n", "\n - ") + "\n-->", "MIT"),
        "B.scala": (f"/* {mit} */", "MIT"),
        "C.java": ("// " + mit.replace("\n", "\n// "), "MIT"),
        "D.xml": ('<?xml version="1.0"?>\n<!-- ' + lgpl + " -->", "LGPL-2.1-or-later"),
        "E.js": (f"/* {lgpl} */", "LGPL-2.1-or-later"),
        "F.java": ("package org.example;\n/* The ASF licenses this file to you under the Apache License, Version 2.0 */", "Apache-2.0"),
        "G.java": ("// SPDX-License-Identifier: MPL-2.0\npackage demo;", "MPL-2.0"),
        "H.java": ("/* made available under the terms of the Eclipse Public License v1.0 which accompanies this distribution */", "EPL-1.0"),
        "I.c": ("/* Original Code as defined in and are subject to the Apple Public Source License Version 1.1 (the 'License'). */", "APSL-1.1"),
        "J.java": ("/* under the terms of version 2.1 of the GNU Lesser General Public License as published by the Free Software Foundation. */", "LGPL-2.1-only"),
        "K.java": ("/* Redistribution and use in source and binary forms, with or without modification, are permitted. "
                   "Neither the name of X nor the names of its contributors may be used to endorse or promote products. */", "BSD-3-Clause"),
        "Mixed.java": ("// SPDX-License-Identifier: MPL-2.0 OR LicenseRef-Commercial", "NOASSERTION"),
        "Late.xml": (f"<root><!-- {mit} --></root>", "NOASSERTION"),
        "Unknown.c": ("/* see Apple Public Source License Version 1.1 */", "NOASSERTION"),
    }
    src, (commit,) = make_repo([{"files": {p: text for p, (text, _) in cases.items()}}])
    result = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"),
                                   [(commit, p) for p in cases], tmp_path, fetch=False)
    assert {p: result[commit, p]["spdx"] for p in cases} == {p: spdx for p, (_, spdx) in cases.items()}
    assert not list(tmp_path.glob("*.txt"))


def test_geotools_license_comment():
    text = """/* This library is free software; you can redistribute it and/or
     * modify it under the terms of the GNU Lesser General Public
     * License as published by the Free Software Foundation;
     * version 2.1 of the License.
     */"""
    assert classify_text(text) == "LGPL-2.1-only"


def test_additional_license_paths(make_repo, tmp_path):
    src, commits = make_repo([
        {"files": {"MIT-LICENSE.txt": "The MIT License"}},
        {"files": {"MIT-LICENSE.txt": None, "src/main/resources/license.txt": "Apache License Version 2.0"}},
    ])
    queries = [(c, "template.mf") for c in commits]
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert [res[q]["spdx"] for q in queries] == ["MIT", "Apache-2.0"]
    assert res[queries[1]]["files"][0]["path"] == "src/main/resources/license.txt"


def test_supplemental_files_do_not_override_project_declarations(make_repo, tmp_path):
    src, (commit,) = make_repo([{"files": {
        "pom.xml": "<project><licenses><license><name>Commercial</name></license></licenses></project>",
        "MIT-LICENSE.txt": "The MIT License",
        "src/main/resources/license.txt": "Apache License Version 2.0",
    }}])
    q = commit, "A.java"
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), [q], tmp_path, fetch=False)
    assert res[q]["spdx"] == "NOASSERTION"


def test_bordered_apache_notice(make_repo, tmp_path):
    src, (commit,) = make_repo([{"files": {
        "A.java": "/*****\n * The ASF licenses this file *\n * to you under the Apache License, Version 2.0 *\n *****/",
    }}])
    q = commit, "A.java"
    res = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), [q], tmp_path, fetch=False)
    assert res[q]["spdx"] == "Apache-2.0"


def test_mixed_notice_requires_matching_file_evidence(make_repo, tmp_path):
    lgpl = """/* under the terms of the GNU Lesser General Public
     * License as published by the Free Software Foundation;
     * version 2.1 of the License. */"""
    src, (commit,) = make_repo([{"files": {
        "LICENSE": lgpl + "\nThe following files are subject to the Apache License, Version 2.0, header copied below:\nB.java",
        "A.java": lgpl, "B.java": "/* The ASF licenses this file to you under the Apache License, Version 2.0 */",
        "C.java": "class C {}",
        "D.java": "/* This file is hereby placed into the Public Domain. */",
    }}])
    queries = [(commit, f"{n}.java") for n in "ABCD"]
    result = resolve_repo_licenses(Repo(src / ".git", "https://github.com/example/demo"), queries, tmp_path, fetch=False)
    assert [result[q]["spdx"] for q in queries] == [
        "LGPL-2.1-only", "Apache-2.0", "NOASSERTION", "LicenseRef-Public-Domain",
    ]
