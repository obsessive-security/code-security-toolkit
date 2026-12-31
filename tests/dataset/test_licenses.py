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
