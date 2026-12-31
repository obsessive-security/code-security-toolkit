import json
import zipfile
from pathlib import Path

import pytest

from osvtool import cli
from osvtool.dataset import dump


def make_zip(path: Path, records: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in records.items():
            zf.writestr(name, data)
    return path


def rec(id_: str, modified: str, extra: str = "") -> bytes:
    # Deliberately non-canonical formatting so we can check bytes are kept verbatim.
    return f'{{"id":  "{id_}", "modified": "{modified}"{extra}}}'.encode()


def test_new_records_written_verbatim(tmp_path):
    data = rec("GHSA-aaaa-bbbb-cccc", "2024-01-01T00:00:00Z", ', "x": 1')
    z = make_zip(tmp_path / "all.zip", {"GHSA-aaaa-bbbb-cccc.json": data})
    out = tmp_path / "dataset"

    stats = dump.dump_zip(z, out / "Maven")

    target = out / "Maven" / "GHSA-aaaa-bbbb-cccc" / "osv.json"
    assert target.read_bytes() == data
    assert stats.new == ["GHSA-aaaa-bbbb-cccc"]


def test_unchanged_skipped_and_modified_updated(tmp_path):
    out = tmp_path / "Maven"
    z1 = make_zip(tmp_path / "a.zip", {
        "A.json": rec("CVE-2020-1", "2024-01-01T00:00:00Z"),
        "B.json": rec("CVE-2020-2", "2024-01-01T00:00:00Z"),
    })
    dump.dump_zip(z1, out)

    new_b = rec("CVE-2020-2", "2024-06-01T00:00:00Z", ', "changed": true')
    z2 = make_zip(tmp_path / "b.zip", {
        "A.json": rec("CVE-2020-1", "2024-01-01T00:00:00Z"),
        "B.json": new_b,
    })
    stats = dump.dump_zip(z2, out)

    assert stats.unchanged == ["CVE-2020-1"]
    assert stats.updated == ["CVE-2020-2"]
    assert (out / "CVE-2020-2" / "osv.json").read_bytes() == new_b


@pytest.mark.parametrize("bad_id", ["../evil", "a/b", "", ".hidden", "x\\y"])
def test_invalid_ids_rejected(tmp_path, bad_id):
    z = make_zip(tmp_path / "all.zip", {"x.json": json.dumps({"id": bad_id, "modified": "m"}).encode()})
    out = tmp_path / "Maven"

    stats = dump.dump_zip(z, out)

    assert stats.invalid == ["x.json"]
    assert not (tmp_path / "evil").exists()
    assert not out.exists() or not any(out.iterdir())


def test_unparseable_and_non_json_entries(tmp_path):
    z = make_zip(tmp_path / "all.zip", {
        "broken.json": b"{not json",
        "README.txt": b"hello",
        "nested/dir/": b"",
    })
    stats = dump.dump_zip(z, tmp_path / "Maven")
    assert stats.invalid == ["broken.json"]
    assert stats.new == []


def test_missing_from_export_reported_not_deleted(tmp_path):
    out = tmp_path / "Maven"
    dump.dump_zip(make_zip(tmp_path / "a.zip", {"A.json": rec("OLD-1", "m1")}), out)

    stats = dump.dump_zip(make_zip(tmp_path / "b.zip", {"B.json": rec("NEW-1", "m1")}), out)

    assert stats.missing == ["OLD-1"]
    assert (out / "OLD-1" / "osv.json").exists()


def test_main_with_local_zip_uses_ecosystem_folder(tmp_path, capsys):
    z = make_zip(tmp_path / "all.zip", {"A.json": rec("GHSA-1", "m1")})
    rc = cli.main(["dump", "--out", str(tmp_path / "dataset"), "--ecosystem", "Maven", "--zip", str(z)])
    assert rc == 0
    assert (tmp_path / "dataset" / "Maven" / "GHSA-1" / "osv.json").exists()
    assert "new: 1" in capsys.readouterr().out


def test_invalid_ecosystem_rejected(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["dump", "--out", str(tmp_path), "--ecosystem", "../x"])


def test_existing_non_object_json_is_rewritten(tmp_path):
    out = tmp_path / "Maven"
    (out / "GHSA-1").mkdir(parents=True)
    (out / "GHSA-1" / "osv.json").write_text("[1, 2]")
    stats = dump.dump_zip(make_zip(tmp_path / "a.zip", {"A.json": rec("GHSA-1", "m1")}), out)
    assert stats.updated == ["GHSA-1"]
