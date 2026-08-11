"""Malformed schema headers must be rejected without leaking.

The schema parser in tab_open.c builds a TabCol before validating it, and
tab_close only frees cols[0..ncols-1] -- so a column rejected *after*
collect_col_metadata succeeds was never counted and never freed. Every
rejection path leaked the column's strings.

Found by fuzzing malformed .tab files from libmemberset, which vendors this
parser, and reported by AddressSanitizer as a 1-byte leak in p9strdup: exactly
a strdup("") of an empty column name.

There was no coverage of malformed schemas at all, which is how it survived
252 passing tests. These exercise each rejection path. Run under the ASan build
(vendor/libtab-asan.so via LD_PRELOAD) for the leak itself to be visible;
without it these still pin the behaviour -- that a bad schema is refused
cleanly rather than accepted or crashing.
"""

from __future__ import annotations

import os

import pytest

native = pytest.importorskip("libtab.native")

if not os.path.exists(
    os.path.join(os.path.dirname(__file__), "..", "vendor", "libtab.so")
):
    pytest.skip(
        "vendor/libtab.so not built — run vendor/build.sh", allow_module_level=True
    )


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def test_empty_column_name_rejected(tmp_path):
    """`col=` with no value. The exact shape the fuzzer found."""
    path = _write(
        tmp_path,
        "empty_col.tab",
        "schema=t\n\tcol=\n\tcol=b\n\nb=1\n",
    )
    with pytest.raises(native.TabulaError):
        native.Tabula.open(path)


def test_unsupported_column_type_rejected(tmp_path):
    path = _write(
        tmp_path,
        "bad_type.tab",
        # type= must share a physical line with col=: the parser walks the
        # ndb line ring, so a type on its own line belongs to no column.
        "schema=t\n\tcol=a type=NONSENSE\n\na=1\n",
    )
    with pytest.raises(native.TabulaError):
        native.Tabula.open(path)


def test_duplicate_column_rejected(tmp_path):
    path = _write(
        tmp_path,
        "dup_col.tab",
        "schema=t\n\tcol=a\n\tcol=a\n\na=1\n",
    )
    with pytest.raises(native.TabulaError):
        native.Tabula.open(path)


def test_empty_schema_name_rejected(tmp_path):
    path = _write(tmp_path, "empty_schema.tab", "schema=\n\tcol=a\n\na=1\n")
    with pytest.raises(native.TabulaError):
        native.Tabula.open(path)


def test_schema_with_no_columns_rejected(tmp_path):
    path = _write(tmp_path, "no_cols.tab", "schema=t\n\na=1\n")
    with pytest.raises(native.TabulaError):
        native.Tabula.open(path)


def test_rejection_is_repeatable(tmp_path):
    """Repeated failures must not accumulate.

    One leak per rejected file is bounded only by how many bad files a caller
    is asked to parse. Under the ASan build this is where an unfixed leak
    becomes obvious rather than marginal.
    """
    path = _write(
        tmp_path,
        "empty_col.tab",
        "schema=t\n\tcol=\n\tcol=b\n\nb=1\n",
    )
    for _ in range(200):
        with pytest.raises(native.TabulaError):
            native.Tabula.open(path)


def test_error_messages_substitute_names(tmp_path):
    """%q must be registered, or messages name nothing.

    Plan 9's %q is not a built-in fmt verb -- it needs an explicit
    fmtinstall, and nothing in lib9 does that for a library. Without it every
    message read "column %q% has unsupported type %q%", which says less than
    no message at all: it looks like output while identifying nothing.

    Pinned here because the failure is silent. Nothing crashes, nothing leaks,
    and a suite that only checks "did this raise" passes either way.
    """
    cases = [
        ("bad_type2.tab", "schema=t\n\tcol=alpha type=NONSENSE\n\nalpha=1\n",
         ["alpha", "NONSENSE"]),
        ("dup2.tab", "schema=t\n\tcol=beta\n\tcol=beta\n\nbeta=1\n",
         ["beta"]),
        ("empty2.tab", "schema=gamma\n\tcol=\n\tcol=b\n\nb=1\n",
         ["gamma"]),
    ]

    for name, content, expected in cases:
        path = _write(tmp_path, name, content)
        try:
            native.Tabula.open(path)
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            assert "%q" not in msg, f"unformatted verb in: {msg}"
            for want in expected:
                assert want in msg, f"{want!r} missing from: {msg}"
        else:
            raise AssertionError(f"{name} was not rejected")


def test_valid_schema_still_opens(tmp_path):
    """The fix must not reject anything legitimate.

    A leak fix that frees too eagerly turns into a use-after-free, so the
    positive case matters as much as the negative ones.
    """
    path = _write(
        tmp_path,
        "good.tab",
        "schema=t\n\tcol=a\n\tcol=b\n\na=1\n\tb=2\n",
    )
    t = native.Tabula.open(path)
    try:
        assert t is not None
    finally:
        close = getattr(t, "close", None)
        if close:
            close()
