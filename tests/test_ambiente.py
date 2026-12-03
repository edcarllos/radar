import sqlite3
import sys


def test_python_314():
    assert sys.version_info >= (3, 14)


def test_sqlite_tem_fts5():
    con = sqlite3.connect(":memory:")
    con.execute("create virtual table t using fts5(x)")


def test_zstd_na_biblioteca_padrao():
    from compression import zstd

    assert zstd.decompress(zstd.compress(b"radar")) == b"radar"
