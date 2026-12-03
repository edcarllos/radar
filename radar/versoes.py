"""Comparação de versões: dpkg (Debian e Ubuntu) e RPM (Red Hat). Portado da v1, com o mesmo comportamento."""

import functools


# ---------- dpkg ----------
def _ordem(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_parte(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _ordem(a[i]) if i < len(a) else 0
            bc = _ordem(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        na = nb = ""
        while i < len(a) and a[i].isdigit():
            na += a[i]
            i += 1
        while j < len(b) and b[j].isdigit():
            nb += b[j]
            j += 1
        da, db = int(na or 0), int(nb or 0)
        if da != db:
            return da - db
    return 0


def _divide(v: str) -> tuple[int, str, str]:
    e = 0
    if ":" in v:
        x, v = v.split(":", 1)
        e = int(x) if x.isdigit() else 0
    up, rev = v.rsplit("-", 1) if "-" in v else (v, "")
    return e, up, rev


def cmp_dpkg(a: str, b: str) -> int:
    ea, ua, ra = _divide(a)
    eb, ub, rb = _divide(b)
    if ea != eb:
        return ea - eb
    return _cmp_parte(ua, ub) or _cmp_parte(ra, rb)


# ---------- RPM (rpmvercmp) ----------
_DIGITOS = set("0123456789")
_LETRAS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ALNUM = _DIGITOS | _LETRAS


def rpmvercmp(a: str, b: str) -> int:  # noqa: C901 - mesmo algoritmo do rpm
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and a[i] not in _ALNUM and a[i] not in "~^":
            i += 1
        while j < lb and b[j] not in _ALNUM and b[j] not in "~^":
            j += 1
        if (i < la and a[i] == "~") or (j < lb and b[j] == "~"):
            if i >= la or a[i] != "~":
                return 1
            if j >= lb or b[j] != "~":
                return -1
            i += 1
            j += 1
            continue
        if (i < la and a[i] == "^") or (j < lb and b[j] == "^"):
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (i < la and j < lb):
            break
        si, sj = i, j
        num = a[i] in _DIGITOS
        conj = _DIGITOS if num else _LETRAS
        while i < la and a[i] in conj:
            i += 1
        while j < lb and b[j] in conj:
            j += 1
        sa, sb = a[si:i], b[sj:j]
        if not sb:
            return 1 if num else -1
        if num:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def _evr(s: str) -> tuple[int, str, str]:
    e, _, vr = s.partition(":") if ":" in s else ("0", "", s)
    v, _, r = vr.rpartition("-")
    return int(e or 0), v, r


def cmp_evr(a: str, b: str) -> int:
    ea, va, ra = _evr(a)
    eb, vb, rb = _evr(b)
    if ea != eb:
        return 1 if ea > eb else -1
    return rpmvercmp(va, vb) or rpmvercmp(ra, rb)


def maior(versoes, cmp=cmp_dpkg) -> str | None:
    vs = list(versoes)
    return max(vs, key=functools.cmp_to_key(cmp)) if vs else None
