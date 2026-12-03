import pytest

from radar import cve


@pytest.mark.parametrize("cid", ["CVE-2024-3094", "CVE-1999-0001", "CVE-2021-44228", "CVE-2026-1234567"])
def test_ida_e_volta(cid):
    assert cve.para_id(cve.para_int(cid)) == cid


@pytest.mark.parametrize("cid", ["CVE-2024-01234", "CVE-24-1234", "cve-2024-3094", "CVE-2024-123", "TEMP-0000001-ABC"])
def test_rejeita_fora_do_padrao(cid):
    assert not cve.valido(cid)


def test_ordem_numerica_segue_ano_e_sequencia():
    assert cve.para_int("CVE-2023-99999") < cve.para_int("CVE-2024-0001") < cve.para_int("CVE-2024-10000")
