"""Parsers de cada fonte sobre amostras mínimas, no formato oficial."""

import bz2
import gzip
import io
import json
import tarfile
from compression import zstd

from radar import banco, cve
from radar.fontes import debian, epss, kev, msrc, redhat, ubuntu

C = cve.para_int


def test_kev_ler(tmp_path):
    arq = tmp_path / "kev.json"
    arq.write_text(json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2024-3094", "vendorProject": "XZ", "product": "XZ Utils", "vulnerabilityName": "x",
         "shortDescription": "d", "dateAdded": "2024-03-29", "dueDate": "2024-04-19",
         "knownRansomwareCampaignUse": "Unknown", "requiredAction": "a", "notes": "n", "cwes": ["CWE-506"]},
        {"cveID": "lixo"},
    ]}))
    linhas = kev.ler(arq)
    assert len(linhas) == 1 and linhas[0][0] == C("CVE-2024-3094") and linhas[0][-1] == '["CWE-506"]'


def test_epss_ler(tmp_path):
    arq = tmp_path / "e.csv.gz"
    with gzip.open(arq, "wt") as f:
        f.write("#model_version:v2025.03.14,score_date:2026-12-03T00:00:00+0000\ncve,epss,percentile\n"
                "CVE-2024-3094,0.85,0.99\nCVE-1999-0001,0.01,0.2\nruim,1,1\n")
    partes = epss.ler(arq)
    cab = next(partes)
    assert cab["model_version"] == "v2025.03.14"
    assert [x for lote in partes for x in lote] == [(C("CVE-2024-3094"), 0.85, 0.99), (C("CVE-1999-0001"), 0.01, 0.2)]


def test_epss_alterado_so_com_mudanca_relevante(tmp_path, monkeypatch):
    con = banco.abrir(tmp_path / "s.db")
    arq = tmp_path / "epss.csv.gz"

    def escrever(linhas):
        with gzip.open(arq, "wt") as f:
            f.write("#model_version:v1,score_date:x\ncve,epss,percentile\n" + "".join(linhas))

    monkeypatch.setattr(epss.rede, "baixar", lambda *a, **k: True)
    escrever([f"CVE-2024-{i:04d},0.10,0.40\n" for i in range(1, 101)])
    epss.atualizar(con, tmp_path)
    con.execute("DELETE FROM alterado")
    escrever([f"CVE-2024-{i:04d},0.105,0.40\n" for i in range(1, 99)]
             + ["CVE-2024-0099,0.20,0.40\n", "CVE-2024-0100,0.10,0.95\n"])
    r = epss.atualizar(con, tmp_path)
    assert r["alterados"] == 2
    assert {x[0] for x in con.execute("SELECT cve FROM alterado")} == {C("CVE-2024-0099"), C("CVE-2024-0100")}


def test_debian_ler_em_streaming(tmp_path):
    arq = tmp_path / "d.json"
    arq.write_text(json.dumps({
        "openssl": {"CVE-2024-0001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "3.0.13-1~deb12u1", "urgency": "medium"},
            "sid": {"status": "resolved", "fixed_version": "3.1.5-1", "urgency": "medium"}}},
                    "TEMP-0000000-ABCDEF": {"releases": {"bookworm": {"status": "open"}}}},
        "linux": {"CVE-2024-0002": {"releases": {"trixie": {"status": "open", "urgency": "unimportant",
                                                            "nodsa": "Minor issue"}}}},
        "Ruim_Nome": {"CVE-2024-0003": {}},
    }))
    assert list(debian.ler(arq)) == [
        (C("CVE-2024-0001"), "deb12", "openssl", "resolved", "medium", "3.0.13-1~deb12u1", ""),
        (C("CVE-2024-0002"), "deb13", "linux", "open", "unimportant", "", "Minor issue"),
    ]


def test_debian_alterados_pega_novo_mudado_e_removido(tmp_path, monkeypatch):
    con = banco.abrir(tmp_path / "s.db")
    monkeypatch.setattr(debian.rede, "baixar", lambda *a, **k: True)
    arq = tmp_path / "debian.json"

    def escrever(d):
        arq.write_text(json.dumps({"p": {k: {"releases": {"trixie": v}} for k, v in d.items()}}))

    escrever({f"CVE-2024-{i:04d}": {"status": "open"} for i in range(1, 41)})
    debian.atualizar(con, tmp_path)
    con.execute("DELETE FROM alterado")
    d = {f"CVE-2024-{i:04d}": {"status": "open"} for i in range(2, 41)}  # 0001 some
    d["CVE-2024-0002"] = {"status": "resolved", "fixed_version": "1.0"}  # muda
    d["CVE-2024-0041"] = {"status": "open"}  # novo
    escrever(d)
    debian.atualizar(con, tmp_path)
    assert {x[0] for x in con.execute("SELECT cve FROM alterado")} == {C("CVE-2024-0001"), C("CVE-2024-0002"),
                                                                     C("CVE-2024-0041")}


OVAL = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>
<definition id="oval:1" class="vulnerability"><metadata><advisory>
<cve href="x" priority="high">CVE-2024-0001</cve></advisory></metadata>
<criteria><criterion comment="openssl source package in noble, is affected and has been fixed (note: '3.0.13-0ubuntu3.2')"/>
<criterion comment="curl source package in esm-apps/noble, is affected and has been fixed (note: '8.5.0-2ubuntu10.1+esm1')"/>
<criterion comment="vim source package in noble, might be affected and may need fixing"/>
<criterion comment="'linux-aws' kernel in noble was vulnerable but has been fixed (note: '6.8.0-1009.9')"/>
</criteria></definition></definitions></oval_definitions>"""


def test_ubuntu_oval(tmp_path):
    arq = tmp_path / "o.xml.bz2"
    arq.write_bytes(bz2.compress(OVAL.encode()))
    n = C("CVE-2024-0001")
    assert list(ubuntu.ler(arq, "u2404")) == [
        (n, "u2404", "openssl", "c", "3.0.13-0ubuntu3.2", "high"),
        (n, "u2404", "curl", "p", "8.5.0-2ubuntu10.1+esm1", "high"),
        (n, "u2404", "vim", "u", "", "high"),
        (n, "u2404", "linux-aws", "k", "6.8.0-1009.9", "high"),
    ]


VEX = {"vulnerabilities": [{
    "cve": "CVE-2024-0001",
    "product_status": {
        "fixed": ["AppStream-9.4.0.Z.EUS:php-0:8.0.30-1.el9_4.src", "BaseOS-8.10.0.Z.MAIN:openssl-1:1.1.1k-12.el8_10.src"],
        "known_affected": ["red_hat_enterprise_linux_10:php"],
        "known_not_affected": ["red_hat_enterprise_linux_7:php", "red_hat_openshift_4:php"],
    },
    "remediations": [{"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2024:1234",
                      "product_ids": ["AppStream-9.4.0.Z.EUS:php-0:8.0.30-1.el9_4.src"]}],
}]}


def test_redhat_linhas_e_streaming(tmp_path):
    n = C("CVE-2024-0001")
    assert sorted(redhat.linhas_doc(VEX)) == sorted([
        (n, "9", "php", "corrigido", "8.0.30-1.el9_4.src", "RHSA-2024:1234"),
        (n, "8", "openssl", "corrigido", "1.1.1k-12.el8_10.src", ""),
        (n, "10", "php", "afetado", "", ""),
    ])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        dados = json.dumps(VEX).encode()
        info = tarfile.TarInfo("2024/cve-2024-0001.json")
        info.size = len(dados)
        tar.addfile(info, io.BytesIO(dados))
    arq = tmp_path / "v.tar.zst"
    arq.write_bytes(zstd.compress(buf.getvalue()))
    estat = {"documentos": 0, "bytes_descomprimidos": 0, "maior_doc_mb": 0.0, "pulados": 0, "invalidos": 0}
    assert list(redhat.documentos(arq, estat)) == [VEX]
    assert estat["documentos"] == 1


def test_msrc_linhas():
    doc = {
        "ProductTree": {"FullProductName": [
            {"ProductID": "1", "Value": "Windows Server 2022"},
            {"ProductID": "2", "Value": "Windows Server 2019 (Server Core installation)"},
            {"ProductID": "3", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
        ]},
        "Vulnerability": [{
            "CVE": "CVE-2024-0001",
            "Threats": [{"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"}}],
            "Remediations": [
                {"Description": {"Value": "5044281"}, "ProductID": ["1", "3"], "FixedBuild": "10.0.20348.2762"},
                {"Description": {"Value": "5044277"}, "ProductID": ["2"]},
                {"Description": {"Value": "Release Notes"}, "ProductID": ["1"]},
            ],
        }],
    }
    n = C("CVE-2024-0001")
    assert list(msrc.linhas_doc(doc, "2024-Oct")) == [
        (n, "2022", "Windows Server 2022", "5044281", "10.0.20348.2762", 1, "2024-Oct"),
        (n, "2019", "Windows Server 2019 (Server Core installation)", "5044277", "", 1, "2024-Oct"),
    ]
