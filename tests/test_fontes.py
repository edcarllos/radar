"""Parsers de cada fonte sobre amostras mínimas, no formato oficial."""

import bz2
import gzip
import io
import json
import tarfile

import pytest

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
    prios = {}
    assert list(ubuntu.ler_oval(arq, "u2404", prios)) == [
        (n, "u2404", "P", "openssl", "c", "3.0.13-0ubuntu3.2"),
        (n, "u2404", "P", "curl", "p", "8.5.0-2ubuntu10.1+esm1"),
        (n, "u2404", "P", "vim", "u", "-"),
        (n, "u2404", "K", "linux-aws", "c", "6.8.0-1009.9"),
    ]
    assert prios[n][0] == "high"


@pytest.mark.parametrize("status,texto,esperado", [
    ("affected", "This package (for the given release) is vulnerable to the CVE and needs fixing. CVE Notes", "a"),
    ("affected", "...is vulnerable to the CVE, needs fixing, and it is being actively worked on.", "a"),
    ("affected", "...the problem is understood, but the Ubuntu Security Team decided to not fix it.", "d"),
    ("affected", "This package (for the given release) is no longer supported. Please upgrade your system.", "d"),
    ("under_investigation", "...the problem is understood, but it is currently deferred. CVE Notes", "d"),
    ("under_investigation", "Ubuntu Security Team classified this CVE as of Medium priority.", "t"),
    ("not_affected", "", "n"),
    ("fixed", "", None),
])
def test_ubuntu_vex_estados(status, texto, esperado):
    assert ubuntu.estado_vex(status, texto) == esperado


def test_ubuntu_vex_produto():
    assert ubuntu._produto("pkg:deb/ubuntu/glibc@2.35-0ubuntu3.18?arch=source&distro=jammy") == \
        ("u2204", "glibc", "2.35-0ubuntu3.18")
    assert ubuntu._produto("pkg:deb/ubuntu/glibc@2.31-0ubuntu9.18+esm2?arch=source&distro=esm-infra/focal") == \
        ("esm:u2004", "glibc", "2.31-0ubuntu9.18+esm2")
    assert ubuntu._produto("pkg:deb/ubuntu/glibc-source@2.35?arch=amd64&distro=jammy") is None
    assert ubuntu._produto("pkg:deb/ubuntu/glibc@2.27?arch=source&distro=bionic") is None
    assert ubuntu._produto("pkg:deb/ubuntu/glibc@2.35?arch=source&distro=fips-updates/jammy") is None


def _tar_xz(arquivos: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        for nome, conteudo in arquivos.items():
            dados = json.dumps(conteudo).encode()
            info = tarfile.TarInfo(nome)
            info.size = len(dados)
            tar.addfile(info, io.BytesIO(dados))
    return buf.getvalue()


def test_ubuntu_vex_arquivo(tmp_path):
    src = "pkg:deb/ubuntu/{}@{}?arch=source&distro={}"
    cve_doc = {"statements": [
        {"status": "affected", "action_statement": "is vulnerable to the CVE and needs fixing.",
         "products": [{"@id": src.format("vim", "9.1", "noble")}, {"@id": src.format("vim", "9.0", "esm-apps/jammy")}]},
        {"status": "fixed", "products": [{"@id": src.format("vim", "9.1.1", "jammy")}]},
    ]}
    usn_doc = {"statements": [{"status": "fixed", "timestamp": "2026-11-30T10:00:00Z",
                               "vulnerability": {"aliases": ["CVE-2024-0001"]},
                               "products": [{"@id": src.format("vim", "2:9.1-1ubuntu0.1", "noble")},
                                            {"@id": src.format("vim", "2:8.2-1ubuntu0.1+esm1", "esm-apps/focal")}]}]}
    arq = tmp_path / "v.tar.xz"
    arq.write_bytes(_tar_xz({"vex/cve/2024/CVE-2024-0001.json": cve_doc, "vex/usn/USN-7000-1.json": usn_doc}))
    estat = {"cve": 0, "usn": 0, "invalidos": 0}
    usns, estados = [], []
    with pytest.raises(ubuntu.rede.ErroFonte):  # amostra com menos de 1000 CVEs: recusa no fim (nada é gravado)
        for x in ubuntu.ler_vex(arq, estat, usns):
            estados.append(x)
    n = C("CVE-2024-0001")
    assert estados == [(n, "u2404", "vim", "a")]  # a linha esm-apps/jammy não conta (como o UCT na v1)
    assert usns == [("USN-7000-1", "2026-11-30T10:00:00", "u2404", "vim", "2:9.1-1ubuntu0.1", n),
                    ("USN-7000-1", "2026-11-30T10:00:00", "u2004", "vim", "2:8.2-1ubuntu0.1+esm1", n)]
    assert estat == {"cve": 1, "usn": 1, "invalidos": 0}


def _arvore(*plats):
    return {"branches": [{"category": "vendor", "branches": [
        {"category": "product_name", "name": nome, "product": {"product_id": pid, "name": nome,
                                                               "product_identification_helper": {"cpe": cpe}}}
        for pid, nome, cpe in plats]}]}


VEX = {
    "product_tree": _arvore(
        ("AppStream-9.4.0.Z.MAIN", "Red Hat Enterprise Linux AppStream (v. 9)", "cpe:/a:redhat:enterprise_linux:9::appstream"),
        ("AppStream-9.2.0.Z.EUS", "RHEL AppStream EUS (v.9.2)", "cpe:/a:redhat:rhel_eus:9.2::appstream"),
        ("BaseOS-8.10.0.Z.MAIN", "Red Hat Enterprise Linux BaseOS (v. 8)", "cpe:/o:redhat:enterprise_linux:8::baseos"),
        ("red_hat_enterprise_linux_10", "Red Hat Enterprise Linux 10", "cpe:/o:redhat:enterprise_linux:10"),
        ("red_hat_enterprise_linux_8", "Red Hat Enterprise Linux 8", "cpe:/o:redhat:enterprise_linux:8"),
        ("red_hat_enterprise_linux_7", "Red Hat Enterprise Linux 7", "cpe:/o:redhat:rhel_els:7"),
    ),
    "vulnerabilities": [{
        "cve": "CVE-2024-0001",
        "product_status": {
            "fixed": ["AppStream-9.4.0.Z.MAIN:php-0:8.0.30-1.el9_4.src", "AppStream-9.4.0.Z.MAIN:php-0:8.0.30-2.el9_4.src",
                      "AppStream-9.4.0.Z.MAIN:php-0:8.0.30-2.el9_4.x86_64",
                      "AppStream-9.2.0.Z.EUS:php-0:8.0.40-1.el9_2.src",
                      "BaseOS-8.10.0.Z.MAIN:openssl-1:1.1.1k-12.el8_10.src"],
            "known_affected": ["red_hat_enterprise_linux_10:php", "red_hat_enterprise_linux_10:php.src",
                               "red_hat_enterprise_linux_8:toolbox.src::container-tools:4.0",
                               "red_hat_enterprise_linux_8:pki-servlet-engine.src"],
            "known_not_affected": ["red_hat_enterprise_linux_7:php", "red_hat_openshift_4:php"],
        },
        "remediations": [
            {"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2024:1234",
             "product_ids": ["AppStream-9.4.0.Z.MAIN:php-0:8.0.30-2.el9_4.src"]},
            {"category": "no_fix_planned", "details": "Out of support scope",
             "product_ids": ["red_hat_enterprise_linux_8:pki-servlet-engine.src"]},
        ],
    }],
}


def test_redhat_linhas():
    n = C("CVE-2024-0001")
    assert sorted(redhat.linhas_doc(VEX)) == sorted([
        (n, "9", "php", "c", "0:8.0.30-2.el9_4", "RHSA-2024:1234"),  # a maior versão; EUS fica de fora
        (n, "8", "openssl", "c", "1:1.1.1k-12.el8_10", ""),
        (n, "10", "php", "a", "", ""),  # só o .src, sem repetir o binário
        (n, "8", "pki-servlet-engine", "d", "", ""),  # módulo (toolbox) fora; RHEL 7 fora
    ])


def test_redhat_incremental(tmp_path, monkeypatch):
    con = banco.abrir(tmp_path / "s.db")
    banco.preparar(con, redhat.ESQUEMA)
    n = C("CVE-2024-0001")
    con.execute("INSERT INTO rh_estado VALUES(?, '9', 'php', 'a', '', '')", (n,))
    con.execute("INSERT INTO cursor(fonte, valor) VALUES('redhat.desde', '2026-12-01T00:00:00+00:00')")
    respostas = {
        "changes.csv": b'"2024/cve-2024-0001.json","2026-12-02T10:00:00+00:00"\n"2023/cve-2023-0002.json","2026-11-30T00:00:00+00:00"\n',
        "deletions.csv": b"",
        "2024/cve-2024-0001.json": json.dumps(VEX).encode(),
    }
    monkeypatch.setattr(redhat.rede, "obter", lambda url, **k: respostas[url.removeprefix(redhat.BASE)])
    r = redhat.atualizar(con, tmp_path)
    assert r["modo"] == "incremental" and r["documentos"] == 1 and r["alterados"] == 1
    assert con.execute("SELECT count(*) FROM rh_estado").fetchone()[0] == 4
    assert banco.ler_cursor(con, "redhat.desde") == "2026-12-02T10:00:00+00:00"
    assert con.execute("SELECT fonte, cve FROM alterado").fetchall() == [("redhat", n)]
    assert redhat.atualizar(con, tmp_path)["alterados"] == 0  # nada novo desde o cursor


def test_msrc_linhas():
    doc = {
        "ProductTree": {"FullProductName": [
            {"ProductID": "1", "Value": "Windows Server 2022"},
            {"ProductID": "2", "Value": "Windows Server 2019 (Server Core installation)"},
            {"ProductID": "3", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
            {"ProductID": "4", "Value": "Windows Server 2022, 23H2 Edition (Server Core installation)"},
        ]},
        "Vulnerability": [{
            "CVE": "CVE-2024-0001",
            "Threats": [{"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes"}}],
            "Remediations": [
                {"Type": 2, "Description": {"Value": "5044281"}, "ProductID": ["1", "3", "4"],
                 "FixedBuild": "10.0.20348.2762", "SubType": "Security Update"},
                {"Type": 3, "Description": {"Value": "5044281"}, "ProductID": ["1"]},
                {"Type": 6, "Description": {"Value": "5044281"}, "ProductID": ["1"]},
                {"Type": 2, "Description": {"Value": "5044277"}, "ProductID": ["2"], "SubType": "Security Update"},
                {"Type": 2, "Description": {"Value": "Release Notes"}, "ProductID": ["1"]},
            ],
        }],
    }
    n = C("CVE-2024-0001")
    assert list(msrc.linhas_doc(doc, "2024-Oct")) == [
        (n, "2022", "Windows Server 2022", "5044281", "10.0.20348.2762", 1, "2024-Oct", "Security Update"),
        (n, "2019", "Windows Server 2019 (Server Core installation)", "5044277", "", 1, "2024-Oct", "Security Update"),
    ]


def test_msrc_historico():
    html = ("<li>October 8, 2024&#x2014;KB5044277 (OS Build 17763.6414)</li>"
            "<a>KB4601318 (OS Builds 14393.4225 and 14393.4226)</a><b>KB5000001 (OS Build 19045.1)</b>")
    assert list(msrc.ler_historico(html)) == [
        ("5044277", "17763", "10.0.17763.6414"), ("4601318", "14393", "10.0.14393.4225"),
        ("4601318", "14393", "10.0.14393.4226"),
    ]


def test_usn_pagina():
    from radar.fontes import usn
    d = {"notices": [
        {"id": "USN-9066-1", "published": "2026-11-12T16:34:04.626147", "cves_ids": ["CVE-2026-53266", "x"],
         "release_packages": {
             "jammy": [{"name": "linux-hwe-6.8", "version": "6.8.0-149.149~22.04.1", "is_source": True},
                       {"name": "linux-image-6.8.0-149-generic", "version": "6.8.0-149.149~22.04.1",
                        "is_source": False}],
             "xenial": [{"name": "linux", "version": "4.4.0-1", "is_source": True}]}},
        {"id": "USN-9066-1", "cves_ids": ["CVE-2026-1"], "release_packages": {}},  # repetido entre páginas
        {"id": "LSN-0100-1", "cves_ids": ["CVE-2026-2"], "release_packages": {}},
    ]}
    vistos = set()
    assert usn.linhas_pagina(d, vistos) == [
        ("USN-9066-1", "2026-11-12T16:34:04", "u2204", "linux-hwe-6.8", "6.8.0-149.149~22.04.1",
         C("CVE-2026-53266"))]
    assert vistos == {"USN-9066-1"}
