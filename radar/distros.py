"""Versões de sistema acompanhadas (as mesmas da v1: só as com suporte e as LTS).

Códigos de estado por pacote (os mesmos dos índices da v1):
  c corrigido · p correção só no Ubuntu Pro (ESM) · a confirmado sem correção · d adiado ou não será corrigido
  t em triagem · u sem dados para distinguir · n não afetado
"""

VERSOES = {
    "deb12": {"familia": "debian", "codinome": "bookworm", "rotulo": "Debian 12 (bookworm)"},
    "deb13": {"familia": "debian", "codinome": "trixie", "rotulo": "Debian 13 (trixie)"},
    "u2004": {"familia": "ubuntu", "codinome": "focal", "rotulo": "Ubuntu 20.04 LTS (focal)"},
    "u2204": {"familia": "ubuntu", "codinome": "jammy", "rotulo": "Ubuntu 22.04 LTS (jammy)"},
    "u2404": {"familia": "ubuntu", "codinome": "noble", "rotulo": "Ubuntu 24.04 LTS (noble)"},
    "u2604": {"familia": "ubuntu", "codinome": "resolute", "rotulo": "Ubuntu 26.04 LTS (resolute)"},
    "el8": {"familia": "rhel", "major": "8", "rotulo": "RHEL 8 e compatíveis (Rocky, Alma)"},
    "el9": {"familia": "rhel", "major": "9", "rotulo": "RHEL 9 e compatíveis (Rocky, Alma, CentOS Stream 9)"},
    "el10": {"familia": "rhel", "major": "10", "rotulo": "RHEL 10 e compatíveis (Rocky, Alma, CentOS Stream 10)"},
    "ws2016": {"familia": "windows", "versao": "2016", "build": "14393", "rotulo": "Windows Server 2016"},
    "ws2019": {"familia": "windows", "versao": "2019", "build": "17763", "rotulo": "Windows Server 2019"},
    "ws2022": {"familia": "windows", "versao": "2022", "build": "20348", "rotulo": "Windows Server 2022"},
    "ws2025": {"familia": "windows", "versao": "2025", "build": "26100", "rotulo": "Windows Server 2025"},
}
ESTADOS = ("a", "u", "t", "d", "p", "c", "n")  # do pior para o melhor (a ordem da v1 para o "pior caso")
ABERTOS = ("a", "d", "t", "u")
