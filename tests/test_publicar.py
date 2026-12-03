from radar import publicar


def test_melhor_cvss_prefere_v4_e_nota_primaria():
    m = {"cvssMetricV31": [{"source": "cna@x", "type": "Secondary", "cvssData": {"baseScore": 7.5}}],
         "cvssMetricV40": [{"source": "cna@x", "type": "Secondary", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}},
                           {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 9.3,
                                                                                      "baseSeverity": "CRITICAL"}}]}
    assert publicar.melhor_cvss(m)[:4] == (9.3, "4.0", "nvd@nist.gov", "CRITICAL")
    assert publicar.melhor_cvss({}) is None


def test_ssvc_da_cisa_e_kev_forca_ativa():
    m = {"ssvcV203": [{"ssvcData": {"options": [{"exploitation": "none"}, {"automatable": "yes"},
                                                {"technicalImpact": "total"}]}}]}
    assert publicar.ssvc(m, False, 0.9) == ("none", True, True, "cisa")
    assert publicar.ssvc(m, True, None)[0] == "active"


def test_ssvc_derivado_do_vetor_e_epss():
    m = {"cvssMetricV31": [{"cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}
    assert publicar.ssvc(m, False, 0.2) == ("poc", True, True, "derivado")
    assert publicar.ssvc({}, False, None) == ("none", False, False, "derivado_sem_cvss")


def test_decidir_igual_a_v1():
    assert publicar.decidir("active", False, False, "alta") == "agir_agora"
    assert publicar.decidir("active", False, False, "media") == "agir_em_breve"
    assert publicar.decidir("active", True, True, "baixa") == "agir_agora"
    assert publicar.decidir("poc", True, False, "media") == "agir_em_breve"
    assert publicar.decidir("poc", True, False, "baixa") == "acompanhar_de_perto"
    assert publicar.decidir("none", True, True, "alta") == "acompanhar_de_perto"
    assert publicar.decidir("none", True, True, "media") == "acompanhar"


def test_prioridade_ordena_decisao_antes_de_epss():
    alta = publicar.prioridade("agir_agora", False, 0.0, 0.0)
    baixa = publicar.prioridade("agir_em_breve", True, 1.0, 10.0)
    assert alta > baixa


def test_codigo_debian():
    assert publicar.codigo_debian("resolved", "medium", "1.2-1", "") == "c"
    assert publicar.codigo_debian("resolved", "", "0", "") == "n"
    assert publicar.codigo_debian("open", "unimportant", "", "") == "n"
    assert publicar.codigo_debian("undetermined", "", "", "") == "t"
    assert publicar.codigo_debian("open", "low", "", "Minor issue") == "d"
    assert publicar.codigo_debian("open", "high", "", "") == "a"
