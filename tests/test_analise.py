"""Testes do motor de análise (app/analise.py + app/base_local.py)."""

import json

import pytest

from app.analise import analisar, gerar_senha
from app.base_local import TOTAL_BASE_LOCAL, esta_na_base_local


def codigos(resultado):
    return {a["codigo"] for a in resultado["achados"]}


# ---------- base local por hash ----------
def test_base_local_tem_tamanho_documentado():
    assert TOTAL_BASE_LOCAL == 141


@pytest.mark.parametrize(
    "senha", ["123456", "senha123", "qwerty", "flamengo", "P@ssw0rd", "1qaz2wsx"]
)
def test_senhas_comuns_estao_na_base(senha):
    assert esta_na_base_local(senha) is True


def test_base_local_ignora_caixa():
    assert esta_na_base_local("SENHA123") is True
    assert esta_na_base_local("FlAmEnGo") is True


def test_senha_aleatoria_nao_esta_na_base():
    assert esta_na_base_local("Xk9#mQ2$vL8pR4&n") is False


def test_senha_na_base_tem_nota_baixissima_e_aviso():
    r = analisar("senha123")
    assert r["na_base_local"] is True
    assert r["pontuacao"] <= 10
    assert r["classificacao"] == "Muito fraca"
    assert "senha_comum_base_local" in codigos(r)
    assert any("Troque esta senha" in s for s in r["sugestoes"])


def test_fora_da_base_avisa_que_nao_prova_nada():
    r = analisar("Xk9#mQ2$vL8pR4&nW7!z")
    assert r["na_base_local"] is False
    assert "NÃO prova" in r["aviso_base_local"]


# ---------- detecções ----------
def test_sequencia_crescente_e_decrescente():
    assert "sequencia" in codigos(analisar("xabcd9!Qz"))
    assert "sequencia" in codigos(analisar("x9876!Qz9"))


def test_teclado_fileira_e_coluna():
    assert "teclado" in codigos(analisar("poiuyt9!Q"))
    assert "teclado" in codigos(analisar("9qazxsw2!"))


def test_repeticao_e_padrao_repetido():
    assert "repeticao" in codigos(analisar("Xk999#mQ2$v"))
    r = analisar("abcabcabcabc")
    assert "padrao_repetido" in codigos(r)
    assert r["pontuacao"] <= 30
    assert analisar("aaaaaaaaaaaa")["pontuacao"] <= 15


def test_data_completa_colada_e_ano():
    assert "data" in codigos(analisar("Xk15081990!Q"))
    assert "data" in codigos(analisar("Xk15/08/1990!Q"))
    assert "data" in codigos(analisar("Xk1990!Qz9w"))


def test_palavra_e_substituicao_leet():
    r = analisar("S3nh@123")
    assert "palavra_dicionario" in codigos(r)
    assert "substituicao_previsivel" in codigos(r)
    assert r["pontuacao"] < 40


def test_exclamacao_no_fim_nao_e_leet():
    r = analisar("Flamengo2024!")
    assert "substituicao_previsivel" not in codigos(r)
    assert "palavra_dicionario" in codigos(r)
    assert "data" in codigos(r)
    assert r["pontuacao"] <= 35  # palavra + ano + molde clássico continua fraca


def test_estrutura_previsivel_palavra_numero_simbolo():
    r = analisar("Senha123!")
    assert "estrutura_previsivel" in codigos(r)
    assert r["classificacao"] in {"Muito fraca", "Fraca"}


def test_so_digitos_e_curta():
    r = analisar("84736291")
    assert "so_digitos" in codigos(r)
    assert "muito_curta" in codigos(analisar("Xk9#mQ"))
    assert analisar("123456")["pontuacao"] <= 10


def test_frase_senha_entropia_por_palavra_nao_por_caractere():
    r = analisar("cavalo-bateria-grampeador-janela")
    assert "frase_senha" in codigos(r)
    # 4 palavras ≈ 44 bits, nunca os ~188 bits do cálculo por caractere
    assert r["entropia_efetiva_bits"] == pytest.approx(44, abs=1)
    assert r["entropia_bruta_bits"] > 150


def test_frase_com_palavras_do_topo_vale_menos():
    comum = analisar("amor-familia-deus-jesus")
    sorteada = analisar("cavalo-bateria-grampeador-janela")
    assert comum["entropia_efetiva_bits"] < sorteada["entropia_efetiva_bits"]
    assert comum["pontuacao"] < sorteada["pontuacao"]


# ---------- nota / entropia / cenários ----------
def test_senha_forte_aleatoria_pontua_alto_sem_achados():
    r = analisar("Xk9#mQ2$vL8pR4&nW7!z")
    assert r["pontuacao"] >= 80
    assert r["classificacao"] == "Excelente"
    assert r["achados"] == []
    assert r["entropia_efetiva_bits"] > 100


def test_ordem_de_forca_esperada():
    fraca = analisar("senha123")["pontuacao"]
    media = analisar("cavalo-bateria-grampeador-janela-42!")["pontuacao"]
    forte = analisar("Xk9#mQ2$vL8pR4&nW7!z")["pontuacao"]
    assert fraca < media < forte


def test_cenarios_ordenados_do_mais_lento_ao_mais_rapido():
    r = analisar("cavalo-bateria-grampeador-janela-42!")
    segundos = [c["segundos_aproximados"] for c in r["cenarios_quebra"]]
    assert [c["codigo"] for c in r["cenarios_quebra"]] == [
        "online_com_limite",
        "online_sem_limite",
        "offline_hash_lento",
        "offline_hash_rapido",
    ]
    assert segundos == sorted(segundos, reverse=True)
    assert all(c["tempo_texto"] for c in r["cenarios_quebra"])


def test_senha_fraca_quebra_instantaneo_offline_rapido():
    r = analisar("Senha123!")
    rapido = r["cenarios_quebra"][-1]
    assert "instantâneo" in rapido["tempo_texto"]


def test_classes_e_alfabeto():
    r = analisar("Abc123!@#xyz")
    assert r["classes"] == {
        "minusculas": True,
        "maiusculas": True,
        "digitos": True,
        "simbolos": True,
        "espacos": False,
        "outros_unicode": False,
    }
    assert r["comprimento"] == 12


def test_sugestoes_acionaveis_para_senha_fraca():
    r = analisar("joao1990")
    texto = " ".join(r["sugestoes"]).lower()
    assert "data" in texto or "ano" in texto
    assert "duas etapas" in texto


@pytest.mark.parametrize("senha", ["", "x" * 257])
def test_entrada_invalida(senha):
    with pytest.raises(ValueError):
        analisar(senha)


# ---------- privacidade do laudo ----------
def test_laudo_nunca_contem_a_senha_nem_fragmentos():
    senha = "Flamengo2024!Zz"
    r = analisar(senha)
    serializado = json.dumps(r, ensure_ascii=False)
    assert senha not in serializado
    assert "Flamengo" not in serializado
    assert "2024" not in serializado


# ---------- gerador ----------
def test_gerador_senha_respeita_comprimento_e_classes():
    for _ in range(20):
        g = gerar_senha("senha", comprimento=20)
        s = g["senha_gerada"]
        assert len(s) == 20
        assert any(c.islower() for c in s)
        assert any(c.isupper() for c in s)
        assert any(c.isdigit() for c in s)
        assert any(not c.isalnum() for c in s)
        assert g["entropia_estimada_bits"] > 100


def test_gerador_senha_sem_simbolos_e_sem_digitos():
    g = gerar_senha("senha", comprimento=16, com_simbolos=False, com_digitos=False)
    assert g["senha_gerada"].isalpha()


def test_gerador_frase_tem_palavras_e_entropia_da_lista():
    g = gerar_senha("frase", palavras=5)
    partes = g["senha_gerada"].split("-")
    assert len(partes) == 6  # 5 palavras + número/símbolo
    # lista de 90 palavras: 5 × log2(90) ≈ 32,5 + número/símbolo ≈ 42 bits
    assert 38 < g["entropia_estimada_bits"] < 46
    # e o analisador aprova a frase gerada (não é fraca)
    assert analisar(g["senha_gerada"])["pontuacao"] >= 55


def test_gerador_nao_repete_a_mesma_senha():
    geradas = {gerar_senha("senha", comprimento=20)["senha_gerada"] for _ in range(30)}
    assert len(geradas) == 30


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tipo": "senha", "comprimento": 4},
        {"tipo": "senha", "comprimento": 100},
        {"tipo": "frase", "palavras": 2},
        {"tipo": "frase", "palavras": 20},
        {"tipo": "outro"},
        {"tipo": "frase", "separador": "|"},
    ],
)
def test_gerador_rejeita_parametros_fora_da_faixa(kwargs):
    with pytest.raises(ValueError):
        gerar_senha(**kwargs)
