"""Testes da API FastAPI e das garantias de privacidade."""

import hashlib

import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def historico_limpo():
    main._historico.clear()
    yield
    main._historico.clear()


def test_pagina_inicial_e_identidade():
    r = client.get("/")
    assert r.status_code == 200
    assert "Chaveiro Digital" in r.text
    assert "Analisador de senhas vazadas" in r.text
    # front leve servido pela própria API, sem CDN externa
    assert "/static/app.js" in r.text
    assert "http://" not in r.text and "https://" not in r.text


def test_cabecalhos_de_privacidade():
    r = client.get("/")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_saude():
    r = client.get("/api/saude")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "base_local_total": 141, "rede_externa": False}


def test_analisar_senha_fraca_e_forte():
    fraca = client.post("/api/analisar", json={"senha": "senha123"}).json()
    assert fraca["na_base_local"] is True
    assert fraca["pontuacao"] <= 10
    forte = client.post("/api/analisar", json={"senha": "Xk9#mQ2$vL8pR4&nW7!z"}).json()
    assert forte["pontuacao"] >= 80
    assert len(forte["cenarios_quebra"]) == 4


def test_resposta_da_analise_nao_contem_a_senha():
    senha = "Flamengo2024!Zz"
    r = client.post("/api/analisar", json={"senha": senha})
    assert senha not in r.text
    assert "Flamengo" not in r.text


def test_historico_so_metadados_mascarados():
    senha = "Xk9#mQ2$vL8pR4&n"
    client.post("/api/analisar", json={"senha": senha})
    r = client.get("/api/historico")
    assert senha not in r.text
    # nem o hash da senha pode ficar guardado (hash de senha é quebrável)
    assert hashlib.sha256(senha.encode()).hexdigest() not in r.text
    itens = r.json()["itens"]
    assert len(itens) == 1
    item = itens[0]
    assert set(item) == {
        "mascara", "comprimento", "pontuacao", "classificacao",
        "entropia_efetiva_bits", "na_base_local", "quando",
    }
    assert item["mascara"] == "••••••••"
    assert item["comprimento"] == len(senha)


def test_limpar_historico():
    client.post("/api/analisar", json={"senha": "senha123"})
    assert client.delete("/api/historico").json() == {"limpo": True}
    assert client.get("/api/historico").json()["itens"] == []


def test_erro_de_validacao_nao_ecoa_a_senha():
    senha_longa = "SegredoMuitoLongo" * 30  # acima de 256 caracteres
    r = client.post("/api/analisar", json={"senha": senha_longa})
    assert r.status_code == 422
    assert senha_longa not in r.text
    assert "SegredoMuitoLongo" not in r.text


def test_senha_vazia_rejeitada():
    assert client.post("/api/analisar", json={"senha": ""}).status_code == 422


def test_gerar_frase_e_senha():
    frase = client.post("/api/gerar", json={"tipo": "frase", "palavras": 5}).json()
    assert frase["tipo"] == "frase"
    assert len(frase["senha_gerada"].split("-")) == 6
    senha = client.post("/api/gerar", json={"tipo": "senha", "comprimento": 24}).json()
    assert len(senha["senha_gerada"]) == 24


def test_gerar_rejeita_fora_da_faixa_sem_ecoa():
    r = client.post("/api/gerar", json={"tipo": "senha", "comprimento": 999})
    assert r.status_code == 422
    r = client.post("/api/gerar", json={"tipo": "banana"})
    assert r.status_code == 422
    assert "banana" not in r.text


def test_sem_documentacao_publica_da_api():
    # /docs desligado de propósito: ferramenta local, superfície mínima
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
