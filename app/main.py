"""Analisador de Senhas Vazadas Local — API FastAPI + front leve.

Privacidade por construção:
- A senha só trafega do navegador para esta API na própria máquina
  (rode em 127.0.0.1) e vive em memória durante a análise.
- Nada é logado: sem print da senha, sem log de corpo de requisição e a
  instrução de execução usa --no-access-log. Erros de validação são
  higienizados para não ecoar o valor enviado.
- O histórico guarda só metadados mascarados (nota, classificação,
  comprimento, entropia, horário) em memória — nunca a senha e nunca o
  hash dela (hash de senha fraca é quebrável, então nem isso guardamos).
- Nenhuma chamada externa: a base de senhas comuns é local e demonstrativa.
"""

import os
from collections import deque
from datetime import datetime

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analise import COMPRIMENTO_MAXIMO, analisar, gerar_senha
from .base_local import TOTAL_BASE_LOCAL

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = FastAPI(
    title="Analisador de Senhas Vazadas Local",
    description="Avalia força e risco de senha 100% localmente, sem enviar nem guardar a senha.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Histórico em memória (some ao reiniciar): só metadados mascarados.
_historico: deque = deque(maxlen=20)


@app.middleware("http")
async def cabecalhos_privacidade(request: Request, call_next):
    resposta = await call_next(request)
    resposta.headers["Cache-Control"] = "no-store"
    resposta.headers["X-Content-Type-Options"] = "nosniff"
    resposta.headers["Referrer-Policy"] = "no-referrer"
    resposta.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    return resposta


@app.exception_handler(RequestValidationError)
async def validacao_sem_eco(request: Request, exc: RequestValidationError):
    """422 sem ecoar o valor enviado (o padrão do FastAPI inclui `input`)."""
    erros = [
        {"campo": ".".join(str(p) for p in e["loc"]), "mensagem": e["msg"]}
        for e in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"erros": erros})


class PedidoAnalise(BaseModel):
    senha: str = Field(min_length=1, max_length=COMPRIMENTO_MAXIMO)


class PedidoGerador(BaseModel):
    tipo: str = Field(default="senha", pattern="^(senha|frase)$")
    comprimento: int = Field(default=20, ge=8, le=64)
    palavras: int = Field(default=5, ge=3, le=10)
    com_simbolos: bool = True
    com_digitos: bool = True
    separador: str = Field(default="-", pattern=r"^[-_. ]$")


@app.get("/")
def pagina_inicial():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/api/saude")
def saude():
    return {"status": "ok", "base_local_total": TOTAL_BASE_LOCAL, "rede_externa": False}


@app.post("/api/analisar")
def analisar_senha(pedido: PedidoAnalise):
    resultado = analisar(pedido.senha)
    # Metadados mascarados apenas: sem senha, sem hash, sem fragmentos.
    _historico.appendleft(
        {
            "mascara": "••••••••",
            "comprimento": resultado["comprimento"],
            "pontuacao": resultado["pontuacao"],
            "classificacao": resultado["classificacao"],
            "entropia_efetiva_bits": resultado["entropia_efetiva_bits"],
            "na_base_local": resultado["na_base_local"],
            "quando": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    )
    return resultado


@app.post("/api/gerar")
def gerar(pedido: PedidoGerador):
    return gerar_senha(
        tipo=pedido.tipo,
        comprimento=pedido.comprimento,
        palavras=pedido.palavras,
        com_simbolos=pedido.com_simbolos,
        com_digitos=pedido.com_digitos,
        separador=pedido.separador,
    )


@app.get("/api/historico")
def historico():
    return {
        "itens": list(_historico),
        "observacao": "Só metadados mascarados, em memória. A senha e o hash dela nunca são guardados.",
    }


@app.delete("/api/historico")
def limpar_historico():
    _historico.clear()
    return {"limpo": True}


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
