"""Motor de análise de força/risco de senha — 100% local, sem persistência.

A senha recebida vive só em memória durante a chamada. Este módulo não faz
log, não grava em disco, não devolve a senha nem fragmentos dela nos achados
(os detalhes são genéricos de propósito: "sequência de 4 caracteres", nunca
o trecho encontrado).

Método (estimativa educacional, não é garantia):
- Entropia bruta = comprimento × log2(tamanho do alfabeto usado).
- Cada padrão previsível detectado (senha comum, sequência, repetição, data,
  teclado, palavra de dicionário, substituição leet, estrutura previsível)
  desconta bits da entropia efetiva e pontos da nota.
- Nota 0–100 derivada da entropia efetiva, com tetos para casos graves
  (senha na base local nunca passa de 10, por exemplo).
- Tempo de quebra = metade do espaço de busca (2^(bits-1)) dividido pela
  taxa de tentativas de cada cenário.
"""

import math
import re
import secrets
import string
import unicodedata

from .base_local import TOTAL_BASE_LOCAL, esta_na_base_local

COMPRIMENTO_MAXIMO = 256

# ---------------------------------------------------------------------------
# Dicionário de palavras previsíveis (PT-BR/EN). São palavras comuns, não
# senhas de ninguém: servem para flagrar "senha com palavra dentro".
# ---------------------------------------------------------------------------
PALAVRAS = [
    "senha", "password", "admin", "administrador", "usuario", "bemvindo",
    "welcome", "login", "brasil", "futebol", "flamengo", "corinthians",
    "palmeiras", "saopaulo", "gremio", "atletico", "cruzeiro", "botafogo",
    "amor", "teamo", "familia", "deus", "jesus", "felicidade", "saudade",
    "princesa", "princess", "gatinha", "gatinho", "cachorro", "chocolate",
    "cerveja", "praia", "empresa", "trabalho", "maria", "carlos", "pedro",
    "lucas", "gabriel", "rafael", "fernanda", "juliana", "camila", "vitoria",
    "monkey", "dragon", "football", "baseball", "sunshine", "master",
    "shadow", "superman", "batman", "starwars", "pokemon", "naruto",
    "secret", "freedom", "killer", "hunter", "charlie", "donald", "computer",
    "letmein", "iloveyou", "hello", "obrigado", "mudar", "trocar", "casa",
    "praia", "sol", "lua", "estrela", "coracao", "vida", "feliz", "anjo",
    "guerreiro", "campeao", "vencedor", "liberdade", "justica", "forca",
    # nomes próprios comuns (senha com nome próprio é clássico)
    "joao", "jose", "antonio", "francisco", "paulo", "marcos", "fernando",
    "rodrigo", "bruno", "felipe", "gustavo", "thiago", "vinicius",
    "leonardo", "eduardo", "roberto", "andre", "diego", "daniel", "marcelo",
    "fabio", "alexandre", "ricardo", "sergio", "renato", "claudio",
    "adriana", "patricia", "aline", "amanda", "bruna", "carla", "daniela",
    "tatiana", "vanessa", "priscila", "debora", "simone", "cristiane",
    "fabiana", "renata", "luciana", "mariana", "beatriz", "larissa",
    "gabriela", "raquel", "viviane", "claudia", "sandra", "monica",
    "cristina", "regina", "fatima", "aparecida", "helena", "sonia",
    "marcia", "angela", "rosana", "silvia", "eliane", "caroline",
    "carolina", "victor", "vitor", "guilherme", "matheus", "mateus",
    "henrique", "caio", "igor", "kaique", "ryan", "enzo", "arthur",
    "nascimento", "aniversario", "casamento", "namoro", "escola",
    "faculdade", "dinheiro", "sucesso", "guerreiro", "campeao",
]

# Palavras para a frase-senha do gerador (sem acento, para digitar fácil).
PALAVRAS_FRASE = [
    "cavalo", "bateria", "grampeador", "janela", "rio", "montanha", "cafe",
    "livro", "ponte", "farol", "tijolo", "nuvem", "vento", "pedra", "folha",
    "trilho", "mercado", "oficina", "quintal", "telhado", "escada", "chave",
    "cadeado", "mochila", "bicicleta", "onibus", "praca", "feira", "padaria",
    "violao", "tambor", "flauta", "pintura", "quadro", "espelho", "cortina",
    "tapete", "cadeira", "mesa", "fogao", "geladeira", "quarto", "varanda",
    "jardim", "arvore", "floresta", "deserto", "oceano", "ilha", "vulcao",
    "geleira", "caverna", "cachoeira", "lagoa", "campo", "estrada", "tunel",
    "castelo", "torre", "muralha", "porto", "navio", "vela", "ancora",
    "bussola", "mapa", "tesouro", "moeda", "diamante", "cristal", "prata",
    "bronze", "ferro", "madeira", "vidro", "papel", "tinta", "caneta",
    "caderno", "envelope", "carimbo", "etiqueta", "ficha", "arquivo",
    "gaveta", "prateleira", "balcao", "vitrine", "letreiro", "sino",
]

FILEIRAS_TECLADO = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    # colunas/diagonais clássicas
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",
    "qazwsx", "wsxedc", "1q2w3e", "qweasd", "asdzxc",
]

LEET = {
    "@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "1": "i", "!": "i",
    "0": "o", "5": "s", "$": "s", "7": "t", "2": "z",
}

CENARIOS_QUEBRA = [
    {
        "codigo": "online_com_limite",
        "rotulo": "Online, com limite de tentativas",
        "descricao": "Site que bloqueia/limita após erros (ex.: 100 tentativas/hora).",
        "tentativas_por_segundo": 100 / 3600,
    },
    {
        "codigo": "online_sem_limite",
        "rotulo": "Online, sem limite efetivo",
        "descricao": "Site sem bloqueio, atacado em ritmo moderado (10/s).",
        "tentativas_por_segundo": 10,
    },
    {
        "codigo": "offline_hash_lento",
        "rotulo": "Offline, hash lento (bcrypt/argon2)",
        "descricao": "Base vazada com hash bem feito, GPU dedicada (~10 mil/s).",
        "tentativas_por_segundo": 10_000,
    },
    {
        "codigo": "offline_hash_rapido",
        "rotulo": "Offline, hash rápido (MD5/SHA-1)",
        "descricao": "Base vazada com hash rápido, GPU moderna (~10 bilhões/s).",
        "tentativas_por_segundo": 10_000_000_000,
    },
]


def _sem_acento(texto: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKD", texto) if not unicodedata.combining(c)
    )


def _normalizar(senha: str) -> str:
    """Minúsculas, sem acento e com leet desfeito — para caçar palavras."""
    base = _sem_acento(senha.lower())
    return "".join(LEET.get(c, c) for c in base)


def _alfabeto(senha: str) -> tuple[int, dict]:
    classes = {
        "minusculas": any(c.islower() for c in senha),
        "maiusculas": any(c.isupper() for c in senha),
        "digitos": any(c.isdigit() for c in senha),
        "simbolos": any(not c.isalnum() and not c.isspace() for c in senha),
        "espacos": any(c.isspace() for c in senha),
        "outros_unicode": any(ord(c) > 127 for c in senha),
    }
    tamanho = 0
    if classes["minusculas"]:
        tamanho += 26
    if classes["maiusculas"]:
        tamanho += 26
    if classes["digitos"]:
        tamanho += 10
    if classes["simbolos"]:
        tamanho += 33
    if classes["espacos"]:
        tamanho += 1
    if classes["outros_unicode"]:
        tamanho += 50
    return max(tamanho, 1), classes


def _maior_sequencia(senha: str) -> int:
    """Maior corrida crescente/decrescente (abc, 4321...) no texto em minúsculas."""
    s = senha.lower()
    maior = atual = 1
    direcao = 0
    for anterior, atual_c in zip(s, s[1:]):
        if anterior.isalnum() and atual_c.isalnum():
            diff = ord(atual_c) - ord(anterior)
            if diff in (1, -1) and diff == direcao:
                atual += 1
            elif diff in (1, -1):
                atual = 2
                direcao = diff
            else:
                atual = 1
                direcao = 0
        else:
            atual = 1
            direcao = 0
        maior = max(maior, atual)
    return maior


def _maior_teclado(senha: str) -> int:
    s = _sem_acento(senha.lower())
    maior = 0
    for fileira in FILEIRAS_TECLADO:
        for trecho_base in (fileira, fileira[::-1]):
            for inicio in range(len(trecho_base)):
                for fim in range(inicio + 4, len(trecho_base) + 1):
                    if trecho_base[inicio:fim] in s:
                        maior = max(maior, fim - inicio)
    return maior


def _repeticao(senha: str) -> tuple[int, int]:
    """(maior corrida do mesmo caractere, período de padrão repetido ou 0)."""
    maior = atual = 1
    for a, b in zip(senha, senha[1:]):
        atual = atual + 1 if a == b else 1
        maior = max(maior, atual)
    periodo = 0
    for p in range(1, 5):
        if len(senha) >= p * 3 and senha == (senha[:p] * (len(senha) // p + 1))[: len(senha)]:
            periodo = p
            break
    return maior, periodo


def _tem_data(senha: str) -> str | None:
    digitos = re.sub(r"\D", "", senha)
    # dd/mm/aaaa, dd-mm-aa etc. com separador
    if re.search(r"\b(0?[1-9]|[12]\d|3[01])[/.\-](0?[1-9]|1[0-2])[/.\-]((?:19|20)\d{2}|\d{2})\b", senha):
        return "data completa com separador (dia/mês/ano)"
    # ddmmaaaa ou aaaammdd colados
    for m in re.finditer(r"\d{8}", senha):
        t = m.group()
        dia, mes, ano = int(t[:2]), int(t[2:4]), int(t[4:])
        ano2, mes2, dia2 = int(t[:4]), int(t[4:6]), int(t[6:])
        if 1 <= dia <= 31 and 1 <= mes <= 12 and 1900 <= ano <= 2099:
            return "data colada no formato dia+mês+ano"
        if 1900 <= ano2 <= 2099 and 1 <= mes2 <= 12 and 1 <= dia2 <= 31:
            return "data colada no formato ano+mês+dia"
    # ddmmaa
    for m in re.finditer(r"(?<!\d)\d{6}(?!\d)", senha):
        t = m.group()
        dia, mes = int(t[:2]), int(t[2:4])
        if 1 <= dia <= 31 and 1 <= mes <= 12 and len(digitos) <= 8:
            return "possível data curta (dia+mês+ano de 2 dígitos)"
    # ano solto plausível de nascimento/formatura
    if re.search(r"(?<!\d)(19[5-9]\d|20[0-2]\d)(?!\d)", senha):
        return "ano plausível (nascimento, formatura etc.)"
    return None


def _palavras_encontradas(normalizada: str) -> list[str]:
    letras = re.sub(r"[^a-z]", "", normalizada)
    achadas = []
    for palavra in PALAVRAS:
        if len(palavra) >= 4 and palavra in letras:
            achadas.append(palavra)
    # remove palavras contidas em outra maior já achada (ex.: "amor" em "teamo" não; "casa" curta fora)
    return sorted(set(achadas), key=len, reverse=True)[:3]


def _formatar_tempo(segundos: float) -> str:
    if segundos < 1:
        return "instantâneo (menos de 1 segundo)"
    ano = 365.25 * 24 * 3600
    if segundos > 13.8e9 * ano:
        return "mais que a idade do universo"
    # (teto em segundos, divisor, singular, plural)
    faixas = [
        (60, 1, "segundo", "segundos"),
        (3600, 60, "minuto", "minutos"),
        (24 * 3600, 3600, "hora", "horas"),
        (ano, 24 * 3600, "dia", "dias"),
        (100 * ano, ano, "ano", "anos"),
        (1000 * ano, 100 * ano, "século", "séculos"),
        (1e6 * ano, 1000 * ano, "milênio", "milênios"),
        (1e9 * ano, 1e6 * ano, "milhão de anos", "milhões de anos"),
        (float("inf"), 1e9 * ano, "bilhão de anos", "bilhões de anos"),
    ]
    for teto, divisor, singular, plural in faixas:
        if segundos < teto:
            n = max(1, int(round(segundos / divisor)))
            texto = f"{n:,}".replace(",", ".")
            return f"cerca de {texto} {singular if n == 1 else plural}"
    return "mais que a idade do universo"  # inalcançável, só por segurança


def _classificar(pontuacao: int) -> str:
    if pontuacao < 20:
        return "Muito fraca"
    if pontuacao < 40:
        return "Fraca"
    if pontuacao < 60:
        return "Razoável"
    if pontuacao < 80:
        return "Forte"
    return "Excelente"


def analisar(senha: str) -> dict:
    """Analisa a senha e devolve o laudo. Nunca devolve a senha nem trechos."""
    if not senha:
        raise ValueError("senha vazia")
    if len(senha) > COMPRIMENTO_MAXIMO:
        raise ValueError(f"senha acima de {COMPRIMENTO_MAXIMO} caracteres")

    achados: list[dict] = []

    def registrar(codigo, titulo, detalhe, severidade, penalidade_bits):
        achados.append(
            {
                "codigo": codigo,
                "titulo": titulo,
                "detalhe": detalhe,
                "severidade": severidade,
                "penalidade_bits": penalidade_bits,
            }
        )

    tamanho_alfabeto, classes = _alfabeto(senha)
    entropia_bruta = len(senha) * math.log2(tamanho_alfabeto)
    penalidades = 0.0
    teto_pontuacao = 100

    # 1) Base local demonstrativa (hash)
    na_base = esta_na_base_local(senha)
    if na_base:
        registrar(
            "senha_comum_base_local",
            "Senha conhecida na base local",
            "Esta senha (ou a mesma em minúsculas) está na lista local "
            "demonstrativa de senhas comuns. É das primeiras que um atacante testa.",
            "critica",
            40,
        )
        penalidades += 40
        teto_pontuacao = min(teto_pontuacao, 10)

    # 2) Comprimento
    if len(senha) < 8:
        registrar(
            "muito_curta",
            "Muito curta",
            f"Tem {len(senha)} caracteres; abaixo de 8 o espaço de busca é pequeno demais.",
            "alta",
            12,
        )
        penalidades += 12
        teto_pontuacao = min(teto_pontuacao, 25)
    elif len(senha) < 12:
        registrar(
            "curta",
            "Curta para os padrões atuais",
            f"Tem {len(senha)} caracteres; 12+ (ou uma frase-senha) é o recomendado.",
            "media",
            5,
        )
        penalidades += 5

    # 3) Classes / composição
    if senha.isdigit():
        registrar(
            "so_digitos",
            "Só dígitos",
            "Senha só de números tem alfabeto de 10 símbolos — fácil de varrer.",
            "alta",
            14,
        )
        penalidades += 14
        teto_pontuacao = min(teto_pontuacao, 30)
    elif senha.isalpha() and senha.islower():
        registrar(
            "so_minusculas",
            "Só letras minúsculas",
            "Sem maiúsculas, dígitos ou símbolos, o alfabeto fica pequeno.",
            "media",
            6,
        )
        penalidades += 6

    # 4) Sequências (abc, 1234, 4321)
    seq = _maior_sequencia(senha)
    if seq >= 4:
        pen = min(6 + (seq - 4) * 3, 20)
        registrar(
            "sequencia",
            "Sequência previsível",
            f"Contém uma sequência crescente/decrescente de {seq} caracteres "
            "(tipo a-b-c ou 1-2-3), que programas de quebra testam cedo.",
            "alta" if seq >= 6 else "media",
            pen,
        )
        penalidades += pen

    # 5) Teclado (qwerty, asdf, 1qaz)
    tec = _maior_teclado(senha)
    if tec >= 4:
        pen = min(6 + (tec - 4) * 3, 20)
        registrar(
            "teclado",
            "Passeio pelo teclado",
            f"Contém {tec} caracteres vizinhos no teclado (fileira ou coluna). "
            "Parece aleatório, mas está nas listas de ataque.",
            "alta" if tec >= 6 else "media",
            pen,
        )
        penalidades += pen

    # 6) Repetições
    corrida, periodo = _repeticao(senha)
    if periodo:
        registrar(
            "padrao_repetido",
            "Padrão repetido",
            f"A senha é a repetição de um bloco de {periodo} caractere(s) — "
            "o tamanho real de busca é o do bloco, não o da senha inteira.",
            "alta",
            18,
        )
        penalidades += 18
        teto_pontuacao = min(teto_pontuacao, 15 if periodo == 1 else 30)
    elif corrida >= 3:
        pen = min(4 + (corrida - 3) * 2, 14)
        registrar(
            "repeticao",
            "Caractere repetido",
            f"O mesmo caractere se repete {corrida} vezes seguidas.",
            "media",
            pen,
        )
        penalidades += pen

    # 7) Datas / anos
    data = _tem_data(senha)
    if data:
        registrar(
            "data",
            "Data ou ano na senha",
            f"Contém {data}. Datas pessoais são das primeiras tentativas "
            "de quem conhece (ou pesquisa) você.",
            "alta",
            22 if ("completa" in data or "colada" in data) else 14,
        )
        penalidades += 22 if ("completa" in data or "colada" in data) else 14

    # 8) Palavras de dicionário + leet
    normalizada = _normalizar(senha)
    palavras = _palavras_encontradas(normalizada)
    # Leet de verdade: símbolo/dígito no lugar de letra, dentro da palavra.
    # "!" ou "@" solto no fim é só pontuação, não conta.
    usou_leet = bool(
        re.search(r"[a-zA-Z][0-9@$][a-zA-Z]", senha)
        or re.search(r"[a-zA-Z][@$][0-9]", senha)
    )
    if palavras:
        letras = re.sub(r"[^a-z]", "", normalizada)
        cobertura = len(palavras[0]) / max(len(letras), 1)
        pen = min(10 + 4 * (len(palavras) - 1), 22)
        if cobertura >= 0.6:
            pen += 6  # a palavra É a senha, o resto é enfeite
        registrar(
            "palavra_dicionario",
            "Palavra conhecida dentro da senha",
            "Contém palavra(s) comum(ns) de dicionário/nome/time. Ataques de "
            "dicionário testam essas palavras com variações automáticas.",
            "alta",
            pen,
        )
        penalidades += pen
        if usou_leet:
            registrar(
                "substituicao_previsivel",
                "Substituição previsível (leet)",
                "Trocar letra por símbolo/número parecido (@ por a, 0 por o, "
                "3 por e...) não engana programa de quebra: ele desfaz a troca.",
                "media",
                8,
            )
            penalidades += 8

    # 9) Estrutura previsível: Maiúscula inicial + resto minúsculo + dígitos/símbolo no fim
    if re.fullmatch(r"[A-Z][a-z]+[0-9]{1,4}[!@#$%&*.\-_]?", senha) or re.fullmatch(
        r"[a-z]+[0-9]{1,4}[!@#$%&*.\-_]?", senha
    ):
        registrar(
            "estrutura_previsivel",
            "Estrutura clássica previsível",
            "Formato palavra + número no fim (com ou sem símbolo) é o molde "
            "mais testado em ataques com regras de variação.",
            "media",
            10,
        )
        penalidades += 10

    # 10) Pouca variedade de caracteres distintos
    distintos = len(set(senha))
    if len(senha) >= 8 and distintos <= 4:
        registrar(
            "pouca_variedade",
            "Pouquíssimos caracteres distintos",
            f"Só {distintos} caracteres diferentes em {len(senha)} posições.",
            "alta",
            12,
        )
        penalidades += 12

    # 11) Frase-senha: várias palavras separadas. A entropia não é
    # comprimento × alfabeto (isso inflaria); estimamos ~11 bits por palavra
    # (vocabulário amplo) + extras. O gerador informa a entropia exata da
    # lista dele, que é menor — ver README.
    frase = re.fullmatch(
        r"[A-Za-zÀ-ÿ]{2,}(?:[-_. ][A-Za-zÀ-ÿ]{2,}){2,}(?:[-_. ]?\d{1,4})?[!@#$%&*?]?\d?",
        senha,
    )
    entropia_frase = None
    if frase:
        n_palavras = len(re.findall(r"[A-Za-zÀ-ÿ]{2,}", senha))
        entropia_frase = n_palavras * 11
        if any(c.isdigit() for c in senha):
            entropia_frase += 6
        if any(not c.isalnum() and not c.isspace() for c in senha if c not in "-_."):
            entropia_frase += 3
        if palavras:
            # palavras do topo do dicionário valem bem menos que sorteadas
            entropia_frase = max(entropia_frase - 15, 10)
        registrar(
            "frase_senha",
            "Frase-senha detectada",
            f"{n_palavras} palavras separadas: a força vem do número de "
            "palavras sorteadas, não do comprimento total. 5+ palavras é o ideal.",
            "info",
            0,
        )

    # Tetos combinados: palavra conhecida + molde clássico continua fraca
    # mesmo com maiúscula, número e símbolo enfeitando.
    codigos = {a["codigo"] for a in achados}
    if "palavra_dicionario" in codigos and "estrutura_previsivel" in codigos:
        teto_pontuacao = min(teto_pontuacao, 35)
    if "palavra_dicionario" in codigos and "data" in codigos:
        teto_pontuacao = min(teto_pontuacao, 40)
    if "palavra_dicionario" in codigos and "substituicao_previsivel" in codigos:
        teto_pontuacao = min(teto_pontuacao, 45)

    entropia_efetiva = max(entropia_bruta - penalidades, 1.0)
    if periodo:
        # o espaço de busca real é o do bloco repetido
        entropia_efetiva = min(
            entropia_efetiva, periodo * math.log2(tamanho_alfabeto) + 4
        )
    if entropia_frase is not None:
        entropia_efetiva = min(entropia_efetiva, entropia_frase)
    if na_base:
        entropia_efetiva = min(entropia_efetiva, 12.0)
    if teto_pontuacao < 100:
        # Coerência: se um teto derrubou a nota, a entropia (e o tempo de
        # quebra) também cai — ataque de dicionário+regras não varre o
        # espaço inteiro, vai direto nos moldes conhecidos.
        limite_bits = -60 * math.log(1 - teto_pontuacao / 100) + 6
        entropia_efetiva = max(min(entropia_efetiva, limite_bits), 1.0)

    # Nota: curva suave sobre a entropia efetiva (28 bits ≈ 37, 50 ≈ 57,
    # 80 ≈ 74, 130 ≈ 89), respeitando os tetos dos casos graves.
    pontuacao = round(100 * (1 - math.exp(-entropia_efetiva / 60)))
    pontuacao = max(0, min(pontuacao, teto_pontuacao, 100))

    cenarios = []
    for c in CENARIOS_QUEBRA:
        # média = metade do espaço de busca; expoente limitado p/ não estourar float
        expoente = min(entropia_efetiva - 1, 900)
        segundos = (2.0**expoente) / c["tentativas_por_segundo"]
        cenarios.append(
            {
                "codigo": c["codigo"],
                "rotulo": c["rotulo"],
                "descricao": c["descricao"],
                "tentativas_por_segundo": c["tentativas_por_segundo"],
                "tempo_texto": _formatar_tempo(segundos),
                "segundos_aproximados": segundos if segundos < 1e18 else None,
            }
        )

    sugestoes = _sugestoes(senha, classes, achados, na_base)

    return {
        "pontuacao": pontuacao,
        "classificacao": _classificar(pontuacao),
        "comprimento": len(senha),
        "caracteres_distintos": distintos,
        "classes": classes,
        "tamanho_alfabeto_estimado": tamanho_alfabeto,
        "entropia_bruta_bits": round(entropia_bruta, 1),
        "entropia_efetiva_bits": round(entropia_efetiva, 1),
        "na_base_local": na_base,
        "total_base_local": TOTAL_BASE_LOCAL,
        "achados": achados,
        "cenarios_quebra": cenarios,
        "sugestoes": sugestoes,
        "aviso_base_local": (
            "A base local é demonstrativa (senhas comuns clássicas). Não estar "
            "nela NÃO prova que a senha nunca vazou."
        ),
    }


def _sugestoes(senha, classes, achados, na_base) -> list[str]:
    codigos = {a["codigo"] for a in achados}
    sugestoes: list[str] = []
    if na_base:
        sugestoes.append(
            "Troque esta senha em todos os lugares onde ela é usada — ela é "
            "conhecida e testada automaticamente."
        )
    if len(senha) < 12:
        sugestoes.append(
            "Aumente para pelo menos 12–16 caracteres, ou use uma frase-senha "
            "de 4–5 palavras sem relação entre si."
        )
    if codigos & {"sequencia", "teclado"}:
        sugestoes.append("Quebre sequências e passeios pelo teclado: eles não contam como aleatoriedade.")
    if codigos & {"repeticao", "padrao_repetido", "pouca_variedade"}:
        sugestoes.append("Evite repetir caractere/bloco; cada posição deve trazer algo novo.")
    if "data" in codigos:
        sugestoes.append("Tire datas e anos pessoais (nascimento, formatura, aniversário).")
    if codigos & {"palavra_dicionario", "substituicao_previsivel", "estrutura_previsivel"}:
        sugestoes.append(
            "Palavra comum + número/símbolo no fim (mesmo com @ e 0 no lugar de "
            "letras) continua previsível — prefira frase longa ou senha gerada."
        )
    if not classes["maiusculas"] or not classes["digitos"] or not classes["simbolos"]:
        faltando = []
        if not classes["maiusculas"]:
            faltando.append("maiúsculas")
        if not classes["digitos"]:
            faltando.append("dígitos")
        if not classes["simbolos"]:
            faltando.append("símbolos")
        sugestoes.append(
            "Misturar " + ", ".join(faltando) + " ajuda, mas comprimento ajuda mais."
        )
    if not sugestoes:
        sugestoes.append(
            "Boa senha. Mantenha ela única por serviço e guarde num gerenciador de senhas."
        )
    else:
        sugestoes.append("Use uma senha única por serviço e um gerenciador de senhas.")
        sugestoes.append("Ative a verificação em duas etapas onde der — ela cobre até senha vazada.")
    return sugestoes


# ---------------------------------------------------------------------------
# Gerador local (secrets = gerador criptográfico do sistema)
# ---------------------------------------------------------------------------
def gerar_senha(
    tipo: str = "senha",
    comprimento: int = 20,
    palavras: int = 5,
    com_simbolos: bool = True,
    com_digitos: bool = True,
    separador: str = "-",
) -> dict:
    """Gera senha forte ou frase-senha. O resultado é devolvido uma vez e
    nunca é logado/persistido por este projeto."""
    if tipo == "frase":
        if not 3 <= palavras <= 10:
            raise ValueError("frase-senha deve ter de 3 a 10 palavras")
        if separador not in {"-", "_", ".", " "}:
            raise ValueError("separador inválido")
        escolhidas = [secrets.choice(PALAVRAS_FRASE) for _ in range(palavras)]
        frase = separador.join(escolhidas)
        entropia = palavras * math.log2(len(PALAVRAS_FRASE))
        extras = ""
        if com_digitos:
            extras += str(secrets.randbelow(90) + 10)
            entropia += math.log2(90)
        if com_simbolos:
            extras += secrets.choice("!@#$%&*?")
            entropia += math.log2(8)
        resultado = frase + (separador + extras if extras else "")
        return {
            "tipo": "frase",
            "senha_gerada": resultado,
            "entropia_estimada_bits": round(entropia, 1),
            "detalhe": f"{palavras} palavras sorteadas de uma lista de {len(PALAVRAS_FRASE)}"
            + (" + número e símbolo" if extras else ""),
        }

    if tipo != "senha":
        raise ValueError("tipo deve ser 'senha' ou 'frase'")
    if not 8 <= comprimento <= 64:
        raise ValueError("comprimento deve ficar entre 8 e 64")

    alfabeto = string.ascii_lowercase + string.ascii_uppercase
    obrigatorios = [secrets.choice(string.ascii_lowercase), secrets.choice(string.ascii_uppercase)]
    if com_digitos:
        alfabeto += string.digits
        obrigatorios.append(secrets.choice(string.digits))
    if com_simbolos:
        simbolos = "!@#$%&*()-_=+[]{}<>?"
        alfabeto += simbolos
        obrigatorios.append(secrets.choice(simbolos))
    resto = [secrets.choice(alfabeto) for _ in range(comprimento - len(obrigatorios))]
    caracteres = obrigatorios + resto
    # embaralha com fonte criptográfica (Fisher-Yates com secrets)
    for i in range(len(caracteres) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        caracteres[i], caracteres[j] = caracteres[j], caracteres[i]
    return {
        "tipo": "senha",
        "senha_gerada": "".join(caracteres),
        "entropia_estimada_bits": round(comprimento * math.log2(len(alfabeto)), 1),
        "detalhe": f"{comprimento} caracteres de um alfabeto de {len(alfabeto)} símbolos",
    }
