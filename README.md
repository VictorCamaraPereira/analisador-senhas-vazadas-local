# Chaveiro Digital — Analisador de Senhas Vazadas Local

Projeto de portfólio meu, na frente de segurança, em **Python + FastAPI**, com
front leve servido pela própria API — e uma **versão web estática** (`web/`) com
o mesmo motor portado pra JavaScript, pra publicar sem servidor sem quebrar a
promessa central. Ele avalia a força e o risco de uma senha **sem enviá-la pra
internet e sem guardá-la**: a análise acontece na própria máquina (na versão web,
no navegador), e ele explica de forma clara o que enfraquece a senha e como
melhorar.

**Versão web no ar:** <https://victor-senhas-vazadas.vercel.app> — página estática
na Vercel. A senha é analisada 100% no navegador e nunca é enviada (a página é
proibida de fazer chamadas de rede, CSP `connect-src 'none'`).

Identidade visual: "chaveiro de bairro" — verde-garrafa, latão, creme e vermelho
de carimbo, com fichas de papel, etiquetas e serrilha de chave. Nada de neon
futurista.

## O que ele faz

- **Nota de 0 a 100**, com classificação (Muito fraca → Excelente) e carimbo de
  laudo.
- **Entropia estimada** (bruta e efetiva, em bits) e **tempo aproximado de quebra
  em 4 cenários**: online com limite de tentativas, online sem limite efetivo,
  offline com hash lento (bcrypt/argon2) e offline com hash rápido (MD5/SHA-1 em
  GPU).
- **Detecção de senha comum/conhecida** numa base local demonstrativa de 141
  senhas clássicas (PT-BR/EN), guardada **só por hash SHA-256** — os textos puros
  não ficam no código.
- **Detecção de padrões previsíveis**: sequências (`abcd`, `4321`), passeio pelo
  teclado (`qwerty`, `1qaz`), repetições e blocos repetidos, datas e anos,
  palavras de dicionário/nomes/times, substituições leet (`@` por `a`, `0` por
  `o`…), estrutura clássica "palavra + número + símbolo" e frase-senha (entropia
  calculada por palavra, não por caractere).
- **Sugestões práticas** a partir do que ele encontra.
- **Gerador local** de senha forte ou frase-senha com `secrets` (fonte
  criptográfica do sistema), mostrando a entropia estimada da geração.
- **Histórico só de metadados mascarados** (nota, classificação, comprimento,
  entropia, horário), em memória — nunca a senha e nunca o hash dela.
- **Botões de exemplo fictício** (fraco e forte) pra testar sem digitar uma senha
  real, **limpeza imediata** do campo/laudo e opção de apagar o campo
  automaticamente depois de analisar.

Exemplos de calibração (valores reais do motor):

| Senha de exemplo | Nota | Classe | Entropia efetiva |
| --- | ---: | --- | ---: |
| `senha123` | 2 | Muito fraca | ~1 bit (está na base local) |
| `Senha123!` | 35 | Fraca | ~32 bits |
| `Flamengo2024!` | 35 | Fraca | ~32 bits |
| `cavalo-bateria-grampeador-janela-42!` | 59 | Razoável | ~53 bits |
| senha aleatória de 20 caracteres | 89 | Excelente | ~131 bits |

## Como rodar

Requer Python 3.10+.

```bash
cd Analisador-Senhas-Vazadas-Local
python -m venv .venv
# Windows (PowerShell):  .venv\Scripts\Activate.ps1
# Linux/macOS:           source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8013 --no-access-log
```

Depois abre <http://127.0.0.1:8013>. O `--no-access-log` é de propósito: nenhum
registro de acesso é gravado. Roda sempre em `127.0.0.1` (só a sua máquina
enxerga o servidor) e não expõe essa ferramenta na rede.

Atalho de demonstração: `http://127.0.0.1:8013/?exemplo=fraco` (ou
`?exemplo=forte`) já abre com o laudo do exemplo fictício.

## Versão web (Vercel, análise no navegador)

A pasta `web/` é a mesma ferramenta sem servidor: `web/analise.js` é o porte fiel
de `app/analise.py` + `app/base_local.py` pra JavaScript (mesmas regras,
penalidades, tetos, cenários, textos de laudo e os mesmos 141 hashes da base
local), `web/app.js` é o front sem nenhuma chamada de rede e `web/style.css` é a
identidade visual aprovada, sem alteração. A comparação com a base usa SHA-256 via
WebCrypto (`crypto.subtle`) e o gerador usa `crypto.getRandomValues` (equivalente
ao `secrets` do Python), com sorteio sem viés por rejeição. O histórico de
metadados mascarados vive só na memória da aba (some ao fechar/recarregar). O
`vercel.json` da raiz publica `web/` como site estático e aplica os cabeçalhos de
privacidade (`no-store`, `no-referrer`, CSP com `connect-src 'none'` — o
navegador fica proibido de enviar qualquer coisa a partir da página). Nenhuma
funcionalidade foi perdida no porte. A única diferença é onde o motor roda: antes
na API local (127.0.0.1), agora na aba do navegador — a senha continua sem sair da
máquina.

## Decisão de persistência: nada, em lugar nenhum

Uso público, sem conta, uma análise por vez. **Não há `localStorage`, cookie nem
banco** (tem teste garantindo isso): a senha analisada nunca é guardada, e o
histórico é só metadado mascarado na memória da aba. Guardar qualquer coisa aqui
— no navegador ou num Blob/banco — quebraria a promessa central da ferramenta
("a senha não sai da máquina e não fica guardada"). Fica assim de propósito.

## Como testar

```bash
python -m pytest -q
```

São 52 testes cobrindo: base local por hash, cada detecção (sequência, teclado,
repetição, data, palavra, leet, estrutura, frase-senha), calibração da nota,
ordenação dos cenários de quebra, gerador (comprimento, classes, entropia,
não-repetição, faixas inválidas) e privacidade da API (a senha não aparece na
resposta, no histórico nem em erro de validação; cabeçalhos `no-store`/CSP;
`/docs` desligado).

A versão web tem a suíte espelho em JavaScript (32 testes, mesmas detecções,
calibração idêntica à tabela acima e garantias de que a página não faz chamada de
rede nem guarda nada):

```bash
node --test tests/test_web.mjs   # ou: npm run test:web
```

## Estrutura

```
app/
  main.py        API FastAPI + histórico mascarado em memória + cabeçalhos
  analise.py     motor de análise e gerador (funções puras, testáveis)
  base_local.py  hashes SHA-256 das senhas comuns demonstrativas
  static/        index.html, style.css, app.js (sem CDN, sem fonte externa)
web/
  analise.js       porte do motor + base local para o navegador (sem rede)
  app.js           front da versão web (histórico só na memória da aba)
  index.html       mesma ficha/laudo, textos ajustados p/ "no navegador"
  style.css        identidade visual aprovada, idêntica à do app Python
vercel.json        publica web/ + cabeçalhos de privacidade (connect-src 'none')
tests/
  test_analise.py  motor, calibração, gerador e privacidade do laudo
  test_api.py      endpoints e garantias de privacidade
  test_web.mjs     suíte espelho da versão web (node --test)
```

Endpoints: `GET /` (página), `POST /api/analisar`, `POST /api/gerar`,
`GET /api/historico`, `DELETE /api/historico`, `GET /api/saude`.

## Privacidade por construção

- A senha trafega só do navegador pra API **na mesma máquina** e vive em memória
  durante a análise. Na versão web ela nem trafega: a análise roda na própria aba,
  sem nenhuma chamada de rede (CSP `connect-src 'none'`).
- **Nada é logado**: sem `print` da senha, sem log de corpo de requisição,
  execução com `--no-access-log` e erros de validação higienizados (o padrão do
  FastAPI ecoa o valor enviado no 422 — aqui isso é removido, com teste).
- O laudo **não devolve a senha nem pedaços dela**: os achados são genéricos
  ("sequência de 4 caracteres", nunca o trecho encontrado).
- O histórico guarda só metadados mascarados em memória e some ao reiniciar. Nem
  o hash da senha analisada é guardado — hash de senha fraca é quebrável.
- Nenhuma chamada externa, nenhum CDN, nenhuma fonte remota. CSP
  `default-src 'self'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`
  e documentação da API (`/docs`) desligada.

## Limites honestos

- **A base local é demonstrativa** (141 senhas comuns clássicas). Não estar nela
  **não prova** que a senha nunca vazou — bases reais de vazamentos têm bilhões de
  registros. Este projeto não consulta nenhuma base externa, de propósito: nada
  sai da máquina. Pra checagem real de vazamento, o caminho conhecido é o modelo
  k-anonymity (enviar só um prefixo do hash), que fica fora do escopo "100% local"
  daqui.
- **Nota e tempo de quebra são estimativas educacionais.** A entropia efetiva
  parte de comprimento × log2(alfabeto) e desconta penalidades por padrão
  detectado, com tetos pros moldes clássicos (palavra + ano + símbolo, por
  exemplo). Um atacante que conhece seus dados pessoais, ou uma palavra fora do
  dicionário local, pode furar a estimativa pra baixo.
- A frase-senha é estimada a ~11 bits por palavra (vocabulário amplo). O
  **gerador** informa a entropia exata da lista dele (90 palavras, ~6,5
  bits/palavra), por isso uma frase gerada de 5 palavras mostra ~42 bits no
  gerador e pode pontuar um pouco acima no analisador — a diferença é assumida e
  documentada, não escondida.
- As taxas dos cenários (100/hora, 10/s, 10 mil/s, 10 bilhões/s) são ordens de
  grandeza típicas, não medições de hardware específico.
- Ferramenta de estudo/portfólio: pra uso real, combina senha única por serviço,
  gerenciador de senhas e verificação em duas etapas.
