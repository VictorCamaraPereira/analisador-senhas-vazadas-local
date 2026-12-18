/* Testes da versão web (web/analise.js) — espelho dos testes do motor
   Python (tests/test_analise.py), incluindo a calibração do README e as
   garantias de privacidade da página (sem rede, sem armazenamento).
   Rodar: node --test tests/test_web.mjs  (ou npm run test:web) */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  TOTAL_BASE_LOCAL,
  analisar,
  estaNaBaseLocal,
  gerarSenha,
} from "../web/analise.js";

const raiz = join(dirname(fileURLToPath(import.meta.url)), "..");
const codigos = (r) => new Set(r.achados.map((a) => a.codigo));

/* ---------- base local por hash ---------- */
test("base local tem tamanho documentado", () => {
  assert.equal(TOTAL_BASE_LOCAL, 141);
});

test("senhas comuns estão na base", async () => {
  for (const senha of ["123456", "senha123", "qwerty", "flamengo", "P@ssw0rd", "1qaz2wsx"]) {
    assert.equal(await estaNaBaseLocal(senha), true, senha);
  }
});

test("base local ignora caixa", async () => {
  assert.equal(await estaNaBaseLocal("SENHA123"), true);
  assert.equal(await estaNaBaseLocal("FlAmEnGo"), true);
});

test("senha aleatória não está na base", async () => {
  assert.equal(await estaNaBaseLocal("Xk9#mQ2$vL8pR4&n"), false);
});

test("senha na base tem nota baixíssima e aviso", async () => {
  const r = await analisar("senha123");
  assert.equal(r.na_base_local, true);
  assert.ok(r.pontuacao <= 10);
  assert.equal(r.classificacao, "Muito fraca");
  assert.ok(codigos(r).has("senha_comum_base_local"));
  assert.ok(r.sugestoes.some((s) => s.includes("Troque esta senha")));
});

test("fora da base avisa que não prova nada", async () => {
  const r = await analisar("Xk9#mQ2$vL8pR4&nW7!z");
  assert.equal(r.na_base_local, false);
  assert.ok(r.aviso_base_local.includes("NÃO prova"));
});

/* ---------- detecções ---------- */
test("sequência crescente e decrescente", async () => {
  assert.ok(codigos(await analisar("xabcd9!Qz")).has("sequencia"));
  assert.ok(codigos(await analisar("x9876!Qz9")).has("sequencia"));
});

test("teclado fileira e coluna", async () => {
  assert.ok(codigos(await analisar("poiuyt9!Q")).has("teclado"));
  assert.ok(codigos(await analisar("9qazxsw2!")).has("teclado"));
});

test("repetição e padrão repetido", async () => {
  assert.ok(codigos(await analisar("Xk999#mQ2$v")).has("repeticao"));
  const r = await analisar("abcabcabcabc");
  assert.ok(codigos(r).has("padrao_repetido"));
  assert.ok(r.pontuacao <= 30);
  assert.ok((await analisar("aaaaaaaaaaaa")).pontuacao <= 15);
});

test("data completa, colada e ano", async () => {
  assert.ok(codigos(await analisar("Xk15081990!Q")).has("data"));
  assert.ok(codigos(await analisar("Xk15/08/1990!Q")).has("data"));
  assert.ok(codigos(await analisar("Xk1990!Qz9w")).has("data"));
});

test("palavra e substituição leet", async () => {
  const r = await analisar("S3nh@123");
  assert.ok(codigos(r).has("palavra_dicionario"));
  assert.ok(codigos(r).has("substituicao_previsivel"));
  assert.ok(r.pontuacao < 40);
});

test("exclamação no fim não é leet", async () => {
  const r = await analisar("Flamengo2024!");
  assert.ok(!codigos(r).has("substituicao_previsivel"));
  assert.ok(codigos(r).has("palavra_dicionario"));
  assert.ok(codigos(r).has("data"));
  assert.ok(r.pontuacao <= 35);
});

test("estrutura previsível palavra+número+símbolo", async () => {
  const r = await analisar("Senha123!");
  assert.ok(codigos(r).has("estrutura_previsivel"));
  assert.ok(["Muito fraca", "Fraca"].includes(r.classificacao));
});

test("só dígitos e curta", async () => {
  assert.ok(codigos(await analisar("84736291")).has("so_digitos"));
  assert.ok(codigos(await analisar("Xk9#mQ")).has("muito_curta"));
  assert.ok((await analisar("123456")).pontuacao <= 10);
});

test("frase-senha: entropia por palavra, não por caractere", async () => {
  const r = await analisar("cavalo-bateria-grampeador-janela");
  assert.ok(codigos(r).has("frase_senha"));
  assert.ok(Math.abs(r.entropia_efetiva_bits - 44) <= 1);
  assert.ok(r.entropia_bruta_bits > 150);
});

test("frase com palavras do topo vale menos", async () => {
  const comum = await analisar("amor-familia-deus-jesus");
  const sorteada = await analisar("cavalo-bateria-grampeador-janela");
  assert.ok(comum.entropia_efetiva_bits < sorteada.entropia_efetiva_bits);
  assert.ok(comum.pontuacao < sorteada.pontuacao);
});

/* ---------- nota / entropia / cenários (calibração do README) ---------- */
test("calibração bate com o motor Python", async () => {
  const casos = [
    ["senha123", 2, "Muito fraca"],
    ["Senha123!", 35, "Fraca"],
    ["Flamengo2024!", 35, "Fraca"],
    ["cavalo-bateria-grampeador-janela-42!", 59, "Razoável"],
    ["Xk9#mQ2$vL8pR4&nW7!z", 89, "Excelente"],
  ];
  for (const [senha, nota, classe] of casos) {
    const r = await analisar(senha);
    assert.equal(r.pontuacao, nota, senha);
    assert.equal(r.classificacao, classe, senha);
  }
});

test("senha forte aleatória pontua alto sem achados", async () => {
  const r = await analisar("Xk9#mQ2$vL8pR4&nW7!z");
  assert.ok(r.pontuacao >= 80);
  assert.equal(r.classificacao, "Excelente");
  assert.deepEqual(r.achados, []);
  assert.ok(r.entropia_efetiva_bits > 100);
});

test("ordem de força esperada", async () => {
  const fraca = (await analisar("senha123")).pontuacao;
  const media = (await analisar("cavalo-bateria-grampeador-janela-42!")).pontuacao;
  const forte = (await analisar("Xk9#mQ2$vL8pR4&nW7!z")).pontuacao;
  assert.ok(fraca < media && media < forte);
});

test("cenários ordenados do mais lento ao mais rápido", async () => {
  const r = await analisar("cavalo-bateria-grampeador-janela-42!");
  assert.deepEqual(
    r.cenarios_quebra.map((c) => c.codigo),
    ["online_com_limite", "online_sem_limite", "offline_hash_lento", "offline_hash_rapido"],
  );
  const segundos = r.cenarios_quebra.map((c) => c.segundos_aproximados);
  assert.deepEqual(segundos, [...segundos].sort((a, b) => b - a));
  assert.ok(r.cenarios_quebra.every((c) => c.tempo_texto));
});

test("senha fraca quebra instantâneo no offline rápido", async () => {
  const r = await analisar("Senha123!");
  assert.ok(r.cenarios_quebra.at(-1).tempo_texto.includes("instantâneo"));
});

test("classes e alfabeto", async () => {
  const r = await analisar("Abc123!@#xyz");
  assert.deepEqual(r.classes, {
    minusculas: true,
    maiusculas: true,
    digitos: true,
    simbolos: true,
    espacos: false,
    outros_unicode: false,
  });
  assert.equal(r.comprimento, 12);
});

test("sugestões acionáveis para senha fraca", async () => {
  const texto = (await analisar("joao1990")).sugestoes.join(" ").toLowerCase();
  assert.ok(texto.includes("data") || texto.includes("ano"));
  assert.ok(texto.includes("duas etapas"));
});

test("entrada inválida rejeitada", async () => {
  await assert.rejects(() => analisar(""));
  await assert.rejects(() => analisar("x".repeat(257)));
});

/* ---------- privacidade do laudo e da página ---------- */
test("laudo nunca contém a senha nem fragmentos", async () => {
  const senha = "Flamengo2024!Zz";
  const serializado = JSON.stringify(await analisar(senha));
  assert.ok(!serializado.includes(senha));
  assert.ok(!serializado.includes("Flamengo"));
  assert.ok(!serializado.includes("2024"));
});

test("página web não faz chamada de rede nem guarda nada", () => {
  for (const arquivo of ["web/app.js", "web/analise.js"]) {
    const codigo = readFileSync(join(raiz, arquivo), "utf8");
    assert.ok(!/\bfetch\s*\(/.test(codigo), arquivo);
    assert.ok(!/XMLHttpRequest|sendBeacon|WebSocket/.test(codigo), arquivo);
    assert.ok(!/localStorage|sessionStorage|indexedDB|document\.cookie/.test(codigo), arquivo);
  }
  const html = readFileSync(join(raiz, "web/index.html"), "utf8");
  assert.ok(html.includes("Chaveiro Digital"));
  assert.ok(!html.includes("http://") && !html.includes("https://"));
});

test("vercel.json bloqueia rede da página (connect-src 'none')", () => {
  const config = JSON.parse(readFileSync(join(raiz, "vercel.json"), "utf8"));
  const cabecalhos = Object.fromEntries(
    config.headers[0].headers.map((h) => [h.key, h.value]),
  );
  assert.equal(cabecalhos["Cache-Control"], "no-store");
  assert.equal(cabecalhos["Referrer-Policy"], "no-referrer");
  assert.ok(cabecalhos["Content-Security-Policy"].includes("default-src 'self'"));
  assert.ok(cabecalhos["Content-Security-Policy"].includes("connect-src 'none'"));
});

/* ---------- gerador ---------- */
test("gerador senha respeita comprimento e classes", () => {
  for (let i = 0; i < 20; i++) {
    const g = gerarSenha({ tipo: "senha", comprimento: 20 });
    const s = g.senha_gerada;
    assert.equal(s.length, 20);
    assert.ok(/[a-z]/.test(s) && /[A-Z]/.test(s) && /[0-9]/.test(s));
    assert.ok(/[^a-zA-Z0-9]/.test(s));
    assert.ok(g.entropia_estimada_bits > 100);
  }
});

test("gerador senha sem símbolos e sem dígitos", () => {
  const g = gerarSenha({
    tipo: "senha",
    comprimento: 16,
    com_simbolos: false,
    com_digitos: false,
  });
  assert.ok(/^[a-zA-Z]+$/.test(g.senha_gerada));
});

test("gerador frase tem palavras e entropia da lista", async () => {
  const g = gerarSenha({ tipo: "frase", palavras: 5 });
  assert.equal(g.senha_gerada.split("-").length, 6);
  assert.ok(g.entropia_estimada_bits > 38 && g.entropia_estimada_bits < 46);
  assert.ok((await analisar(g.senha_gerada)).pontuacao >= 55);
});

test("gerador não repete a mesma senha", () => {
  const geradas = new Set(
    Array.from({ length: 30 }, () => gerarSenha({ tipo: "senha", comprimento: 20 }).senha_gerada),
  );
  assert.equal(geradas.size, 30);
});

test("gerador rejeita parâmetros fora da faixa", () => {
  for (const kwargs of [
    { tipo: "senha", comprimento: 4 },
    { tipo: "senha", comprimento: 100 },
    { tipo: "frase", palavras: 2 },
    { tipo: "frase", palavras: 20 },
    { tipo: "outro" },
    { tipo: "frase", separador: "|" },
  ]) {
    assert.throws(() => gerarSenha(kwargs));
  }
});
