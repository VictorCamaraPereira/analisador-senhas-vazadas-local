"use strict";
/* Front leve do Chaveiro Digital. A senha só vai para a API local
   (/api/analisar, mesma origem) e o campo é apagado após analisar
   se a caixinha estiver marcada. Nada é salvo no navegador. */

const $ = (id) => document.getElementById(id);
const campo = $("senha");
let ultimaGerada = "";

function atualizarContador() {
  const n = campo.value.length;
  $("contador").textContent = n === 1 ? "1 caractere" : n + " caracteres";
  $("medidor-barra").style.width = Math.min(n / 20, 1) * 100 + "%";
}
campo.addEventListener("input", atualizarContador);
campo.addEventListener("keydown", (e) => { if (e.key === "Enter") analisar(); });

$("mostrar").addEventListener("click", () => {
  const mostrando = campo.type === "text";
  campo.type = mostrando ? "password" : "text";
  $("mostrar").textContent = mostrando ? "mostrar" : "esconder";
  $("mostrar").setAttribute("aria-pressed", String(!mostrando));
});

function limparTudo() {
  campo.value = "";
  campo.type = "password";
  $("mostrar").textContent = "mostrar";
  atualizarContador();
  $("laudo").hidden = true;
  $("laudo-vazio").hidden = false;
  apagarGerada();
  campo.focus();
}
$("limpar").addEventListener("click", limparTudo);

$("exemplo-fraco").addEventListener("click", () => {
  campo.value = "Senha123!";
  atualizarContador();
  analisar();
});
$("exemplo-forte").addEventListener("click", () => {
  campo.value = "cavalo-bateria-grampeador-janela-42!";
  atualizarContador();
  analisar();
});

function classeCarimbo(pontuacao) {
  if (pontuacao < 40) return "ruim";
  if (pontuacao < 60) return "medio";
  return "bom";
}
function textoCarimbo(r) {
  if (r.na_base_local) return "Conhecida — troque já";
  if (r.pontuacao < 20) return "Não serve";
  if (r.pontuacao < 40) return "Fraca demais";
  if (r.pontuacao < 60) return "Serve, com ressalvas";
  if (r.pontuacao < 80) return "Chave boa";
  return "Chave de cofre";
}

async function analisar() {
  const senha = campo.value;
  if (!senha) { campo.focus(); return; }
  const resp = await fetch("/api/analisar", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ senha }),
  });
  if ($("apagar-apos").checked) { campo.value = ""; atualizarContador(); }
  if (!resp.ok) {
    alert("Não deu para analisar (senha vazia ou longa demais).");
    return;
  }
  mostrarLaudo(await resp.json());
  carregarHistorico();
}
$("analisar").addEventListener("click", analisar);

function mostrarLaudo(r) {
  $("laudo-vazio").hidden = true;
  $("laudo").hidden = false;
  $("nota-numero").textContent = r.pontuacao;
  $("nota-classe").textContent = r.classificacao;
  const carimbo = $("carimbo");
  carimbo.textContent = textoCarimbo(r);
  carimbo.className = "carimbo " + classeCarimbo(r.pontuacao);
  $("m-comprimento").textContent = r.comprimento + " carac.";
  const pt = (n) => String(n).replace(".", ",");
  $("m-entropia").textContent = pt(r.entropia_efetiva_bits) + " bits";
  $("m-bruta").textContent = pt(r.entropia_bruta_bits) + " bits";
  $("m-base").textContent = r.na_base_local ? "ESTÁ na lista" : "não está";
  $("aviso-base").textContent = r.na_base_local
    ? "Esta senha está na base local demonstrativa de senhas comuns."
    : r.aviso_base_local;

  const achados = $("achados");
  achados.innerHTML = "";
  if (!r.achados.length) {
    const li = document.createElement("li");
    li.className = "info";
    li.textContent = "Nenhum padrão previsível detectado pelas regras locais.";
    achados.appendChild(li);
  }
  for (const a of r.achados) {
    const li = document.createElement("li");
    li.className = a.severidade;
    const sev = document.createElement("span");
    sev.className = "sev";
    sev.textContent = a.severidade;
    const titulo = document.createElement("strong");
    titulo.textContent = a.titulo + ". ";
    li.append(sev, titulo, document.createTextNode(a.detalhe));
    achados.appendChild(li);
  }

  const cenarios = $("cenarios");
  cenarios.innerHTML = "";
  for (const c of r.cenarios_quebra) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    td1.textContent = c.rotulo;
    const desc = document.createElement("span");
    desc.className = "desc";
    desc.textContent = c.descricao;
    td1.appendChild(desc);
    const td2 = document.createElement("td");
    td2.textContent = c.tempo_texto;
    tr.append(td1, td2);
    cenarios.appendChild(tr);
  }

  const sugestoes = $("sugestoes");
  sugestoes.innerHTML = "";
  for (const s of r.sugestoes) {
    const li = document.createElement("li");
    li.textContent = s;
    sugestoes.appendChild(li);
  }
}

/* ---------- gerador ---------- */
$("ger-tipo").addEventListener("change", () => {
  const frase = $("ger-tipo").value === "frase";
  $("ger-palavras-rotulo").hidden = !frase;
  $("ger-comprimento-rotulo").hidden = frase;
});
$("gerar").addEventListener("click", async () => {
  const resp = await fetch("/api/gerar", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tipo: $("ger-tipo").value,
      comprimento: Number($("ger-comprimento").value),
      palavras: Number($("ger-palavras").value),
      com_simbolos: $("ger-simbolos").checked,
      com_digitos: $("ger-digitos").checked,
      separador: "-",
    }),
  });
  if (!resp.ok) { alert("Confira os valores do gerador."); return; }
  const r = await resp.json();
  ultimaGerada = r.senha_gerada;
  $("gerada").textContent = r.senha_gerada;
  $("gerada-detalhe").textContent =
    r.detalhe + " · entropia estimada de " + r.entropia_estimada_bits +
    " bits. Guarde num gerenciador de senhas e apague da tela.";
  $("gerada-caixa").hidden = false;
});
function apagarGerada() {
  ultimaGerada = "";
  $("gerada").textContent = "";
  $("gerada-caixa").hidden = true;
}
$("apagar-gerada").addEventListener("click", apagarGerada);
$("copiar").addEventListener("click", async () => {
  if (ultimaGerada) await navigator.clipboard.writeText(ultimaGerada);
  $("copiar").textContent = "copiado!";
  setTimeout(() => { $("copiar").textContent = "copiar"; }, 1600);
});
$("usar-analisar").addEventListener("click", () => {
  if (!ultimaGerada) return;
  campo.value = ultimaGerada;
  atualizarContador();
  analisar();
});

/* ---------- histórico (metadados mascarados) ---------- */
async function carregarHistorico() {
  const resp = await fetch("/api/historico");
  if (!resp.ok) return;
  const { itens } = await resp.json();
  const corpo = $("historico-corpo");
  corpo.innerHTML = "";
  if (!itens.length) {
    corpo.innerHTML = '<tr><td colspan="6" class="ajuda">Nada por aqui ainda.</td></tr>';
    return;
  }
  for (const i of itens) {
    const tr = document.createElement("tr");
    const quando = new Date(i.quando).toLocaleTimeString("pt-BR");
    const celulas = [
      i.mascara + " (" + i.comprimento + ")",
      String(i.pontuacao),
      i.classificacao,
      i.entropia_efetiva_bits + " bits",
      i.na_base_local ? "estava" : "não estava",
      quando,
    ];
    for (const texto of celulas) {
      const td = document.createElement("td");
      td.textContent = texto;
      tr.appendChild(td);
    }
    corpo.appendChild(tr);
  }
}
$("limpar-historico").addEventListener("click", async () => {
  await fetch("/api/historico", { method: "DELETE" });
  carregarHistorico();
});

atualizarContador();
carregarHistorico();

/* Atalho de demonstração: ?exemplo=fraco ou ?exemplo=forte já abre com o
   laudo do exemplo fictício (útil para print/apresentação). */
const exemplo = new URLSearchParams(location.search).get("exemplo");
if (exemplo === "fraco") $("exemplo-fraco").click();
if (exemplo === "forte") $("exemplo-forte").click();
