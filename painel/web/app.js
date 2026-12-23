// Painel do honeypot. Tudo o que vem do servidor entra na tela como texto:
// h() monta os elementos (no padrao de command-center/public/lib/dom.mjs) e o
// texto sempre passa por document.createTextNode.

const PERIODOS = { "24h": "últimas 24 h", "7d": "últimos 7 dias", "14d": "últimos 14 dias" };
const ESTADOS = {
  conectado: "conectado",
  carregando: "carregando",
  reconectando: "reconectando ao honeypot",
  iniciando: "iniciando",
  "sem coleta": "sem coleta",
};
const POR_PAGINA = 50;
const ESPERA_ATUALIZAR_MS = 1000;
const ESPERA_CARREGANDO_MS = 2000;
const ESPERA_RECONECTAR_MS = 5000;
const LINHAS_TERMINAL = 300;

const $ = (id) => document.getElementById(id);
const tela = {
  estado: $("estado"),
  periodo: $("periodo"),
  filtro: $("filtro"),
  avisos: $("avisos"),
  conteudo: $("conteudo"),
  mapa: $("mapa"),
  legenda: $("legenda"),
  fora: $("fora-do-mapa"),
  dica: $("dica"),
  tempo: $("tempo"),
  tempoEixo: $("tempo-eixo"),
  tempoMarcas: $("tempo-marcas"),
  tempoInfo: $("tempo-info"),
  tempoDica: $("tempo-dica"),
  tempoTabela: $("tempo-tabela"),
  resumo: $("resumo"),
  internos: $("internos"),
  listas: $("listas"),
  sessoes: $("sessoes"),
  total: $("sessoes-total"),
  paginas: $("paginas"),
  detalhe: $("detalhe"),
  detalheIp: $("detalhe-ip"),
  detalheCorpo: $("detalhe-corpo"),
  fechar: $("fechar-detalhe"),
  baseInfo: $("base-info"),
  terminal: $("terminal"),
  terminalInfo: $("terminal-info"),
};

class SemAcesso extends Error {}

const vista = { janela: "24h", pais: null, pagina: 1, ip: null, desconectado: false, semAcesso: false };
let ultimo = null; // ultimo /api/estado recebido
let timerAtualizar = null;
let timerCarregando = null;

// ---- DOM ---------------------------------------------------------------

function h(tag, atributos, ...filhos) {
  const elemento = document.createElement(tag);
  for (const [nome, valor] of Object.entries(atributos || {})) {
    if (valor === null || valor === undefined || valor === false) continue;
    if (nome.startsWith("on")) {
      if (typeof valor === "function") elemento.addEventListener(nome.slice(2), valor);
    } else if (valor === true) {
      elemento.setAttribute(nome, "");
    } else {
      elemento.setAttribute(nome, String(valor));
    }
  }
  anexar(elemento, filhos);
  return elemento;
}

function anexar(pai, filhos) {
  for (const filho of filhos.flat(Infinity)) {
    if (filho === null || filho === undefined || filho === false) continue;
    pai.appendChild(filho instanceof Node ? filho : document.createTextNode(String(filho)));
  }
}

function substituir(elemento, ...filhos) {
  elemento.replaceChildren();
  anexar(elemento, filhos);
}

// ---- formatos ----------------------------------------------------------

const regioes = (() => {
  try {
    return new Intl.DisplayNames(["pt-BR"], { type: "region" });
  } catch {
    return null;
  }
})();
const nomesCache = new Map();
function nomePais(codigo) {
  if (!codigo) return "desconhecido";
  if (!nomesCache.has(codigo)) {
    let nome = codigo;
    try {
      nome = (regioes && regioes.of(codigo)) || codigo;
    } catch {
      nome = codigo;
    }
    nomesCache.set(codigo, nome);
  }
  return nomesCache.get(codigo);
}

const fmtHora = new Intl.DateTimeFormat("pt-BR", {
  timeZone: "America/Sao_Paulo", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
const fmtDia = new Intl.DateTimeFormat("pt-BR", {
  timeZone: "America/Sao_Paulo", day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
const fmtDiaCurto = new Intl.DateTimeFormat("pt-BR", { timeZone: "America/Sao_Paulo", day: "2-digit", month: "2-digit" });
const fmtHoraCurta = new Intl.DateTimeFormat("pt-BR", { timeZone: "America/Sao_Paulo", hour: "2-digit", minute: "2-digit" });
const fmtMes = new Intl.DateTimeFormat("pt-BR", { timeZone: "UTC", month: "long", year: "numeric" });
const fmtNumero = new Intl.NumberFormat("pt-BR");
const fmtSegundos = new Intl.NumberFormat("pt-BR", { minimumFractionDigits: 1, maximumFractionDigits: 1 });

// O Cowrie grava microssegundos; o Date do navegador so garante milissegundos.
const isoCurto = (iso) => String(iso).replace(/(\.\d{3})\d+/, "$1");
function quando(iso, formato = fmtHora) {
  const data = new Date(isoCurto(iso));
  return Number.isNaN(data.getTime()) ? "?" : formato.format(data);
}
const plural = (n, um, varios) => `${fmtNumero.format(n)} ${n === 1 ? um : varios}`;
const cortar = (texto, limite) => (texto.length > limite ? `${texto.slice(0, limite - 1)}…` : texto);
const vazioOu = (texto, rotulo) => (texto === "" ? rotulo : texto);
const clienteCurto = (cliente) => cliente.replace(/^SSH-2\.0-/, "");

function tempo(iso, formato) {
  return h("time", { datetime: isoCurto(iso), title: `${iso} (UTC)` }, quando(iso, formato));
}

function descreverArquivo(arquivo) {
  if (arquivo.tipo === "download") return `baixou ${cortar(arquivo.url || arquivo.caminho, 90)}`;
  if (arquivo.tipo === "upload") return `enviou ${cortar(arquivo.caminho, 90)}`;
  return `criou ${cortar(arquivo.caminho, 90)}`;
}

// ---- servidor ----------------------------------------------------------

async function pedir(caminho) {
  const resposta = await fetch(caminho, { credentials: "same-origin", cache: "no-store" });
  if (resposta.status === 401) throw new SemAcesso();
  if (resposta.status === 404) return null;
  if (!resposta.ok) throw new Error(`HTTP ${resposta.status}`);
  return resposta.json();
}

function tratarErro(erro) {
  if (erro instanceof SemAcesso) vista.semAcesso = true;
  else vista.desconectado = true;
  mostrarEstado(ultimo && ultimo.estado);
}

// ---- topo --------------------------------------------------------------

function mostrarEstado(estado) {
  let chave = estado || "iniciando";
  let texto = ESTADOS[chave] || chave;
  if (vista.semAcesso) {
    chave = "desconectado";
    texto = "acesso vencido: abra o painel pelo atalho";
  } else if (vista.desconectado) {
    chave = "desconectado";
    texto = "painel desconectado";
  }
  tela.estado.dataset.estado = chave;
  substituir(tela.estado, texto);
}

function mostrarFiltro() {
  substituir(tela.filtro, vista.pais
    ? h("button", { type: "button", class: "chip", onclick: () => escolherPais(vista.pais),
      title: "Tirar o filtro" }, `País: ${nomePais(vista.pais)}`, h("span", { "aria-hidden": "true" }, "×"))
    : null);
}

// ---- mapa --------------------------------------------------------------

const svg = tela.mapa.querySelector("svg");
const caminhos = new Map(); // codigo ISO -> path do mapa
if (svg) {
  svg.setAttribute("role", "img"); // a lista de paises e a versao em texto do mapa
  for (const caminho of svg.querySelectorAll("path.pais[data-iso]")) {
    caminhos.set(caminho.getAttribute("data-iso"), caminho);
  }
}

function nivel(n, maximo) {
  if (!n) return 0;
  if (maximo <= 1) return 5;
  return Math.min(5, 1 + Math.floor((4 * Math.log(n)) / Math.log(maximo)));
}

function pintarMapa(mapa) {
  const maximo = Math.max(0, ...Object.values(mapa));
  for (const [iso, caminho] of caminhos) {
    const escolhido = iso === vista.pais;
    caminho.setAttribute("class", `pais n${nivel(mapa[iso] || 0, maximo)}${escolhido ? " escolhido" : ""}`);
    if (escolhido) caminho.parentNode.appendChild(caminho); // contorno por cima dos vizinhos
  }
  desenharLegenda(maximo);
  const fora = Object.entries(mapa)
    .filter(([iso]) => !caminhos.has(iso))
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  substituir(tela.fora, fora.length
    ? ["Fora do mapa: ", fora.map(([iso, n]) => `${nomePais(iso)} (${fmtNumero.format(n)})`).join(", ")]
    : null);
}

function desenharLegenda(maximo) {
  if (!maximo) {
    substituir(tela.legenda, h("span", { class: "faixa-cor n0" }), "sem ataques no período");
    return;
  }
  if (maximo === 1) {
    substituir(tela.legenda, h("span", { class: "faixa-cor n5" }), "1 IP por país");
    return;
  }
  const faixas = [1, 2, 3, 4, 5].map((k) => h("span", { class: `faixa-cor n${k}` }));
  substituir(tela.legenda, "1 IP", h("span", { class: "faixas" }, faixas), plural(maximo, "IP", "IPs"));
}

function mostrarDica(evento) {
  const caminho = evento.target.closest && evento.target.closest("path.pais[data-iso]");
  if (!caminho || !ultimo) {
    tela.dica.hidden = true;
    return;
  }
  const iso = caminho.getAttribute("data-iso");
  const n = ultimo.mapa[iso] || 0;
  substituir(tela.dica, h("strong", null, n ? plural(n, "IP", "IPs") : "sem ataques"), h("span", null, nomePais(iso)));
  tela.dica.hidden = false;
  const area = tela.dica.offsetParent.getBoundingClientRect();
  let x = evento.clientX - area.left + 14;
  let y = evento.clientY - area.top + 14;
  if (x + tela.dica.offsetWidth > area.width) x -= tela.dica.offsetWidth + 28;
  if (y + tela.dica.offsetHeight > area.height) y -= tela.dica.offsetHeight + 28;
  tela.dica.style.setProperty("--x", `${Math.max(0, x)}px`);
  tela.dica.style.setProperty("--y", `${Math.max(0, y)}px`);
}

if (svg) {
  svg.addEventListener("pointermove", mostrarDica);
  svg.addEventListener("pointerleave", () => { tela.dica.hidden = true; });
  svg.addEventListener("click", (evento) => {
    const caminho = evento.target.closest && evento.target.closest("path.pais[data-iso]");
    if (caminho) escolherPais(caminho.getAttribute("data-iso"));
  });
}

function escolherPais(iso) {
  vista.pais = vista.pais === iso ? null : iso;
  vista.pagina = 1;
  mostrarFiltro();
  if (ultimo) { // o destaque muda na hora; resumo, rankings e sessoes chegam com o atualizar
    pintarMapa(ultimo.mapa);
    desenharListas(ultimo);
  }
  atualizar();
}

// ---- linha do tempo ----------------------------------------------------

let indiceTempo = null; // barra com a dica aberta

function tetoEixo(maximo) { // proximo 1, 2 ou 5 vezes potencia de dez, sempre par para ter meio inteiro
  if (maximo <= 2) return 2;
  const base = 10 ** Math.floor(Math.log10(maximo));
  const teto = [1, 2, 4, 6, 8, 10].map((k) => k * base).find((v) => v >= maximo);
  return teto % 2 ? teto + 1 : teto;
}

function faixaHoras(inicio, horas) {
  const de = new Date(isoCurto(inicio));
  const ate = new Date(de.getTime() + horas * 3600000);
  return `${fmtDiaCurto.format(de)}, ${fmtHoraCurta.format(de)} a ${fmtHoraCurta.format(ate)}`;
}

function desenharTempo(linha) {
  const { horas, itens } = linha;
  const maximo = Math.max(0, ...itens.map((b) => b.sessoes));
  const teto = tetoEixo(maximo);
  const pico = itens.find((b) => b.sessoes === maximo);
  substituir(tela.tempoInfo, `sessões ${horas === 1 ? "por hora" : `a cada ${horas} horas`}`
    + (maximo ? ` · pico de ${fmtNumero.format(maximo)} em ${faixaHoras(pico.inicio, horas)}` : ""));
  tela.tempo.setAttribute("aria-label", maximo
    ? `Sessões ao longo do tempo. Pico de ${fmtNumero.format(maximo)} em ${faixaHoras(pico.inicio, horas)}. Use as setas para percorrer as barras.`
    : "Nenhuma sessão no período.");
  substituir(tela.tempoEixo, [teto, teto / 2, 0].map((n) => h("span", null, fmtNumero.format(n))));
  substituir(tela.tempo, itens.map((b) => {
    const barra = h("span", { class: b.sessoes ? "tempo-barra" : "tempo-barra zero" });
    barra.style.setProperty("--p", String(b.sessoes / teto));
    return h("span", { class: "tempo-coluna" }, barra);
  }));
  const marcas = itens.map((b, i) => ({ i, data: new Date(isoCurto(b.inicio)) })).filter(({ i, data }) => {
    const hora = Number(fmtHoraCurta.format(data).slice(0, 2));
    if (horas === 1) return hora % 6 === 0;
    return hora === 0 && (horas === 3 || Math.round((itens.length - i) / 4) % 2 === 0);
  });
  substituir(tela.tempoMarcas, marcas.map(({ i, data }) => {
    const marca = h("span", null, horas === 1 ? fmtHoraCurta.format(data) : fmtDiaCurto.format(data));
    marca.style.setProperty("--x", String(i / itens.length));
    return marca;
  }));
  substituir(tela.tempoTabela, h("table", null,
    h("thead", null, h("tr", null, ["Período", "Sessões", "IPs", "Logins aceitos"].map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", null, [...itens].reverse().map((b) => h("tr", null, h("td", null, faixaHoras(b.inicio, horas)),
      [b.sessoes, b.ips, b.logins_ok].map((n) => h("td", null, fmtNumero.format(n))))))));
  if (indiceTempo !== null) mostrarTempo(indiceTempo); // a dica aberta acompanha a atualizacao
}

function mostrarTempo(i) {
  const itens = ultimo ? ultimo.linha_do_tempo.itens : [];
  indiceTempo = i === null || !itens.length ? null : Math.min(Math.max(i, 0), itens.length - 1);
  for (const [k, coluna] of [...tela.tempo.children].entries()) coluna.classList.toggle("ativa", k === indiceTempo);
  tela.tempoDica.hidden = indiceTempo === null;
  if (indiceTempo === null) return;
  const b = itens[indiceTempo];
  const parcial = indiceTempo === itens.length - 1 ? " (em andamento)" : "";
  substituir(tela.tempoDica, h("strong", null, plural(b.sessoes, "sessão", "sessões")),
    h("span", null, `${plural(b.ips, "IP", "IPs")} · ${plural(b.logins_ok, "login aceito", "logins aceitos")}`),
    h("span", null, faixaHoras(b.inicio, ultimo.linha_do_tempo.horas) + parcial));
  const area = tela.tempoDica.offsetParent.getBoundingClientRect();
  const alvo = tela.tempo.children[indiceTempo].getBoundingClientRect();
  let x = alvo.right - area.left + 8;
  if (x + tela.tempoDica.offsetWidth > area.width) x = alvo.left - area.left - tela.tempoDica.offsetWidth - 8;
  tela.tempoDica.style.setProperty("--x", `${Math.max(0, x)}px`);
  tela.tempoDica.style.setProperty("--y", `${alvo.top - area.top}px`);
}

tela.tempo.addEventListener("pointermove", (evento) => {
  const area = tela.tempo.getBoundingClientRect();
  mostrarTempo(Math.floor(((evento.clientX - area.left) / area.width) * tela.tempo.childElementCount));
});
tela.tempo.addEventListener("pointerleave", () => mostrarTempo(null));
tela.tempo.addEventListener("blur", () => mostrarTempo(null));
tela.tempo.addEventListener("focus", () => {
  if (tela.tempo.matches(":focus-visible")) mostrarTempo(tela.tempo.childElementCount - 1);
});
tela.tempo.addEventListener("keydown", (evento) => {
  const passo = { ArrowLeft: -1, ArrowRight: 1 }[evento.key];
  if (!passo) return;
  evento.preventDefault();
  mostrarTempo((indiceTempo === null ? tela.tempo.childElementCount : indiceTempo) + passo);
});

// ---- lateral -----------------------------------------------------------

function desenharResumo(resumo) {
  const numeros = [
    ["IPs", resumo.ips], ["Sessões", resumo.sessoes], ["Logins aceitos", resumo.logins_ok], ["Arquivos", resumo.arquivos],
  ];
  substituir(tela.resumo, numeros.map(([rotulo, n]) =>
    h("div", { class: "numero" }, h("dt", null, rotulo), h("dd", null, fmtNumero.format(n)))));
  substituir(tela.internos, resumo.internos_excluidos
    ? `${plural(resumo.internos_excluidos, "IP interno", "IPs internos")} fora das contagens`
    : null);
}

function lista(titulo, unidade, itens, rolavel = false) {
  const maximo = Math.max(1, ...itens.map((item) => item.n));
  const linhas = itens.map((item) => {
    const barra = h("span", { class: "barra", "aria-hidden": "true" });
    barra.style.setProperty("--p", String(item.n / maximo));
    const conteudo = [
      h("span", { class: item.mono ? "rotulo mono" : "rotulo", title: item.rotulo }, item.rotulo),
      h("span", { class: "valor" }, fmtNumero.format(item.n)),
      barra,
    ];
    if (!item.pais) return h("li", null, h("div", { class: "linha" }, conteudo));
    const escolhido = item.pais === vista.pais;
    return h("li", { class: escolhido ? "escolhido" : null },
      h("button", { type: "button", class: "linha", "aria-pressed": String(escolhido),
        onclick: () => escolherPais(item.pais) }, conteudo));
  });
  return h("section", { class: "lista" },
    h("h3", null, titulo, h("small", null, unidade)),
    linhas.length ? h("ol", { class: rolavel ? "rolavel" : null }, linhas) : h("p", { class: "vazio" }, "nada no período"));
}

function desenharListas(dados) {
  const paises = Object.entries(dados.mapa).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const r = dados.rankings;
  substituir(tela.listas,
    lista("Países", "IPs", paises.map(([iso, n]) => ({ rotulo: nomePais(iso), n, pais: iso })), true),
    lista("Técnicas MITRE", "sessões", dados.tecnicas.map((t) => ({ rotulo: `${t.id} ${t.nome}`, n: t.sessoes }))),
    lista("Provedores", "IPs", r.provedores.map(([rotulo, n]) => ({ rotulo, n }))),
    lista("Usuários tentados", "tentativas", r.usuarios.map(([k, n]) => ({ rotulo: vazioOu(k, "(vazio)"), n }))),
    lista("Senhas tentadas", "tentativas", r.senhas.map(([k, n]) => ({ rotulo: vazioOu(k, "(vazia)"), n }))),
    lista("Comandos", "vezes", r.comandos.map(([rotulo, n]) => ({ rotulo, n, mono: true }))));
}

// ---- sessoes -----------------------------------------------------------

async function carregarSessoes() {
  const parametros = new URLSearchParams({ janela: vista.janela, pagina: String(vista.pagina) });
  if (vista.pais) parametros.set("pais", vista.pais);
  const dados = await pedir(`/api/sessoes?${parametros}`);
  if (!dados) return;
  if (!dados.itens.length && vista.pagina > 1) {
    vista.pagina = 1;
    await carregarSessoes();
    return;
  }
  desenharSessoes(dados);
}

function etiquetasMitre(tecnicas) {
  return tecnicas.length
    ? h("span", { class: "mitre" }, tecnicas.map((t) => h("span", { class: "etiqueta-mitre", title: `MITRE ATT&CK ${t.id}: ${t.nome}` },
      h("b", { class: "mono" }, t.id), ` ${t.nome}`)))
    : null;
}

function linhaSessao(s) {
  const login = s.login
    ? `${vazioOu(s.login.usuario, "(vazio)")} / ${vazioOu(s.login.senha, "(vazia)")}${s.login.ok ? "" : " (recusado)"}`
    : "sem login";
  let duracao = null;
  if (s.duracao_s !== null) duracao = `${fmtSegundos.format(s.duracao_s)} s`;
  else if (!s.fim) duracao = "aberta";
  const detalhes = [
    plural(s.n_comandos, "comando", "comandos")
      + (s.roteiro_sessoes > 1 ? ` (mesmo roteiro de ${s.roteiro_sessoes} sessões)` : ""),
    s.arquivos.length
      ? descreverArquivo(s.arquivos[0]) + (s.arquivos.length > 1 ? ` +${s.arquivos.length - 1}` : "")
      : null,
    s.tentativas > 1 ? plural(s.tentativas, "tentativa de login", "tentativas de login") : null,
    duracao,
  ].filter(Boolean);
  return h("li", { class: s.interno ? "sessao interno" : "sessao" },
    h("button", { type: "button", class: "sessao-botao", onclick: () => abrirDetalhe(s.ip) },
      h("span", { class: "linha1" },
        h("span", { class: "hora mono" }, tempo(s.inicio)),
        h("span", { class: "ip mono" }, s.ip),
        h("span", { class: "pais" }, s.pais ? nomePais(s.pais) : "—"),
        h("span", { class: "provedor", title: s.provedor || null }, s.provedor || "—"),
        h("span", { class: "cliente mono", title: s.cliente || null }, s.cliente ? clienteCurto(s.cliente) : "—"),
        h("span", { class: s.login && !s.login.ok ? "login recusado mono" : "login mono", title: login }, login),
        s.interno ? h("span", { class: "etiqueta" }, "interno") : null),
      h("span", { class: "linha2" }, detalhes.join(" · ")),
      etiquetasMitre(s.tecnicas)));
}

function desenharSessoes(dados) {
  const paginas = Math.max(1, Math.ceil(dados.total / POR_PAGINA));
  substituir(tela.total, plural(dados.total, "sessão", "sessões") + (vista.pais ? ` de ${nomePais(vista.pais)}` : ""));
  substituir(tela.sessoes, dados.itens.length
    ? dados.itens.map(linhaSessao)
    : h("li", { class: "vazio" }, "Nenhuma sessão no período."));
  substituir(tela.paginas, paginas > 1
    ? [
      h("button", { type: "button", disabled: vista.pagina <= 1, onclick: () => irPagina(vista.pagina - 1) }, "‹ anterior"),
      h("span", null, `página ${vista.pagina} de ${paginas}`),
      h("button", { type: "button", disabled: vista.pagina >= paginas, onclick: () => irPagina(vista.pagina + 1) }, "próxima ›"),
    ]
    : null);
}

function irPagina(pagina) {
  vista.pagina = pagina;
  carregarSessoes().then(() => tela.sessoes.scrollIntoView({ block: "nearest" })).catch(tratarErro);
}

// ---- detalhe por IP ----------------------------------------------------

function blocoSessao(s, roteiros) {
  let duracao = "";
  if (s.duracao_s !== null) duracao = ` · ${fmtSegundos.format(s.duracao_s)} s`;
  else if (!s.fim) duracao = " · aberta";
  const guardados = s.comandos_de_exemplo ? roteiros[s.roteiro] || [] : s.comandos;
  const comandos = s.n_comandos
    ? [
      s.comandos_de_exemplo
        ? h("p", { class: "nota" }, `Comandos de uma sessão exemplo do mesmo roteiro (${s.roteiro_sessoes} sessões): `
          + "os desta sessão não foram guardados, para poupar memória.")
        : null,
      !s.comandos_de_exemplo && guardados.length < s.n_comandos
        ? h("p", { class: "nota" }, `Mostrando ${guardados.length} de ${s.n_comandos} comandos.`)
        : null,
      h("pre", { class: "comandos" }, guardados.join("\n")),
    ]
    : h("p", { class: "vazio" }, "Nenhum comando.");
  return h("section", { class: "bloco" },
    h("h3", null, tempo(s.inicio, fmtDia), duracao, s.cliente ? ` · ${s.cliente}` : ""),
    etiquetasMitre(s.tecnicas),
    s.logins.length
      ? h("ul", { class: "logins" }, s.logins.map((l) => h("li", { class: l.ok ? "aceito" : "recusado" },
        tempo(l.ts), " ", h("span", { class: "mono" }, `${vazioOu(l.usuario, "(vazio)")} / ${vazioOu(l.senha, "(vazia)")}`),
        l.ok ? " · aceito" : " · recusado")))
      : h("p", { class: "vazio" }, "Sem tentativa de login."),
    s.tentativas > s.logins.length
      ? h("p", { class: "nota" }, `Mostrando ${s.logins.length} de ${s.tentativas} tentativas de login.`)
      : null,
    comandos,
    s.arquivos.length
      ? h("ul", { class: "arquivos" }, s.arquivos.map((a) => h("li", null, descreverArquivo(a),
        a.sha256 ? h("span", { class: "hash mono", title: a.sha256 }, ` · sha256 ${a.sha256.slice(0, 16)}…`) : null)))
      : null);
}

function corpoDetalhe(d) {
  return [
    h("p", { class: "detalhe-origem" }, d.pais ? `${nomePais(d.pais)} (${d.pais})` : "país desconhecido", " · ",
      d.provedor || "provedor desconhecido", d.interno ? h("span", { class: "etiqueta" }, "interno") : null),
    h("p", { class: "detalhe-periodo" }, "Primeira vez ", tempo(d.primeiro, fmtDia), " · última ",
      tempo(d.ultimo, fmtDia), ` · ${plural(d.total_sessoes, "sessão", "sessões")}`),
    d.sessoes.length < d.total_sessoes
      ? h("p", { class: "nota" }, `Mostrando as ${d.sessoes.length} sessões mais recentes.`)
      : null,
    d.sessoes.map((s) => blocoSessao(s, d.roteiros)),
  ];
}

let detalheMostrado = null; // JSON do detalhe na tela: sem mudanca, a atualizacao nao redesenha

async function abrirDetalhe(ip, manterRolagem = false) {
  vista.ip = ip;
  let dados = null;
  try {
    dados = await pedir(`/api/ip?ip=${encodeURIComponent(ip)}`);
  } catch (erro) {
    tratarErro(erro);
    return;
  }
  if (vista.ip !== ip) return; // outro clique chegou antes
  const texto = JSON.stringify(dados);
  if (manterRolagem && texto === detalheMostrado) return; // mantem a selecao de texto e a rolagem
  detalheMostrado = texto;
  const rolagem = tela.detalheCorpo.scrollTop;
  tela.detalhe.hidden = false;
  substituir(tela.detalheIp, ip);
  substituir(tela.detalheCorpo, dados ? corpoDetalhe(dados) : h("p", { class: "vazio" }, "Sem dados deste IP no painel."));
  if (manterRolagem) tela.detalheCorpo.scrollTop = rolagem;
  else tela.fechar.focus();
}

function fecharDetalhe() {
  vista.ip = null;
  detalheMostrado = null;
  tela.detalhe.hidden = true;
}

tela.fechar.addEventListener("click", fecharDetalhe);
document.addEventListener("keydown", (evento) => {
  if (evento.key === "Escape" && !tela.detalhe.hidden) fecharDetalhe();
});

// ---- atualizacao -------------------------------------------------------

function desenharEstado(d) {
  ultimo = d;
  mostrarEstado(d.estado);
  tela.conteudo.classList.toggle("carregando", d.carregando);
  substituir(tela.periodo, PERIODOS[d.janela] + (d.pais ? ` · ${nomePais(d.pais)}` : "")
    + (d.carregando ? " · carregando o histórico…" : ""));
  substituir(tela.avisos, d.avisos.map((aviso) => h("li", null, aviso)));
  pintarMapa(d.mapa);
  desenharTempo(d.linha_do_tempo);
  desenharResumo(d.resumo);
  desenharListas(d);
  substituir(tela.baseInfo, d.base.disponivel
    ? `bases DB-IP de ${fmtMes.format(new Date(`${d.base.mes}T00:00:00Z`))}`
    : "sem bases DB-IP");
  clearTimeout(timerCarregando);
  timerCarregando = d.carregando ? setTimeout(atualizar, ESPERA_CARREGANDO_MS) : null;
}

async function atualizar() {
  timerAtualizar = null;
  const { janela, pais } = vista;
  try {
    const parametros = new URLSearchParams({ janela });
    if (pais) parametros.set("pais", pais);
    const dados = await pedir(`/api/estado?${parametros}`);
    if (!dados || janela !== vista.janela || pais !== vista.pais) return; // resposta de um pedido anterior
    vista.desconectado = false;
    desenharEstado(dados);
    await carregarSessoes();
    if (vista.ip) await abrirDetalhe(vista.ip, true);
  } catch (erro) {
    tratarErro(erro);
  }
}

function agendar() {
  if (timerAtualizar === null) timerAtualizar = setTimeout(atualizar, ESPERA_ATUALIZAR_MS);
}

for (const botao of document.querySelectorAll("[data-janela]")) {
  botao.addEventListener("click", () => {
    vista.janela = botao.dataset.janela;
    vista.pagina = 1;
    for (const outro of document.querySelectorAll("[data-janela]")) {
      outro.setAttribute("aria-pressed", String(outro === botao));
    }
    tela.conteudo.classList.add("carregando"); // mantem o quadro anterior, esmaecido
    atualizar();
  });
}

// ---- terminal ao vivo ---------------------------------------------------
// As linhas chegam com numero de sequencia; pedimos so as que faltam.

const term = { ultimo: 0, pedindo: false, denovo: false };
const cursor = h("li", { class: "cursor", "aria-hidden": "true" }, "█");

function linhaTerminal(l) {
  const classe = `t-${l.tipo.toLowerCase().replace(" ", "-")}${l.interno ? " interno" : ""}`;
  return h("li", { class: classe },
    h("span", { class: "t-hora" }, tempo(l.quando)),
    h("span", { class: "t-tipo" }, l.tipo),
    h("button", { type: "button", class: "t-ip", title: "Ver o histórico deste IP",
      onclick: () => abrirDetalhe(l.ip) }, l.ip),
    h("span", { class: "t-texto", title: l.texto.length > 80 ? l.texto : null },
      l.texto, l.interno ? "  (seu PC)" : ""));
}

function desenharTerminal(dados) {
  const caixa = tela.terminal;
  const colado = caixa.scrollHeight - caixa.scrollTop - caixa.clientHeight < 40;
  cursor.remove();
  anexar(caixa, dados.linhas.map(linhaTerminal));
  while (caixa.childElementCount > LINHAS_TERMINAL) caixa.firstElementChild.remove();
  caixa.appendChild(cursor);
  term.ultimo = dados.ultimo;
  substituir(tela.terminalInfo, caixa.childElementCount > 1
    ? `${plural(caixa.childElementCount - 1, "linha", "linhas")} · horário de Brasília`
    : "aguardando eventos…");
  if (colado) caixa.scrollTop = caixa.scrollHeight;
}

async function atualizarTerminal() {
  if (term.pedindo) {
    term.denovo = true;
    return;
  }
  term.pedindo = true;
  try {
    const dados = await pedir(`/api/terminal?desde=${term.ultimo}`);
    if (dados && dados.ultimo < term.ultimo) { // o painel reiniciou: comeca do zero
      tela.terminal.replaceChildren();
      term.ultimo = 0;
      term.denovo = true;
    } else if (dados) {
      desenharTerminal(dados);
    }
  } catch (erro) {
    tratarErro(erro);
  } finally {
    term.pedindo = false;
    if (term.denovo) {
      term.denovo = false;
      atualizarTerminal();
    }
  }
}

function conectarEventos() {
  const fonte = new EventSource("/api/eventos");
  fonte.addEventListener("versao", () => {
    if (vista.desconectado) {
      vista.desconectado = false;
      mostrarEstado(ultimo && ultimo.estado);
    }
    agendar();
    atualizarTerminal();
  });
  fonte.addEventListener("error", () => {
    vista.desconectado = true;
    mostrarEstado(ultimo && ultimo.estado);
    if (fonte.readyState === EventSource.CLOSED) {
      setTimeout(conectarEventos, ESPERA_RECONECTAR_MS); // o servidor recusou ou caiu de vez
    }
  });
}

mostrarFiltro();
atualizar();
atualizarTerminal();
conectarEventos();
