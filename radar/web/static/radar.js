// Botão de tema (automático, claro, escuro). O site funciona sem JavaScript.
(function () {
  var botao = document.querySelector("[data-tema]");
  if (!botao) return;
  var modos = ["auto", "light", "dark"];
  var rotulos = (botao.dataset.rotulos || "Auto|Light|Dark").split("|");
  function atual() {
    try { return localStorage.getItem("radar-tema") || "auto"; } catch (e) { return "auto"; }
  }
  function aplicar(m) {
    if (m === "auto") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = m;
    botao.textContent = rotulos[modos.indexOf(m)];
  }
  botao.hidden = false;
  aplicar(atual());
  botao.addEventListener("click", function () {
    var m = modos[(modos.indexOf(atual()) + 1) % modos.length];
    try { if (m === "auto") localStorage.removeItem("radar-tema"); else localStorage.setItem("radar-tema", m); } catch (e) {}
    aplicar(m);
  });
})();

// "Atualizar agora": pedido global, o mesmo para todos. Sem JavaScript o botão não aparece (a data dos dados, sim).
(function () {
  var caixa = document.querySelector("[data-atualizar]");
  if (!caixa) return;
  var botao = caixa.querySelector("button");
  var aviso = caixa.querySelector("[data-aviso]");
  var t = caixa.dataset;
  function hora(iso) {
    var d = new Date(iso);
    return isNaN(d) ? "" : d.toLocaleTimeString(document.documentElement.lang, { hour: "2-digit", minute: "2-digit" });
  }
  function dizer(msg) { aviso.textContent = msg; }
  function acompanhar() {
    fetch("/api/v1/estado", { credentials: "omit", cache: "no-store" }).then(function (r) { return r.json(); })
      .then(function (d) {
        var a = d.atualizar || {};
        if (a.coletando || a.na_fila) { dizer(t.coletando); setTimeout(acompanhar, 15000); return; }
        dizer(t.pronto);
        var link = document.createElement("a");
        link.href = location.pathname + location.search;
        link.textContent = " " + t.recarregar;
        aviso.appendChild(link);
      }).catch(function () { dizer(t.erro); });
  }
  botao.addEventListener("click", function () {
    botao.disabled = true;
    fetch("/api/v1/refresh", { method: "POST", credentials: "omit", headers: { "X-Radar-Atualizar": "1" } })
      .then(function (r) { return r.json().then(function (d) { return [r.status, d]; }); })
      .then(function (x) {
        var d = x[1];
        if (x[0] === 202) { dizer(d.resultado === "pedido_aceito" ? t.aceito : t.coletando); setTimeout(acompanhar, 15000); }
        else if (x[0] === 429) { dizer(t.aguarde.replace("{hora}", hora(d.proximo_possivel))); botao.disabled = false; }
        else { dizer(t.erro); botao.disabled = false; }
      }).catch(function () { dizer(t.erro); botao.disabled = false; });
  });
  botao.hidden = false;
})();

// O menu é um <details> e funciona sem JavaScript. Aqui só o acabamento: Esc ou clique fora o fecham.
(function () {
  var menu = document.querySelector("details.menu");
  if (!menu) return;
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && menu.open) { menu.open = false; menu.querySelector("summary").focus(); }
  });
  document.addEventListener("click", function (e) {
    if (menu.open && !menu.contains(e.target)) menu.open = false;
  });
})();

// Navegador sem ::details-content (Chrome < 131, Firefox < 143, Safari < 18.4): o CSS não consegue manter os filtros
// abertos na lateral do desktop, então o painel começa aberto ali. Sem JavaScript, continua recolhível.
(function () {
  if (!window.CSS || CSS.supports("selector(::details-content)")) return;
  if (!window.matchMedia("(min-width: 861px)").matches) return;
  document.querySelectorAll("details.painel-filtros").forEach(function (d) { d.open = true; });
})();
