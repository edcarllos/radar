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
