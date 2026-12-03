// Aplica o tema salvo antes de desenhar a página (fica só neste navegador; nada vai ao servidor).
(function () {
  try {
    var t = localStorage.getItem("radar-tema");
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  } catch (e) { /* sem armazenamento: segue o sistema */ }
})();
