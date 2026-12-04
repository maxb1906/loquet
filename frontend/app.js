/* Loquet — interface graphique. */
(function () {
  "use strict";
  const C = window.Casse, el = C.el, t = C.t;

  function renderCheck(sec) {
    const out = el("div");
    const go = async () => {
      let r;
      try { r = await C.busy(out, C.call("check", { days: 7 })); } catch (_) { return; }
      C.reportView(out, r);
    };
    sec.append(el("div", { class: "cx-panel" }, el("h2", null, t("loquet.report.check")),
      el("div", { class: "cx-row" }, el("button", { class: "cx-btn pri", onclick: go }, t("app.run")))), out);
    go();
  }

  function build() {
    C.tabs(document.getElementById("tabs"), document.getElementById("main"), [{ id: "check", label: t("loquet.report.check"), render: renderCheck }]);
  }
  C.init({ letter: "L", onLang: build }).then(build).catch((e) => document.body.append(C.errorBox(e)));
})();
