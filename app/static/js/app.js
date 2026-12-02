(function () {
  "use strict";
  var body = document.body;
  var menuBtn = document.getElementById("menu-btn");

  function setNav(open) {
    body.classList.toggle("nav-open", open);
    if (menuBtn) menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      setNav(!body.classList.contains("nav-open"));
    });
  }

  document.addEventListener("click", function (e) {
    if (e.target.closest("[data-nav-close]")) setNav(false);
    var close = e.target.closest("[data-dismiss]");
    if (close && close.parentNode) close.parentNode.remove();
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") setNav(false);
  });
})();
