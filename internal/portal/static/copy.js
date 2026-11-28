// Copy-to-clipboard buttons.
//
// A button opts in with data-copy="<id of the input to copy>". A delegated
// listener rather than an inline onclick, so the portal's
// Content-Security-Policy can forbid inline script outright.
document.addEventListener("click", function (ev) {
  var button = ev.target instanceof Element ? ev.target.closest("[data-copy]") : null;
  if (!button) {
    return;
  }
  var field = document.getElementById(button.getAttribute("data-copy"));
  if (!field) {
    return;
  }
  var done = function () {
    button.textContent = "copied";
  };
  var fallback = function () {
    field.focus();
    field.select();
    try {
      if (document.execCommand("copy")) {
        done();
      }
    } catch (e) {
      // Left selected: the user copies it by hand.
    }
  };
  // navigator.clipboard needs a secure context; the dev portal is plain HTTP.
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(field.value).then(done, fallback);
  } else {
    fallback();
  }
});
