/* Front-end helpers: CSRF-aware fetch, client-side validation, lab runner. */
(function () {
  "use strict";

  function csrf() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function toast(message, bad) {
    var el = document.getElementById("toast");
    if (!el) return;
    el.textContent = message;
    el.style.background = bad ? "#8f1d1d" : "#101a2b";
    el.hidden = false;
    clearTimeout(el._t);
    el._t = setTimeout(function () { el.hidden = true; }, 4000);
  }

  function api(path, options) {
    options = options || {};
    var headers = options.headers || {};
    headers["Accept"] = "application/json";
    headers["X-CSRF-Token"] = csrf();
    if (options.body && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    return fetch(path, {
      method: options.method || "GET",
      headers: headers,
      body: options.body,
      credentials: "same-origin"
    }).then(function (response) {
      return response.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        return { status: response.status, ok: response.ok, data: data };
      });
    });
  }

  /* Client-side validation is comfort only; the server validates again. */
  document.querySelectorAll("form[novalidate]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      var firstBad = null;
      form.querySelectorAll("input, select, textarea").forEach(function (field) {
        if (field.type === "hidden") return;
        var bad = false;
        if (field.required && !String(field.value).trim()) bad = true;
        if (field.pattern && field.value && !new RegExp("^(?:" + field.pattern + ")$").test(field.value)) bad = true;
        if (field.maxLength > 0 && field.value.length > field.maxLength) bad = true;
        field.style.borderColor = bad ? "#c0392b" : "";
        if (bad && !firstBad) firstBad = field;
      });
      if (firstBad) {
        event.preventDefault();
        toast("Check the highlighted field: " + (firstBad.name || "input"), true);
        firstBad.focus();
      }
    });
  });

  /* Security Lab: fire an attack and append the real result to the log. */
  document.querySelectorAll(".fire").forEach(function (button) {
    button.addEventListener("click", function () {
      var attack = button.getAttribute("data-attack");
      var card = document.getElementById("card-" + attack);
      var out = card.querySelector(".lab-result");
      button.disabled = true;
      button.textContent = "Firing…";
      card.classList.add("fired");
      api("/lab/fire/" + attack, { method: "POST" }).then(function (result) {
        button.disabled = false;
        button.textContent = "Fire attack";
        var data = result.data && result.data.data;
        out.hidden = false;
        if (!data) {
          out.innerHTML = '<span class="no">Unexpected response (' + result.status + ")</span>";
          return;
        }
        var status = data.status || (data.blocked ? "blocked" : "failed");
        var label = status === "blocked" ? "BLOCKED"
          : (status === "not_applicable" ? "NOT TESTABLE ON THIS PLATFORM" : "NOT BLOCKED");
        var cls = status === "blocked" ? "ok" : (status === "not_applicable" ? "na" : "no");
        var html = '<div class="lab-verdict"><span class="badge ' + cls + '">' + label +
          '</span> <span class="muted">' + escapeHtml(data.mechanism || "") + "</span></div>" +
          '<div class="lab-cols">' +
          '<div class="lab-col flaw"><h4>Insecure twin &mdash; what the payload did</h4><pre>' +
          escapeHtml(data.vulnerable || "(no result)") + "</pre></div>" +
          '<div class="lab-col fix"><h4>Hardened application &mdash; the same input</h4><pre>' +
          escapeHtml(data.secure || data.evidence || "(no result)") + "</pre></div></div>";
        if (data.lines && data.lines.length) {
          html += '<details class="lab-detail"><summary>Detail: executed vs never run, bytes, stored name</summary><pre>' +
            escapeHtml(data.lines.join("\n")) + "</pre></details>";
        }
        out.innerHTML = html;
        prependLog(data);
        toast(attack + ": " + (status === "blocked" ? "blocked" : label.toLowerCase()), status !== "blocked");
      }).catch(function () {
        button.disabled = false;
        button.textContent = "Fire attack";
        toast("The request failed", true);
      });
    });
  });

  /* Grade entry: filter the rendered student list without a round trip. */
  var gradeFilter = document.getElementById("grade-filter");
  if (gradeFilter) {
    gradeFilter.addEventListener("input", function () {
      var needle = gradeFilter.value.trim().toLowerCase();
      document.querySelectorAll("#grade-table tbody tr").forEach(function (row) {
        row.hidden = needle !== "" && row.textContent.toLowerCase().indexOf(needle) === -1;
      });
    });
  }

  function escapeHtml(text) {
    return String(text == null ? "" : text)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function prependLog(data) {
    var log = document.getElementById("lab-log");
    if (!log) return;
    var row = document.createElement("div");
    row.className = "log-row " + (data.blocked ? "blocked" : "failed");
    row.innerHTML = "<span class='mono'>" + new Date().toISOString().slice(0, 19).replace("T", " ") +
      "</span><span class='mono'>" + escapeHtml(data.attack) + "</span><span class='badge " +
      (data.blocked ? "blocked" : "denied") + "'>" + (data.blocked ? "BLOCKED" : "NOT BLOCKED") +
      "</span><span class='muted'>" + escapeHtml(data.evidence) + "</span>";
    log.insertBefore(row, log.firstChild);
  }

  /* CSV import posts to the JSON API with the CSRF header. */
  var importForm = document.getElementById("import-form");
  if (importForm) {
    importForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var fileInput = importForm.querySelector('input[type=file]');
      var out = document.getElementById("import-result");
      if (!fileInput.files.length) { toast("Choose a CSV file first", true); return; }
      var body = new FormData();
      body.append("file", fileInput.files[0]);
      out.hidden = false;
      out.textContent = "Importing…";
      api("/api/v1/imports/students", { method: "POST", body: body }).then(function (result) {
        var data = result.data;
        if (!result.ok) {
          out.innerHTML = "<span class='no'>Rejected: " +
            escapeHtml(data && data.error ? data.error.message : result.status) + "</span>";
          return;
        }
        var payload = data.data;
        var html = "<strong>Imported " + payload.imported + " rows.</strong> ";
        if (payload.rejected_total) {
          html += payload.rejected_total + " rejected:";
          html += "<ul>" + payload.rejected.map(function (row) {
            return "<li>row " + row.row + ": " + escapeHtml(row.reason) + "</li>";
          }).join("") + "</ul>";
        }
        out.innerHTML = html;
      });
    });
  }
})();
