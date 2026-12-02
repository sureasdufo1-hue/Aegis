/* Global Bottom Firewall Terminal Drawer (All Tabs) - Zero innerHTML */
(function () {
  "use strict";

  var PROMPT = "aegis-fw@prod-highpass-01:~#";
  var AUTOCOMPLETE = [
    "iptables -A INPUT -s ",
    "iptables -D INPUT -s ",
    "iptables -L -n -v",
    "nft list table inet aegis_edl",
    "ban ",
    "unban ",
    "audit",
    "status",
    "help",
    "clear"
  ];

  var historyList = [];
  var historyIdx = -1;
  var busy = false;
  var isOpen = false;
  var initialized = false;

  var fabBtn, fabBadge, drawer, outputEl, inputEl, runBtn, expandBtn, closeBtn;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function appendLine(text, kind) {
    if (!outputEl || !text) return;
    var div = el("div", "fw-line " + (kind || "is-stdout"), text);
    outputEl.appendChild(div);
    outputEl.scrollTop = outputEl.scrollHeight;
  }

  function updateBadge(permCount, ttlCount) {
    if (!fabBadge) return;
    fabBadge.textContent = "영구 " + (permCount || 0) + " · 임시 " + (ttlCount || 0);
  }

  function refreshState(silent) {
    return fetch("/api/console/firewall-cli/state", { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data) return;
        updateBadge(data.permanent_count, data.ttl_count);
        if (!silent && outputEl && outputEl.childElementCount === 0) {
          appendLine(
            "Aegis SOC Restricted Firewall Terminal (" + data.target_host + " / " + data.table_name + ")",
            "is-info"
          );
          appendLine(
            "수동 정책: 영구 " + data.permanent_count + "건 · 임시(TTL) " + data.ttl_count +
            "건 | OS 셸 미사용(화이트리스트 파서 + Self-DoS 가드 활성). 'help' 또는 'iptables -L -n -v'를 입력하세요.",
            "is-info"
          );
        }
      })
      .catch(function () {});
  }

  function runCommand(rawCmd) {
    var cmd = (rawCmd || "").trim();
    if (!cmd || busy) return;

    if (cmd.toLowerCase() === "clear") {
      while (outputEl.firstChild) outputEl.removeChild(outputEl.firstChild);
      inputEl.value = "";
      return;
    }

    historyList.push(cmd);
    if (historyList.length > 50) historyList.shift();
    historyIdx = historyList.length;

    appendLine(PROMPT + " " + cmd, "is-cmd");
    inputEl.value = "";
    busy = true;
    runBtn.disabled = true;

    fetch("/api/console/firewall-cli", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Aegis-Review": "local"
      },
      body: JSON.stringify({ command: cmd })
    })
      .then(function (resp) {
        return resp.json().then(function (body) {
          return { status: resp.status, body: body };
        });
      })
      .then(function (res) {
        var data = res.body || {};
        if (res.status >= 400 && !data.stderr && data.detail) {
          appendLine("[HTTP " + res.status + "] " + data.detail, "is-stderr");
        }
        if (data.stdout) appendLine(data.stdout, "is-stdout");
        if (data.stderr) appendLine(data.stderr, "is-stderr");
        if (Array.isArray(data.manual_rules)) {
          var perm = 0, ttl = 0;
          data.manual_rules.forEach(function (r) {
            if (r.policy_type === "permanent") perm += 1;
            else ttl += 1;
          });
          updateBadge(perm, ttl);
        }
      })
      .catch(function (err) {
        appendLine("[CLIENT ERROR] " + String(err), "is-stderr");
      })
      .finally(function () {
        busy = false;
        runBtn.disabled = false;
        inputEl.focus();
      });
  }

  function openDrawer(focusInput) {
    if (!drawer) return;
    isOpen = true;
    drawer.hidden = false;
    fabBtn.hidden = true;
    if (!initialized) {
      initialized = true;
      refreshState(false);
    }
    if (focusInput !== false && inputEl) {
      setTimeout(function () { inputEl.focus(); }, 20);
    }
  }

  function closeDrawer() {
    if (!drawer) return;
    isOpen = false;
    drawer.hidden = true;
    fabBtn.hidden = false;
  }

  function prefillTemplate(templateText, selectToken) {
    openDrawer(true);
    inputEl.value = templateText;
    if (selectToken) {
      var idx = templateText.indexOf(selectToken);
      if (idx >= 0) {
        inputEl.focus();
        inputEl.setSelectionRange(idx, idx + selectToken.length);
        return;
      }
    }
    inputEl.focus();
  }

  function buildUi() {
    // 1. Floating bottom-right toggle button (visible on all tabs)
    fabBtn = el("button", "fw-term-fab");
    fabBtn.type = "button";
    fabBtn.id = "fw-term-fab";
    fabBtn.setAttribute("aria-label", "방화벽 터미널 열기");
    fabBtn.appendChild(el("span", "fw-fab-prompt", ">_"));
    fabBtn.appendChild(el("span", "", "방화벽 터미널 (iptables)"));
    fabBadge = el("span", "fw-fab-badge", "영구 0 · 임시 0");
    fabBtn.appendChild(fabBadge);
    fabBtn.appendChild(el("span", "fw-fab-kbd", "Ctrl+`"));
    fabBtn.addEventListener("click", function () { openDrawer(true); });

    // 2. Global bottom slide-up drawer
    drawer = el("section", "fw-term-drawer");
    drawer.id = "fw-term-drawer";
    drawer.hidden = true;
    drawer.setAttribute("aria-label", "Aegis 방화벽 CLI 터미널");

    // Header
    var header = el("div", "fw-term-header");
    var tGroup = el("div", "fw-term-title-group");
    tGroup.appendChild(el("span", "fw-term-dot"));
    tGroup.appendChild(el("span", "fw-term-title", "Aegis Firewall CLI · prod-highpass-01 (table inet aegis_edl)"));
    tGroup.appendChild(el("span", "fw-term-guard-pill", "NO OS SHELL · SELF-DOS GUARD ON"));
    header.appendChild(tGroup);

    var actions = el("div", "fw-term-actions");
    expandBtn = el("button", "fw-term-btn", "확대");
    expandBtn.type = "button";
    expandBtn.addEventListener("click", function () {
      var exp = drawer.classList.toggle("is-expanded");
      expandBtn.textContent = exp ? "축소" : "확대";
    });
    closeBtn = el("button", "fw-term-btn", "닫기 (Esc)");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", closeDrawer);
    actions.appendChild(expandBtn);
    actions.appendChild(closeBtn);
    header.appendChild(actions);
    drawer.appendChild(header);

    // Quick preset toolbar
    var toolbar = el("div", "fw-term-toolbar");
    var presets = [
      { label: "iptables -L -n -v", run: "iptables -L -n -v" },
      { label: "nft list table inet aegis_edl", run: "nft list table inet aegis_edl" },
      { label: "audit", run: "audit" },
      { label: "help", run: "help" },
      { label: "clear", run: "clear" }
    ];
    presets.forEach(function (p) {
      var b = el("button", "fw-chip", p.label);
      b.type = "button";
      b.addEventListener("click", function () { runCommand(p.run); });
      toolbar.appendChild(b);
    });

    var permTpl = el("button", "fw-chip is-accent", "+ 영구차단 입력");
    permTpl.type = "button";
    permTpl.addEventListener("click", function () {
      prefillTemplate('iptables -A INPUT -s <IP> -j DROP -m comment --comment "manual perm"', "<IP>");
    });
    toolbar.appendChild(permTpl);

    var ttlTpl = el("button", "fw-chip is-accent", "+ 24h 임시차단");
    ttlTpl.type = "button";
    ttlTpl.addEventListener("click", function () {
      prefillTemplate('iptables -A INPUT -s <IP> -j DROP --ttl 24h -m comment --comment "temp block"', "<IP>");
    });
    toolbar.appendChild(ttlTpl);

    var unbanTpl = el("button", "fw-chip", "- 차단해제 입력");
    unbanTpl.type = "button";
    unbanTpl.addEventListener("click", function () {
      prefillTemplate("iptables -D INPUT -s <IP> -j DROP", "<IP>");
    });
    toolbar.appendChild(unbanTpl);
    drawer.appendChild(toolbar);

    // Output log viewport
    outputEl = el("div", "fw-term-output");
    outputEl.setAttribute("role", "log");
    outputEl.setAttribute("aria-live", "polite");
    drawer.appendChild(outputEl);

    // Prompt input form
    var form = el("form", "fw-term-form");
    form.appendChild(el("label", "fw-prompt-label", PROMPT));
    inputEl = el("input", "fw-term-input");
    inputEl.type = "text";
    inputEl.id = "fw-term-input";
    inputEl.autocomplete = "off";
    inputEl.spellcheck = false;
    inputEl.placeholder = 'iptables -A INPUT -s 198.51.100.10 -j DROP -m comment --comment "사유"';
    form.appendChild(inputEl);

    runBtn = el("button", "fw-term-run", "실행");
    runBtn.type = "submit";
    form.appendChild(runBtn);

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      runCommand(inputEl.value);
    });

    inputEl.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowUp") {
        if (historyList.length > 0 && historyIdx > 0) {
          ev.preventDefault();
          historyIdx -= 1;
          inputEl.value = historyList[historyIdx];
        }
      } else if (ev.key === "ArrowDown") {
        if (historyList.length > 0) {
          ev.preventDefault();
          if (historyIdx < historyList.length - 1) {
            historyIdx += 1;
            inputEl.value = historyList[historyIdx];
          } else {
            historyIdx = historyList.length;
            inputEl.value = "";
          }
        }
      } else if (ev.key === "Tab") {
        var cur = inputEl.value;
        var match = AUTOCOMPLETE.find(function (c) { return c.indexOf(cur) === 0 && c !== cur; });
        if (match) {
          ev.preventDefault();
          inputEl.value = match;
        }
      } else if (ev.key === "Escape") {
        closeDrawer();
      }
    });

    drawer.appendChild(form);
    document.body.appendChild(fabBtn);
    document.body.appendChild(drawer);

    // Global shortcut Ctrl+`
    document.addEventListener("keydown", function (ev) {
      if (ev.ctrlKey && (ev.key === "`" || ev.code === "Backquote")) {
        ev.preventDefault();
        if (isOpen) closeDrawer();
        else openDrawer(true);
      }
    });

    refreshState(true);

    if (String(window.location.search || "").indexOf("terminal=open") >= 0 ||
        String(window.location.hash || "").indexOf("terminal=open") >= 0) {
      openDrawer(false);
      setTimeout(function () { runCommand("iptables -L -n -v"); }, 400);
    }
  }

  // Expose helper for other console tabs/buttons
  window.AegisFirewallTerminal = {
    open: function () { openDrawer(true); },
    close: closeDrawer,
    prefillBan: function (ip, ttl, reason) {
      var cmd = "iptables -A INPUT -s " + ip + " -j DROP";
      if (ttl && ttl !== "perm" && ttl !== "permanent") cmd += " --ttl " + ttl;
      if (reason) cmd += ' -m comment --comment "' + String(reason).replace(/"/g, "") + '"';
      prefillTemplate(cmd);
    },
    run: function (cmd) {
      openDrawer(true);
      runCommand(cmd);
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", buildUi);
  } else {
    buildUi();
  }
})();
