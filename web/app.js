(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";

  var state = {
    view: "list",
    status: null,
    networks: [],
    selected: null,
    hiddenMode: false,
    useSaved: false,
    dismissedAttemptId: null,
    scanning: false,
    scanCooldownUntil: 0,
    scanPollTimer: null,
    transition: null,
    pollTimer: null,
    stepTimers: []
  };

  var ERROR_COPY = {
    AUTH_FAILED: "The Wi-Fi password was rejected. Passwords are case-sensitive — please double-check and try again.",
    SSID_NOT_FOUND: "That network was not found in range. Make sure the router is powered on and nearby.",
    DHCP_TIMEOUT: "Associated with the Wi-Fi network, but the router did not assign an IP address in time.",
    CONNECTIVITY_FAILED: "Connected to Wi-Fi, but the connectivity verification check failed.",
    ASSOC_TIMEOUT: "Timed out trying to join the network. Signal may be weak or busy.",
    UNSUPPORTED_SECURITY: "This security mode is not supported in quick setup. Please choose WPA2/WPA3 Personal or Open.",
    CONNECT_TIMEOUT: "CandyBar could not complete the connection in time. Please try again.",
    INTERNAL_ERROR: "A temporary Wi-Fi adapter error occurred while switching modes. Please retry."
  };

  function $(id) {
    return document.getElementById(id);
  }

  function announce(msg) {
    var el = $("announcer");
    if (!el) return;
    el.textContent = "";
    setTimeout(function () { el.textContent = msg; }, 30);
  }

  function utf8ByteLength(str) {
    var bytes = 0;
    for (var i = 0; i < str.length; i++) {
      var code = str.charCodeAt(i);
      if (code < 0x80) bytes += 1;
      else if (code < 0x800) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff) {
        bytes += 4;
        i++;
      } else bytes += 3;
    }
    return bytes;
  }

  function isHex64(str) {
    return /^[0-9a-fA-F]{64}$/.test(str);
  }

  function isPrintableAscii(str) {
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
  }

  function fetchWithTimeout(url, options, timeoutMs) {
    var opts = Object.assign({ cache: "no-store" }, options || {});
    var ms = timeoutMs || 4000;
    if (typeof AbortController !== "undefined") {
      var ctrl = new AbortController();
      opts.signal = ctrl.signal;
      var tid = setTimeout(function () { ctrl.abort(); }, ms);
      return fetch(url, opts).finally(function () { clearTimeout(tid); });
    }
    return new Promise(function (resolve, reject) {
      var done = false;
      var tid = setTimeout(function () {
        if (!done) { done = true; reject(new Error("timeout")); }
      }, ms);
      fetch(url, opts).then(function (r) {
        if (!done) { done = true; clearTimeout(tid); resolve(r); }
      }, function (e) {
        if (!done) { done = true; clearTimeout(tid); reject(e); }
      });
    });
  }

  function apiGet(path, timeoutMs) {
    return fetchWithTimeout(path, {
      method: "GET",
      headers: { "Accept": "application/json" }
    }, timeoutMs || 4000).then(function (res) {
      return res.json().then(function (data) {
        return { ok: res.ok, status: res.status, headers: res.headers, data: data };
      });
    });
  }

  function apiPost(path, body, timeoutMs) {
    return fetchWithTimeout(path, {
      method: "POST",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-CandyBar-Request": "1"
      },
      body: JSON.stringify(body || {})
    }, timeoutMs || 6000).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        return { ok: res.ok, status: res.status, headers: res.headers, data: data };
      });
    });
  }

  function createSvg(w, h, viewBox, cls) {
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", String(w));
    svg.setAttribute("height", String(h));
    svg.setAttribute("viewBox", viewBox);
    svg.setAttribute("fill", "none");
    if (cls) svg.setAttribute("class", cls);
    return svg;
  }

  function buildSignalSvg(bars) {
    var b = Math.max(1, Math.min(4, bars || 1));
    var cls = b >= 3 ? "sig-good" : (b === 2 ? "sig-fair" : "sig-weak");
    var labels = ["Weak", "Fair", "Good", "Excellent"];
    var wrap = document.createElement("span");
    wrap.setAttribute("role", "img");
    wrap.setAttribute("aria-label", "Signal strength: " + labels[b - 1] + ", " + b + " of 4 bars");
    wrap.className = cls;

    var svg = createSvg(20, 16, "0 0 20 16");
    svg.setAttribute("aria-hidden", "true");
    var heights = [4, 7, 10, 13];
    for (var i = 0; i < 4; i++) {
      var rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", String(1 + i * 5));
      rect.setAttribute("y", String(15 - heights[i]));
      rect.setAttribute("width", "3.2");
      rect.setAttribute("height", String(heights[i]));
      rect.setAttribute("rx", "1.1");
      rect.setAttribute("fill", "currentColor");
      if (i >= b) rect.setAttribute("fill-opacity", "0.2");
      svg.appendChild(rect);
    }
    wrap.appendChild(svg);
    return wrap;
  }

  function buildSecuritySvg(security) {
    var svg = createSvg(15, 15, "0 0 16 16");
    svg.setAttribute("aria-hidden", "true");
    if (security === "open") {
      var openPath = document.createElementNS(SVG_NS, "path");
      openPath.setAttribute("d", "M5.5 7V5.25a2.5 2.5 0 0 1 4.7-1.2M4 7h8a1 1 0 0 1 1 1v4.5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1Z");
      openPath.setAttribute("stroke", "currentColor");
      openPath.setAttribute("stroke-width", "1.5");
      openPath.setAttribute("stroke-linecap", "round");
      svg.appendChild(openPath);
    } else {
      var lockPath = document.createElementNS(SVG_NS, "path");
      lockPath.setAttribute("d", "M5.25 7V5.25a2.75 2.75 0 1 1 5.5 0V7M4 7h8a1 1 0 0 1 1 1v4.5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1Z");
      lockPath.setAttribute("stroke", "currentColor");
      lockPath.setAttribute("stroke-width", "1.5");
      lockPath.setAttribute("stroke-linecap", "round");
      svg.appendChild(lockPath);
    }
    return svg;
  }

  function buildChevronSvg() {
    var svg = createSvg(15, 15, "0 0 16 16", "chev");
    svg.setAttribute("aria-hidden", "true");
    var p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", "M6 3.5L10.5 8L6 12.5");
    p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "1.6");
    p.setAttribute("stroke-linecap", "round");
    p.setAttribute("stroke-linejoin", "round");
    svg.appendChild(p);
    return svg;
  }

  function setStatePill(kind, label) {
    var pill = $("state-pill");
    pill.className = "state-pill " + (kind === "ok" ? "state-ok" : (kind === "busy" ? "state-busy" : "state-ap"));
    $("state-label").textContent = label;
  }

  function showView(name) {
    state.view = name;
    $("view-list").classList.toggle("hidden", name !== "list");
    $("view-connect").classList.toggle("hidden", name !== "connect");
    $("view-transition").classList.toggle("hidden", name !== "transition");
    window.scrollTo(0, 0);
  }

  function formatErrorMessage(errObj) {
    if (!errObj) return "";
    if (errObj.message && errObj.message.length > 0) return errObj.message;
    return ERROR_COPY[errObj.code] || "Could not connect to the selected network. Please try again.";
  }

  function renderStatus(st) {
    state.status = st;
    if (st.device) {
      $("device-title").textContent = st.device.name || "CandyBar";
      $("welcome-device").textContent = st.device.name || "CandyBar";
      $("hostname-pill").textContent = st.device.hostname || "candybar.local";
      $("footer-ip").textContent = "http://" + (st.device.ap_ip || "192.168.4.1");
    }

    if (st.hostname_conflict && st.active_fqdn && st.device && st.active_fqdn !== st.device.hostname) {
      $("conflict-banner").classList.remove("hidden");
      $("conflict-banner-msg").textContent = "Another device on this network is using " + st.device.hostname + ". Active mDNS name: " + st.active_fqdn + ".";
    } else {
      $("conflict-banner").classList.add("hidden");
    }

    if (st.state === "connected") {
      setStatePill("ok", "Connected");
    } else if (st.state === "connecting" || st.state === "recovering") {
      setStatePill("busy", "Connecting…");
    } else if (state.scanning || (st.scan && st.scan.in_progress)) {
      setStatePill("busy", "Scanning…");
    } else {
      setStatePill("ap", "Setup Mode");
    }

    var err = st.last_error;
    if (err && err.attempt_id !== state.dismissedAttemptId && state.view !== "transition") {
      $("error-banner").classList.remove("hidden");
      $("error-banner-title").textContent = "Couldn't connect to \"" + (err.ssid || "Wi-Fi") + "\"";
      $("error-banner-msg").textContent = formatErrorMessage(err);
      $("btn-banner-retry").textContent = err.ssid ? ("Retry \"" + err.ssid + "\"") : "Retry";
    } else {
      $("error-banner").classList.add("hidden");
    }
  }

  function renderBadges(container, net) {
    container.textContent = "";
    var sec = document.createElement("span");
    sec.className = "badge" + (net.security === "open" ? " badge-open" : "") + (!net.supported ? " badge-unsupported" : "");
    sec.textContent = net.security_label || net.security;
    container.appendChild(sec);

    if (net.bands && net.bands.length > 0) {
      var band = document.createElement("span");
      band.className = "badge badge-band";
      band.textContent = net.bands.join(" / ").replace(/GHz/g, " GHz");
      container.appendChild(band);
    }

    if (net.saved) {
      var saved = document.createElement("span");
      saved.className = "badge badge-saved";
      saved.textContent = "Saved";
      container.appendChild(saved);
    }
  }

  function renderNetworks(payload) {
    var nets = (payload && payload.networks) ? payload.networks : [];
    state.networks = nets;

    $("net-skeleton").classList.add("hidden");
    var listEl = $("net-list");
    var emptyEl = $("net-empty");
    var countEl = $("net-count");

    if (typeof payload.scanned_age_sec === "number") {
      $("scan-age").textContent = payload.scanned_age_sec < 5
        ? "Scanned just now"
        : ("Scanned " + payload.scanned_age_sec + "s ago");
    }

    if (nets.length === 0) {
      listEl.classList.add("hidden");
      emptyEl.classList.remove("hidden");
      countEl.classList.add("hidden");
      return;
    }

    emptyEl.classList.add("hidden");
    listEl.classList.remove("hidden");
    countEl.classList.remove("hidden");
    countEl.textContent = String(nets.length);

    var frag = document.createDocumentFragment();
    for (var i = 0; i < nets.length; i++) {
      (function (net) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "net-row";
        btn.setAttribute("role", "listitem");

        var main = document.createElement("div");
        main.className = "net-main";

        var ssidEl = document.createElement("div");
        ssidEl.className = "net-ssid";
        ssidEl.textContent = net.ssid;

        var badges = document.createElement("div");
        badges.className = "badge-row";
        renderBadges(badges, net);

        main.appendChild(ssidEl);
        main.appendChild(badges);

        var right = document.createElement("div");
        right.className = "net-right";
        right.appendChild(buildSecuritySvg(net.security));
        right.appendChild(buildSignalSvg(net.signal_bars));
        right.appendChild(buildChevronSvg());

        btn.appendChild(main);
        btn.appendChild(right);
        btn.addEventListener("click", function () {
          openConnectPanel(net, false, false);
        });
        frag.appendChild(btn);
      })(nets[i]);
    }
    listEl.textContent = "";
    listEl.appendChild(frag);
  }

  function updatePasswordVisibilityUI() {
    var sec = state.hiddenMode
      ? $("input-security").value
      : (state.selected ? state.selected.security : "wpa2");
    var unsupported = !state.hiddenMode && state.selected && state.selected.supported === false;
    var isOpen = sec === "open";
    var isSaved = !state.hiddenMode && state.selected && state.selected.saved && !isOpen;

    $("enterprise-notice").classList.toggle("hidden", !unsupported);
    $("open-notice").classList.toggle("hidden", unsupported || !isOpen);
    $("saved-choice").classList.toggle("hidden", unsupported || !isSaved);

    if (isSaved) {
      $("btn-toggle-saved").textContent = state.useSaved ? "Enter a different password" : "Use saved credentials";
    }

    var needPass = !unsupported && !isOpen && !state.useSaved;
    $("password-group").classList.toggle("hidden", !needPass);
    $("btn-submit").disabled = unsupported;

    var targetName = state.hiddenMode ? "" : (state.selected ? state.selected.ssid : "");
    $("submit-label").textContent = (targetName && targetName.length <= 18)
      ? ("Connect to " + targetName)
      : "Connect";
  }

  function openConnectPanel(net, hiddenMode, forcePasswordEntry) {
    state.selected = net || null;
    state.hiddenMode = !!hiddenMode;
    state.useSaved = !!(net && net.saved && net.security !== "open" && !forcePasswordEntry);

    $("form-error").classList.add("hidden");
    $("form-error").textContent = "";
    $("input-password").value = "";
    $("input-password").type = "password";
    $("btn-toggle-pass").setAttribute("aria-pressed", "false");
    $("btn-toggle-pass").setAttribute("aria-label", "Show password");
    $("icon-eye").classList.remove("hidden");
    $("icon-eye-off").classList.add("hidden");
    $("space-hint").classList.add("hidden");
    $("pass-counter").classList.add("hidden");
    $("input-autoconnect").checked = true;

    if (hiddenMode) {
      $("selected-summary").classList.add("hidden");
      $("hidden-fields").classList.remove("hidden");
      $("input-ssid").value = (net && net.ssid) ? net.ssid : "";
      $("input-security").value = (net && net.security && net.security !== "enterprise") ? net.security : "wpa2";
    } else {
      $("hidden-fields").classList.add("hidden");
      $("selected-summary").classList.remove("hidden");
      $("selected-ssid").textContent = net.ssid;
      renderBadges($("selected-badges"), net);
      var sig = $("selected-signal");
      sig.textContent = "";
      sig.appendChild(buildSignalSvg(net.signal_bars));
    }

    updatePasswordVisibilityUI();
    showView("connect");

    setTimeout(function () {
      if (hiddenMode && !$("input-ssid").value) {
        $("input-ssid").focus();
      } else if (!$("password-group").classList.contains("hidden")) {
        $("input-password").focus();
      }
    }, 60);
  }

  function setScanningUI(active, noticeText) {
    state.scanning = active;
    $("btn-refresh").disabled = active;
    $("refresh-icon").classList.toggle("spinning", active);
    $("refresh-label").textContent = active ? "Scanning…" : "Refresh";
    $("scan-progress").classList.toggle("hidden", !active);
    $("net-list").classList.toggle("dimmed", active);
    if (noticeText) {
      $("scan-notice").textContent = noticeText;
      $("scan-notice").classList.remove("hidden");
    } else {
      $("scan-notice").classList.add("hidden");
    }
    if (state.status) renderStatus(state.status);
  }

  function triggerScan() {
    var now = Date.now();
    if (state.scanning || now < state.scanCooldownUntil) return;
    setScanningUI(true, "Refreshing nearby networks…");
    announce("Scanning for nearby Wi-Fi networks");

    apiPost("/api/v1/scan", {}, 12000).then(function (res) {
      if (res.status === 200 && res.data && res.data.networks) {
        renderNetworks(res.data);
        setScanningUI(false, "");
        state.scanCooldownUntil = Date.now() + 3000;
        announce("Found " + res.data.networks.length + " Wi-Fi networks");
      } else if (res.status === 202) {
        setScanningUI(true, "Setup hotspot briefly pauses (~5s) to scan nearby Wi-Fi…");
        pollScanCompletion(0);
      } else if (res.status === 429) {
        var retry = parseInt(res.headers.get("Retry-After") || "3", 10);
        state.scanCooldownUntil = Date.now() + retry * 1000;
        setScanningUI(false, "Please wait " + retry + "s before scanning again.");
        setTimeout(function () { $("scan-notice").classList.add("hidden"); }, retry * 1000);
      } else {
        setScanningUI(false, (res.data && res.data.error && res.data.error.message) || "Scan unavailable right now.");
      }
    }).catch(function () {
      setScanningUI(true, "Waiting for setup hotspot to resume after scan…");
      pollScanCompletion(0);
    });
  }

  function pollScanCompletion(attempt) {
    if (attempt > 12) {
      setScanningUI(false, "Scan timed out. Tap Refresh to try again.");
      return;
    }
    clearTimeout(state.scanPollTimer);
    state.scanPollTimer = setTimeout(function () {
      apiGet("/api/v1/networks", 2500).then(function (res) {
        if (res.ok && res.data && !res.data.scanning) {
          renderNetworks(res.data);
          setScanningUI(false, "");
          state.scanCooldownUntil = Date.now() + 3000;
          announce("Updated network list: " + res.data.networks.length + " networks");
        } else {
          pollScanCompletion(attempt + 1);
        }
      }).catch(function () {
        pollScanCompletion(attempt + 1);
      });
    }, 1200);
  }

  function clearTransitionTimers() {
    clearTimeout(state.pollTimer);
    for (var i = 0; i < state.stepTimers.length; i++) {
      clearTimeout(state.stepTimers[i]);
    }
    state.stepTimers = [];
  }

  function setStepState(idx, mode) {
    var el = $("step-" + idx);
    if (!el) return;
    el.classList.remove("step-active", "step-done");
    if (mode === "active") el.classList.add("step-active");
    if (mode === "done") el.classList.add("step-done");
  }

  function enterTransitionView(info) {
    clearTransitionTimers();
    state.transition = {
      attemptId: info.attempt_id || null,
      ssid: info.ssid,
      hidden: !!info.hidden,
      security: info.security || "wpa2",
      targetUrl: info.target_url || "http://candybar.local",
      apSsid: info.ap_ssid || (state.status && state.status.device ? state.status.device.ap_ssid : "CandyBar-Setup"),
      apGraceMs: info.ap_grace_ms || 1800,
      recoveryTimeoutSec: info.recovery_timeout_sec || 40,
      pollIntervalMs: info.poll_interval_ms || 2500,
      startedAt: Date.now()
    };

    $("error-banner").classList.add("hidden");
    $("transition-progress-block").classList.remove("hidden");
    $("transition-failure-block").classList.add("hidden");
    $("transition-connected-block").classList.add("hidden");

    $("transition-heading").textContent = "Connecting to \"" + info.ssid + "\"";
    $("step-2-desc").textContent = "Pausing " + state.transition.apSsid + " and joining " + info.ssid;
    $("expect-ap-ssid").textContent = state.transition.apSsid;
    $("expect-ap-ssid-2").textContent = state.transition.apSsid;
    $("expect-target-ssid").textContent = info.ssid;
    $("target-url-text").textContent = state.transition.targetUrl;
    $("probe-status-text").textContent = "Sending configuration…";

    setStepState(1, "active");
    setStepState(2, "");
    setStepState(3, "");
    setStatePill("busy", "Connecting…");
    showView("transition");
    announce("Connecting CandyBar to " + info.ssid);

    state.stepTimers.push(setTimeout(function () {
      setStepState(1, "done");
      setStepState(2, "active");
      $("probe-status-text").textContent = "Switching Wi-Fi radio (hotspot paused)…";
    }, state.transition.apGraceMs));

    state.stepTimers.push(setTimeout(function () {
      setStepState(2, "done");
      setStepState(3, "active");
      $("probe-status-text").textContent = "Waiting for verification or recovery hotspot…";
    }, state.transition.apGraceMs + 9000));

    scheduleRecoveryPoll(state.transition.apGraceMs + 1500);
  }

  function scheduleRecoveryPoll(delayMs) {
    clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(pollRecoveryStatus, delayMs);
  }

  function pollRecoveryStatus() {
    if (state.view !== "transition" || !state.transition) return;
    var elapsedSec = Math.floor((Date.now() - state.transition.startedAt) / 1000);

    apiGet("/api/v1/status", 2000).then(function (res) {
      if (!res.ok || !res.data) {
        handleSilentPoll(elapsedSec);
        return;
      }
      var st = res.data;
      renderStatus(st);

      if (st.state === "connected") {
        clearTransitionTimers();
        $("transition-progress-block").classList.add("hidden");
        $("transition-connected-block").classList.remove("hidden");
        var ipPart = (st.connection && st.connection.ip_address) ? (" (" + st.connection.ip_address + ")") : "";
        $("connected-desc").textContent = "CandyBar is connected to \"" + state.transition.ssid + "\"" + ipPart + ".";
        $("connected-url").textContent = (st.device && st.device.target_url) || state.transition.targetUrl;
        announce("CandyBar is connected to " + state.transition.ssid);
        return;
      }

      if (st.state === "ap_ready" && st.last_error) {
        var matchesAttempt = !state.transition.attemptId || st.last_error.attempt_id === state.transition.attemptId;
        if (matchesAttempt && elapsedSec >= 2) {
          clearTransitionTimers();
          $("transition-progress-block").classList.add("hidden");
          $("transition-failure-block").classList.remove("hidden");
          $("fail-title").textContent = "Couldn't join \"" + (st.last_error.ssid || state.transition.ssid) + "\"";
          $("fail-reason").textContent = formatErrorMessage(st.last_error);
          setStatePill("ap", "Setup Mode");
          announce("Connection failed: " + formatErrorMessage(st.last_error));
          return;
        }
      }

      scheduleRecoveryPoll(state.transition.pollIntervalMs);
    }).catch(function () {
      handleSilentPoll(elapsedSec);
    });
  }

  function handleSilentPoll(elapsedSec) {
    if (!state.transition) return;
    if (elapsedSec >= state.transition.recoveryTimeoutSec + 5) {
      $("probe-status-text").textContent = "No recovery hotspot detected — CandyBar has likely joined \"" + state.transition.ssid + "\".";
      scheduleRecoveryPoll(5000);
    } else {
      $("probe-status-text").textContent = "Switching networks… checking for recovery (" + elapsedSec + "s)";
      scheduleRecoveryPoll(state.transition.pollIntervalMs);
    }
  }

  function validateAndSubmit(ev) {
    ev.preventDefault();
    var formErr = $("form-error");
    formErr.classList.add("hidden");

    var ssid = state.hiddenMode ? $("input-ssid").value : (state.selected ? state.selected.ssid : "");
    var security = state.hiddenMode ? $("input-security").value : (state.selected ? state.selected.security : "wpa2");
    var password = $("input-password").value;
    var useSaved = state.useSaved;
    var autoConnect = $("input-autoconnect").checked;

    var ssidBytes = utf8ByteLength(ssid);
    if (ssidBytes < 1 || ssidBytes > 32) {
      formErr.textContent = "Network name must be between 1 and 32 bytes.";
      formErr.classList.remove("hidden");
      return;
    }

    if (security !== "open" && !useSaved) {
      if (password.length < 8) {
        formErr.textContent = "Wi-Fi password must be at least 8 characters.";
        formErr.classList.remove("hidden");
        return;
      }
      if (password.length > 64 || (password.length === 64 && !isHex64(password))) {
        formErr.textContent = "Wi-Fi password must be 8–63 characters (or 64 hex characters).";
        formErr.classList.remove("hidden");
        return;
      }
      if (security !== "wpa3" && password.length <= 63 && !isPrintableAscii(password)) {
        formErr.textContent = "WPA/WPA2 passwords must use printable ASCII characters.";
        formErr.classList.remove("hidden");
        return;
      }
    }

    $("btn-submit").disabled = true;
    $("submit-spinner").classList.remove("hidden");
    $("submit-label").textContent = "Sending…";

    var payload = {
      ssid: ssid,
      password: (security === "open" || useSaved) ? "" : password,
      security: security,
      hidden: state.hiddenMode,
      auto_connect: autoConnect,
      use_saved: useSaved
    };

    apiPost("/api/v1/connect", payload, 5000).then(function (res) {
      $("submit-spinner").classList.add("hidden");
      $("btn-submit").disabled = false;

      if (res.status === 202 || res.ok) {
        enterTransitionView(Object.assign({
          ssid: ssid,
          hidden: state.hiddenMode,
          security: security
        }, res.data || {}));
      } else {
        var msg = (res.data && res.data.error && res.data.error.message) || "Could not start connection.";
        formErr.textContent = msg;
        formErr.classList.remove("hidden");
        updatePasswordVisibilityUI();
      }
    }).catch(function () {
      $("submit-spinner").classList.add("hidden");
      $("btn-submit").disabled = false;
      enterTransitionView({
        ssid: ssid,
        hidden: state.hiddenMode,
        security: security,
        ap_grace_ms: 1500,
        recovery_timeout_sec: 40
      });
    });
  }

  function copyTargetUrl() {
    var text = $("target-url-text").textContent;
    var btn = $("btn-copy-url");
    function markCopied() {
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = "Copy"; }, 2000);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, fallbackCopy);
    } else {
      fallbackCopy();
    }
    function fallbackCopy() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-only";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        markCopied();
      } catch (_e) {
        btn.textContent = "Select text";
      }
      document.body.removeChild(ta);
    }
  }

  function loadInitialData() {
    apiGet("/api/v1/status", 3500).then(function (res) {
      if (res.ok && res.data) renderStatus(res.data);
    }).catch(function () {});

    apiGet("/api/v1/networks", 4000).then(function (res) {
      if (res.ok && res.data) renderNetworks(res.data);
    }).catch(function () {
      $("net-skeleton").classList.add("hidden");
      $("net-empty").classList.remove("hidden");
    });
  }

  function bindEvents() {
    $("btn-refresh").addEventListener("click", triggerScan);
    $("btn-empty-scan").addEventListener("click", triggerScan);
    $("btn-hidden-net").addEventListener("click", function () {
      openConnectPanel(null, true, false);
    });

    $("btn-back").addEventListener("click", function () {
      showView("list");
      loadInitialData();
    });

    $("input-security").addEventListener("change", updatePasswordVisibilityUI);

    $("btn-toggle-saved").addEventListener("click", function () {
      state.useSaved = !state.useSaved;
      updatePasswordVisibilityUI();
      if (!state.useSaved) $("input-password").focus();
    });

    $("btn-toggle-pass").addEventListener("click", function () {
      var inp = $("input-password");
      var showing = inp.type === "text";
      inp.type = showing ? "password" : "text";
      $("btn-toggle-pass").setAttribute("aria-pressed", showing ? "false" : "true");
      $("btn-toggle-pass").setAttribute("aria-label", showing ? "Show password" : "Hide password");
      $("icon-eye").classList.toggle("hidden", !showing);
      $("icon-eye-off").classList.toggle("hidden", showing);
      inp.focus();
    });

    $("input-password").addEventListener("input", function () {
      var val = $("input-password").value;
      var hint = $("pass-counter");
      if (val.length > 0 && (val.length < 8 || val.length > 55)) {
        hint.textContent = val.length < 8 ? (val.length + " / 8 min") : (val.length + " / 63");
        hint.classList.remove("hidden");
      } else {
        hint.classList.add("hidden");
      }
      var hasEdgeSpace = val.length > 0 && (val[0] === " " || val[val.length - 1] === " ");
      $("space-hint").classList.toggle("hidden", !hasEdgeSpace);
    });

    $("connect-form").addEventListener("submit", validateAndSubmit);

    $("btn-banner-dismiss").addEventListener("click", function () {
      if (state.status && state.status.last_error) {
        state.dismissedAttemptId = state.status.last_error.attempt_id;
      }
      $("error-banner").classList.add("hidden");
    });

    $("btn-banner-retry").addEventListener("click", function () {
      var err = state.status && state.status.last_error;
      if (!err) return;
      var match = state.networks.find(function (n) { return n.ssid === err.ssid; });
      if (match && !err.hidden) {
        openConnectPanel(match, false, true);
      } else {
        openConnectPanel({ ssid: err.ssid, security: err.security || "wpa2" }, !!err.hidden || !match, true);
      }
    });

    $("btn-fail-retry").addEventListener("click", function () {
      clearTransitionTimers();
      var tr = state.transition;
      var match = tr ? state.networks.find(function (n) { return n.ssid === tr.ssid; }) : null;
      if (match && !tr.hidden) {
        openConnectPanel(match, false, true);
      } else if (tr) {
        openConnectPanel({ ssid: tr.ssid, security: tr.security }, true, true);
      } else {
        showView("list");
      }
    });

    $("btn-fail-other").addEventListener("click", function () {
      clearTransitionTimers();
      showView("list");
      loadInitialData();
    });

    $("btn-copy-url").addEventListener("click", copyTargetUrl);
    $("btn-check-now").addEventListener("click", pollRecoveryStatus);
    $("btn-back-list").addEventListener("click", function () {
      clearTransitionTimers();
      showView("list");
      loadInitialData();
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && state.view === "connect") {
        showView("list");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    loadInitialData();
  });
})();
