/* 猫哈 Web 控制台前端 —— 无框架，纯 DOM */
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var token = localStorage.getItem("maoha_token") || "";
  var devices = [];
  var cur = localStorage.getItem("maoha_dev") || "";
  var status = { online: false, state: {}, info: null };
  var timers = [];

  // ---------- 工具 ----------
  function toast(msg, bad) {
    var t = $("toast");
    t.textContent = msg;
    t.className = "toast show" + (bad ? " bad" : "");
    clearTimeout(t._h);
    t._h = setTimeout(function () { t.className = "toast"; }, 2600);
  }

  function api(path, opts) {
    opts = opts || {};
    var headers = { "X-Maoha-Token": token };
    if (opts.body) headers["Content-Type"] = "application/json";
    var url = path + (path.indexOf("?") >= 0 ? "&" : "?") + "dev=" + encodeURIComponent(cur);
    var ctl = new AbortController();
    var timer = setTimeout(function () { ctl.abort(); }, opts.timeout || 20000);
    return fetch(url, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      cache: "no-store",
      signal: ctl.signal
    }).then(function (r) {
      if (r.status === 401) { logout(); throw new Error("登录已失效"); }
      return r.json().catch(function () { return { ok: false, error: "响应异常 HTTP " + r.status }; });
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || "请求失败");
      return j;
    }).catch(function (e) {
      if (e.name === "AbortError") throw new Error("请求超时");
      throw e;
    }).finally(function () { clearTimeout(timer); });
  }

  function setBusy(el, busy) {
    if (!el) return;
    el.classList.toggle("busy", !!busy);
    el.disabled = !!busy;
  }

  // ---------- 登录 ----------
  function logout() {
    localStorage.removeItem("maoha_token");
    token = "";
    $("app").classList.add("hide");
    $("login").classList.remove("hide");
    $("token").value = "";
    $("token").focus();
  }

  function doLogin() {
    var v = $("token").value.trim();
    if (!v) { $("login-err").textContent = "请输入访问码"; return; }
    var btn = $("login-btn");
    btn.disabled = true;
    btn.textContent = "验证中…";
    fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: v })
    }).then(function (r) { return r.json(); }).then(function (j) {
      if (!j.ok) throw new Error(j.error || "验证失败");
      token = v;
      localStorage.setItem("maoha_token", v);
      $("login").classList.add("hide");
      $("app").classList.remove("hide");
      boot();
    }).catch(function (e) {
      $("login-err").textContent = e.message;
    }).finally(function () {
      btn.disabled = false;
      btn.textContent = "进入";
    });
  }

  // ---------- 渲染 ----------
  function renderSwitch() {
    var on = !!status.state.power_on;
    var p = $("power");
    p.setAttribute("aria-pressed", on ? "true" : "false");
    $("power-text").textContent = on ? "开" : "关";
    $("s-state").textContent = on ? "已开启" : "已关闭";
    $("s-watt").textContent = on ? "读取中…" : "—";

    var lt = !!status.state.night_light;
    $("btn-light").setAttribute("aria-pressed", lt ? "true" : "false");
    $("light-state").textContent = lt ? "已开" : "关";
    $("s-light").textContent = lt ? "已开" : "关";
  }

  function renderSettings(s) {
    if (!s) return;
    $("set-boot").checked = !!s.boot_state;
    $("set-adblock").checked = !!s.adblock;
    $("set-boot").disabled = s.boot_state === null;
    $("set-adblock").disabled = s.adblock === null;
  }

  function loadSettings() {
    api("/api/settings", { timeout: 20000 }).then(function (j) {
      renderSettings(j.settings);
    }).catch(function (e) {
      $("set-boot").disabled = true;
      $("set-adblock").disabled = true;
      toast("设置项读取失败：" + e.message, true);
    });
  }

  function renderInfo() {
    var i = status.info || {};
    var d = devices.filter(function (x) { return x.id === cur; })[0] || {};
    $("i-name").textContent = i.name || d.name || "—";
    $("i-id").textContent = i.id || cur || "—";
    $("i-ip").textContent = i.ip || "—";
    $("i-mac").textContent = i.mac || "—";
    $("i-ssid").textContent = i.ssid || "—";
    $("i-fw").textContent = i.fw_date || "—";
  }

  function setOnline(on, msg) {
    var dot = $("dot");
    dot.className = "dot " + (on ? "on" : "off");
    $("dev-state").textContent = msg || (on ? "在线" : "离线");
  }

  var statusBusy = false;
  function loadStatus(quiet) {
    // 上一轮还没回来就跳过，避免网络慢时请求堆积
    if (statusBusy) return Promise.resolve();
    statusBusy = true;
    return api("/api/status").then(function (j) {
      status = j;
      if (!j.online) {
        setOnline(false, "设备离线");
        $("ctrl-tip").textContent = "家里那台桥接没连上，或插座断电了。桥接恢复后会自动上线。";
        return;
      }
      setOnline(true, j.degraded ? "在线但无响应" : "在线");
      if (j.degraded) {
        $("dot").className = "dot err";
        $("ctrl-tip").textContent =
          "中继看到桥接连着，但设备没有应答。通常是家里那台桥接机掉线或断网了，" +
          "恢复后会自动接上。";
        return;
      }
      $("ctrl-tip").textContent = "";
      if (j.state && j.state.missing) {
        $("ctrl-tip").textContent = "部分状态未应答：" + j.state.missing.join("、");
      }
      renderSwitch();
      renderInfo();
      if (status.state.power_on) pollWatt();
      else { $("watt").innerHTML = '— <small>W</small>'; $("watt-note").textContent = "插座已关闭"; }
    }).catch(function (e) {
      setOnline(false, "连接异常");
      if (!quiet) toast(e.message, true);
    }).finally(function () {
      statusBusy = false;
    });
  }

  var wattBusy = false;
  function pollWatt() {
    if (wattBusy) return;
    wattBusy = true;
    api("/api/power", { timeout: 12000 }).then(function (j) {
      if (j.watt === null || j.watt === undefined) {
        $("watt").innerHTML = '— <small>W</small>';
        $("watt-note").textContent = "设备暂未推送";
        $("s-watt").textContent = "—";
        return;
      }
      $("watt").innerHTML = j.watt.toFixed(1) + ' <small>W</small>';
      $("watt-note").textContent = "实时功率";
      $("s-watt").textContent = j.watt.toFixed(1) + " W";
    }).catch(function () {
      $("watt-note").textContent = "功率读取失败";
    }).finally(function () { wattBusy = false; });
  }

  // ---------- 动作 ----------
  function togglePower() {
    var next = !status.state.power_on;
    var btn = $("power");
    setBusy(btn, true);
    api("/api/switch", { method: "POST", body: { on: next } }).then(function (j) {
      status.state.power_on = j.power_on;
      renderSwitch();
      toast(j.power_on ? "已开启" : "已关闭");
      if (j.power_on) setTimeout(pollWatt, 900);
    }).catch(function (e) {
      toast(e.message, true);
      loadStatus(true);
    }).finally(function () { setBusy(btn, false); });
  }

  function toggleLight() {
    var next = !status.state.night_light;
    var b = $("btn-light");
    setBusy(b, true);
    api("/api/light", { method: "POST", body: { on: next } }).then(function (j) {
      status.state.night_light = j.night_light;
      renderSwitch();
      toast(j.night_light ? "夜灯已开" : "夜灯已关");
    }).catch(function (e) { toast(e.message, true); })
      .finally(function () { setBusy(b, false); });
  }

  function setFlag(kind, on) {
    var map = { boot: "/api/boot", adblock: "/api/adblock" };
    var el = kind === "boot" ? $("set-boot") : $("set-adblock");
    el.disabled = true;
    return api(map[kind], { method: "POST", body: { on: on } }).then(function () {
      toast((kind === "boot" ? "来电自启" : "广告拦截") + (on ? " 已开启" : " 已关闭"));
    }).catch(function (e) {
      toast(e.message, true);
      loadSettings();
    }).finally(function () { el.disabled = false; });
  }

  // ---------- 数据页 ----------
  function u32Grid(el, data) {
    if (!data || !data.values || !data.values.length) {
      el.innerHTML = '<div class="cell"><i>无数据</i>—</div>';
      return;
    }
    var ts = data.timestamps || {};
    var html = "";
    data.values.forEach(function (v, i) {
      var isTs = Object.prototype.hasOwnProperty.call(ts, i);
      var txt = isTs ? new Date(v * 1000).toLocaleString("zh-CN", { hour12: false })
                     : v.toLocaleString("en-US");
      html += '<div class="cell' + (isTs ? " ts" : "") + '"><i>#' + i +
              (isTs ? " 时间" : "") + "</i>" + (isTs ? "<b>" + txt + "</b>" : txt) + "</div>";
    });
    el.innerHTML = html;
  }

  function renderBright(d) {
    var box = $("bright-bars");
    if (!d || d.error) {
      box.className = "bars empty";
      box.textContent = (d && d.error) || "无数据";
      $("bright-note").textContent = "";
      return;
    }
    var hours = d.hours || [];
    var max = Math.max.apply(null, hours.concat([1]));
    if (!hours.length || max === 0) {
      box.className = "bars empty";
      box.textContent = "24 小时均为 0（可能未开启亮度统计）";
      $("bright-note").textContent = d.timestamps && d.timestamps[0]
        ? "最后更新 " + new Date(d.timestamps[0] * 1000).toLocaleString("zh-CN", { hour12: false }) : "";
      return;
    }
    box.className = "bars";
    box.innerHTML = hours.map(function (v, i) {
      var h = Math.max(2, Math.round(v / max * 88));
      return '<div class="bar" style="height:' + h + 'px" title="' + i + '时 ' + v + '"></div>';
    }).join("");
    $("bright-note").textContent = "0–23 时，峰值 " + max;
  }

  var dataBusy = false;
  function loadData() {
    if (dataBusy) return;
    dataBusy = true;
    ["energy-u32", "climate-u32", "pir-u32"].forEach(function (id) {
      $(id).innerHTML = '<div class="cell"><i>读取中</i>…</div>';
    });
    api("/api/data?kind=all", { timeout: 25000 }).then(function (j) {
      u32Grid($("energy-u32"), j.data.energy);
      u32Grid($("climate-u32"), j.data.climate);
      u32Grid($("pir-u32"), j.data.pir);
      renderBright(j.data.brightness || {});
    }).catch(function (e) {
      ["energy-u32", "climate-u32", "pir-u32"].forEach(function (id) {
        $(id).innerHTML = '<div class="cell"><i>失败</i>' + e.message + "</div>";
      });
      $("bright-bars").className = "bars empty";
      $("bright-bars").textContent = e.message;
    }).finally(function () { dataBusy = false; });
  }

  // ---------- 原始命令 ----------
  var PRESETS = [
    ["读开关", "0900000000000000"],
    ["开插座", "0b0000000100000001"],
    ["关插座", "0b0000000100000000"],
    ["读夜灯", "2400000000000000"],
    ["开夜灯", "260000000100000001"],
    ["关夜灯", "260000000100000000"],
    ["读设备信息", "0100000000000000"],
    ["读功率", "2200000000000000"],
    ["读电量", "4b00000000000000"],
    ["读亮度", "3400000000000000"]
  ];

  function renderPresets() {
    $("raw-presets").innerHTML = PRESETS.map(function (p, i) {
      return '<button class="chip" data-i="' + i + '">' + p[0] + "</button>";
    }).join("");
  }

  function sendRaw() {
    var hex = ($("raw-hex").value || "").replace(/\s+/g, "");
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length < 16) {
      toast("请输入完整的十六进制指令", true);
      return;
    }
    var btn = $("btn-raw");
    btn.disabled = true;
    $("raw-out").textContent = "发送中…";
    api("/api/raw", { method: "POST", body: { hex: hex } }).then(function (j) {
      $("raw-out").textContent =
        "应答 0x" + j.resp_cmd.toString(16).toUpperCase().padStart(2, "0") +
        "  (" + (j.resp_hex.length / 2) + " 字节)\n" + (j.resp_hex || "（空）");
    }).catch(function (e) {
      $("raw-out").textContent = "失败：" + e.message;
    }).finally(function () { btn.disabled = false; });
  }

  // ---------- 设备 ----------
  function loadDevices() {
    return fetch("/api/config", { headers: { "X-Maoha-Token": token } })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (!j.ok) throw new Error(j.error || "配置读取失败");
        devices = j.devices || [];
        var sel = $("dev-select");
        sel.innerHTML = devices.map(function (d) {
          return '<option value="' + d.id + '">' + (d.name || d.id) + "</option>";
        }).join("");
        if (!devices.length) {
          sel.innerHTML = "<option>未配置设备</option>";
          setOnline(false, "请在服务端 config.json 添加设备");
          return false;
        }
        if (!cur || !devices.some(function (d) { return d.id === cur; })) cur = devices[0].id;
        sel.value = cur;
        return true;
      });
  }

  // ---------- 启动 ----------
  function clearTimers() { timers.forEach(clearInterval); timers = []; }

  function boot() {
    clearTimers();
    loadDevices().then(function (ok) {
      if (!ok) return;
      loadStatus();
      timers.push(setInterval(function () {
        if ($("tab-ctrl").classList.contains("active") && document.visibilityState === "visible") {
          loadStatus(true);
        }
      }, 6000));
    }).catch(function (e) { toast(e.message, true); });
  }

  function initEvents() {
    $("login-btn").onclick = doLogin;
    $("token").onkeydown = function (e) { if (e.key === "Enter") doLogin(); };
    $("power").onclick = togglePower;
    $("btn-light").onclick = toggleLight;
    $("btn-info").onclick = function () { switchTab("set"); };
    $("refresh").onclick = function () {
      var b = $("refresh");
      b.classList.add("spin");
      loadStatus().finally(function () {
        setTimeout(function () { b.classList.remove("spin"); }, 400);
      });
    };

    $("set-boot").onchange = function () { setFlag("boot", this.checked); };
    $("set-adblock").onchange = function () { setFlag("adblock", this.checked); };

    $("btn-reboot").onclick = function () {
      var v = prompt("重启后设备可能丢失 WiFi 配置，需要重新配网。\n确认请输入 REBOOT：");
      if (v !== "REBOOT") return;
      var b = this;
      b.disabled = true;
      api("/api/reboot", { method: "POST", body: { confirm: "REBOOT" } }).then(function () {
        toast("重启指令已发送");
        setTimeout(function () { loadStatus(true); }, 8000);
      }).catch(function (e) { toast(e.message, true); })
        .finally(function () { b.disabled = false; });
    };

    $("dev-select").onchange = function () {
      cur = this.value;
      localStorage.setItem("maoha_dev", cur);
      status = { online: false, state: {}, info: null };
      loadStatus();
    };

    $("btn-raw").onclick = sendRaw;
    $("raw-presets").onclick = function (e) {
      var b = e.target.closest(".chip");
      if (!b) return;
      $("raw-hex").value = PRESETS[+b.dataset.i][1];
    };

    Array.prototype.forEach.call(document.querySelectorAll(".tabbar button"), function (b) {
      b.onclick = function () { switchTab(b.dataset.tab); };
    });

    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible" && token) loadStatus(true);
    });
  }

  function switchTab(name) {
    Array.prototype.forEach.call(document.querySelectorAll(".tab"), function (s) {
      s.classList.toggle("active", s.id === "tab-" + name);
    });
    Array.prototype.forEach.call(document.querySelectorAll(".tabbar button"), function (b) {
      b.classList.toggle("active", b.dataset.tab === name);
    });
    if (name === "data") loadData();
    if (name === "set") loadSettings();
    if (name === "ctrl") loadStatus(true);
  }

  // ---------- 入口 ----------
  initEvents();
  renderPresets();
  if (token) {
    $("app").classList.remove("hide");
    boot();
  } else {
    $("login").classList.remove("hide");
  }
})();
