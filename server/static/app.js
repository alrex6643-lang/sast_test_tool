// [솔리데오] 보안 취약점 자동점검 서버 — 화면 보조 (외부 라이브러리 없음)
(function () {
  "use strict";
  // 확인이 필요한 버튼 (data-confirm)
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button[data-confirm]");
    if (b && !window.confirm(b.getAttribute("data-confirm"))) { ev.preventDefault(); ev.stopPropagation(); }
  }, true);
  // 발견 항목 상세 펼치기 (data-toggle)
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest("a[data-toggle]");
    if (!a) return;
    ev.preventDefault();
    var d = document.getElementById(a.getAttribute("data-toggle"));
    if (d) d.hidden = !d.hidden;
  });
  // 팝업(모달): .auto 는 브라우저 세션당 한 번 자동으로 열고, [data-close] · 바탕 클릭 · Esc 로 닫는다
  document.querySelectorAll(".modal.auto").forEach(function (m) {
    var key = "modal-seen-" + m.id;
    try { if (!sessionStorage.getItem(key)) { m.classList.add("open"); sessionStorage.setItem(key, "1"); } } catch (e) { m.classList.add("open"); }
  });
  // 열기/닫기는 CSS :target 이 아니라 클래스로만 다룬다 — replaceState 로 해시를 지워도 :target 이 다시 계산되지 않아 팝업이 안 닫히던 문제(v6.5) 해결
  function openModal(m) { m.classList.remove("closed"); m.classList.add("open"); }
  function closeModal(m) { m.classList.remove("open"); m.classList.add("closed"); if (location.hash === "#" + m.id) { history.replaceState(null, "", location.pathname + location.search); } }
  document.addEventListener("click", function (ev) {
    var c = ev.target.closest("[data-close]");
    if (c) { ev.preventDefault(); var m = c.closest(".modal"); if (m) closeModal(m); return; }
    var o = ev.target.closest("a[href^='#']");
    if (o && o.getAttribute("href").length > 1) {
      var t = document.getElementById(o.getAttribute("href").slice(1));
      if (t && t.classList.contains("modal")) { ev.preventDefault(); openModal(t); return; }
    }
    if (ev.target.classList && ev.target.classList.contains("modal")) closeModal(ev.target);
  });
  function openByHash() { if (location.hash.length > 1) { var h = document.getElementById(location.hash.slice(1)); if (h && h.classList.contains("modal")) openModal(h); } }
  openByHash();
  window.addEventListener("hashchange", openByHash);
  document.addEventListener("keydown", function (ev) { if (ev.key === "Escape") document.querySelectorAll(".modal").forEach(closeModal); });
  // 폴더 찾기(서버 PC 폴더 탐색 · /scan/browse) — v6.5
  (function () {
    var picker = document.getElementById("folder-picker");
    if (!picker) return;
    var list = document.getElementById("fp-list"), pathEl = document.getElementById("fp-path"), cur = "", parent = "", targetId = "target";
    function msg(cls, t) { while (list.firstChild) list.removeChild(list.firstChild); var p = document.createElement("p"); p.className = cls; p.textContent = t; list.appendChild(p); }
    function load(p) {
      msg("muted", "불러오는 중…");
      fetch("/scan/browse?path=" + encodeURIComponent(p || ""), { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (d) {
        if (!d.ok) { msg("err-text", d.error || "읽을 수 없습니다"); return; }
        cur = d.path || ""; parent = d.parent || "";
        pathEl.textContent = d.root ? "허용 루트 (점검할 수 있는 최상위 폴더)" : cur;
        if (!d.items.length) { msg("muted", "하위 폴더가 없습니다. [이 폴더 선택] 을 누르세요."); return; }
        while (list.firstChild) list.removeChild(list.firstChild);
        d.items.forEach(function (it) {                       // DOM 으로만 만든다 (innerHTML 없음 - 서버가 준 이름도 텍스트로만)
          var a = document.createElement("a"); a.href = "#"; a.className = "fp-item" + (it.dir ? "" : " zip");
          a.setAttribute("data-path", String(it.path)); a.setAttribute("data-dir", it.dir ? "1" : "0");
          a.textContent = (it.dir ? "📁 " : "🗜 ") + String(it.name);
          list.appendChild(a);
        });
      }).catch(function () { msg("err-text", "서버와 통신하지 못했습니다."); });
    }
    document.addEventListener("click", function (ev) {
      var o = ev.target.closest("[data-pick]");
      if (o) { targetId = o.getAttribute("data-pick") || "target"; var t0 = document.getElementById(targetId); load(t0 && t0.value ? t0.value : ""); return; }
      var it = ev.target.closest(".fp-item");
      if (it) {
        ev.preventDefault();
        if (it.getAttribute("data-dir") === "1") { load(it.getAttribute("data-path")); }
        else { var t1 = document.getElementById(targetId); if (t1) t1.value = it.getAttribute("data-path"); closeModal(picker); }
        return;
      }
      if (ev.target.id === "fp-up") { ev.preventDefault(); load(parent); return; }
      if (ev.target.id === "fp-choose") { ev.preventDefault(); var t2 = document.getElementById(targetId); if (t2 && cur) { t2.value = cur; closeModal(picker); } return; }
    });
  })();
  // 실시간 알림(토스트) — 3초마다 /ui/events 를 가져와 오른쪽 위에 띄운다 (클라이언트 점검·결과 수신 · 작업 진행/완료) — v6.6
  (function () {
    var box = document.getElementById("toasts");
    if (!box || !document.body.dataset.evseq) return;
    var seq = parseInt(document.body.dataset.evseq, 10) || 0;
    try { var saved = parseInt(sessionStorage.getItem("evseq") || "0", 10); if (saved > seq) seq = saved; } catch (e) { console.debug("evseq", e); }
    var byKey = {};
    function remove(el) { if (!el || !el.parentNode) return; el.classList.add("out"); setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 250); }
    function show(ev) {
      var el = ev.key && byKey[ev.key];
      if (!el) { el = document.createElement("div"); el.className = "toast"; box.appendChild(el); if (ev.key) byKey[ev.key] = el; }
      el.className = "toast " + (ev.level || "info") + (ev.sticky ? " sticky" : "");
      while (el.firstChild) el.removeChild(el.firstChild);
      var t = document.createElement("span"); t.className = "t-time"; t.textContent = ev.at || ""; el.appendChild(t);
      var m = document.createElement(ev.link ? "a" : "span"); m.className = "t-msg"; m.textContent = ev.text || ""; if (ev.link) m.href = ev.link; el.appendChild(m);
      var x = document.createElement("button"); x.type = "button"; x.className = "t-close"; x.setAttribute("aria-label", "알림 닫기"); x.textContent = "×";
      x.addEventListener("click", function () { remove(el); if (ev.key) delete byKey[ev.key]; }); el.appendChild(x);
      if (el._timer) clearTimeout(el._timer);
      if (!ev.sticky) el._timer = setTimeout(function () { remove(el); if (ev.key) delete byKey[ev.key]; }, ev.level === "err" ? 20000 : 9000);
      while (box.children.length > 5) box.removeChild(box.firstChild);
    }
    function poll() {
      fetch("/ui/events?since=" + seq, { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
        if (!d || !d.ok) return;
        (d.events || []).forEach(show);
        seq = d.seq || seq;
        try { sessionStorage.setItem("evseq", String(seq)); } catch (e) { console.debug("evseq", e); }
      }).catch(function (e) { console.debug("events", e); });
    }
    setInterval(poll, 3000);
    poll();
  })();
  // 프로필(룰셋) 편집 — v6.7: 영역별 묶음 · 가이드·그룹별 켬/끔 · 적용 여부 실시간 미리보기
  (function () {
    var pf = document.getElementById("pf");
    if (!pf || pf.tagName !== "FORM") return;          // 읽기 전용(조회 권한)은 서버가 계산한 값을 그대로 둔다
    var mode = pf.getAttribute("data-mode") || "list";
    var setText = function (el, v) { if (el) el.textContent = String(v); };
    var recount = function () {
      var total = 0;
      pf.querySelectorAll(".pf-group").forEach(function (g) {
        var n = 0;
        if (mode === "group") { g.querySelectorAll(".pf-st.on").forEach(function () { n++; }); }
        else { g.querySelectorAll("input[name=ids]:checked").forEach(function () { n++; }); }
        setText(g.querySelector(".pf-gcount"), n); total += n;
      });
      setText(document.getElementById("pf-count"), total);
    };
    var axisOn = function (key) {
      var out = {}; pf.querySelectorAll("input[data-axis=" + key + "]:checked").forEach(function (c) { out[c.value] = true; }); return out;
    };
    var previewItems = function () {                 // 가이드형 · 스패로우형: 체크된 항목의 대응 규칙 합집합 + 정밀 옵션
      var strict = document.getElementById("pf-strict"), noinfo = document.getElementById("pf-noinfo");
      var st = strict && strict.checked, ni = noinfo && noinfo.checked, all = {};
      pf.querySelectorAll("tr[data-rules]").forEach(function (tr) {
        var cb = tr.querySelector("input[type=checkbox]"); var n = 0;
        (tr.getAttribute("data-rules") || "").split(",").forEach(function (x) {
          if (!x) return; var p = x.split(":"); var ok = !(st && p[1] !== "확정") && !(ni && p[2] === "정보");
          if (ok && cb && cb.checked) { all[p[0]] = true; n++; }
        });
        var s = tr.querySelector(".pf-st"); if (s) { s.textContent = String(n); s.className = "pf-st " + (n ? "on" : "off"); }
      });
      setText(document.getElementById("pf-count"), Object.keys(all).length);
    };
    var preview = function () {
      if (mode === "guide" || mode === "sparrow") { previewItems(); return; }
      if (mode !== "group") { recount(); return; }
      var G = axisOn("guidelines"), C = axisOn("categories"), S = axisOn("severities"), F = axisOn("confidences");
      pf.querySelectorAll("tr[data-c]").forEach(function (tr) {
        var gl = (tr.getAttribute("data-g") || "").split(",").filter(function (x) { return x; });
        var on = (gl.length === 0 || gl.some(function (x) { return G[x]; })) && C[tr.getAttribute("data-c")] && S[tr.getAttribute("data-s")] && F[tr.getAttribute("data-f")];
        var sel = tr.querySelector("select.pf-ov");
        if (sel && sel.value === "on") on = true;
        if (sel && sel.value === "off") on = false;
        var st = tr.querySelector(".pf-st");
        if (st) { st.textContent = on ? "적용" : "제외"; st.className = "pf-st " + (on ? "on" : "off"); }
      });
      recount();
    };
    document.querySelectorAll("[data-check]").forEach(function (b) {
      b.addEventListener("click", function () {
        var on = b.getAttribute("data-check") === "1";
        pf.querySelectorAll("input[name=ids]").forEach(function (c) { c.checked = on; });
        preview();
      });
    });
    pf.querySelectorAll("[data-check-group]").forEach(function (b) {
      b.addEventListener("click", function () {
        var on = b.getAttribute("data-on") === "1";
        var g = b.closest(".pf-group");
        if (g) g.querySelectorAll("input[name=ids]").forEach(function (c) { c.checked = on; });
        preview();
      });
    });
    pf.querySelectorAll("[data-axis-all]").forEach(function (b) {
      b.addEventListener("click", function () {
        var on = b.getAttribute("data-on") === "1";
        pf.querySelectorAll("input[data-axis=" + b.getAttribute("data-axis-all") + "]").forEach(function (c) { c.checked = on; });
        preview();
      });
    });
    pf.querySelectorAll("[data-item-all]").forEach(function (b) {
      b.addEventListener("click", function () {
        var on = b.getAttribute("data-item-all") === "1";
        pf.querySelectorAll("tr[data-rules] input[type=checkbox]").forEach(function (c) { c.checked = on; });
        preview();
      });
    });
    pf.querySelectorAll("[data-item-detected]").forEach(function (b) {
      b.addEventListener("click", function () {
        pf.querySelectorAll("tr[data-rules] input[type=checkbox]").forEach(function (c) { c.checked = c.getAttribute("data-detected") === "1"; });
        preview();
      });
    });
    pf.addEventListener("change", function (ev) {
      var t = ev.target;
      if (t && (t.matches("input[data-axis]") || t.matches("select.pf-ov") || t.matches("input[name=ids]") || t.matches("tr[data-rules] input[type=checkbox]") || t.id === "pf-strict" || t.id === "pf-noinfo")) preview();
    });
    preview();
  })();
  // ZIP 끌어다 놓기(.drop) — 파일 선택 창을 거치지 않고 input.files 에 넣는다 (Windows 파일 선택 창 오류 우회)
  document.querySelectorAll(".drop").forEach(function (box) {
    var input = box.querySelector("input[type=file]"); var name = box.querySelector(".drop-name");
    if (!input) return;
    var show = function () { if (name) name.textContent = input.files && input.files.length ? "선택됨: " + input.files[0].name + " (" + Math.round(input.files[0].size / 1024) + " KB)" : ""; };
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (evn) { box.addEventListener(evn, function (ev) { ev.preventDefault(); box.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (evn) { box.addEventListener(evn, function (ev) { ev.preventDefault(); box.classList.remove("over"); }); });
    box.addEventListener("drop", function (ev) {
      var f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (!f) return;
      if (!/\.zip$/i.test(f.name)) { if (name) name.textContent = "ZIP 파일만 올릴 수 있습니다: " + f.name; return; }
      try { var dt = new DataTransfer(); dt.items.add(f); input.files = dt.files; show(); }
      catch (e) { if (name) name.textContent = "이 브라우저는 끌어다 놓기를 지원하지 않습니다. [파일 선택] 을 눌러 주세요."; }
    });
  });
  // 도움말(!) — 키보드 접근: Enter 로 열고 Esc 로 닫기
  document.querySelectorAll(".help").forEach(function (h) {
    h.setAttribute("role", "button"); h.setAttribute("aria-label", "도움말");
  });
  // 상세 행(빈 칸 6개)이 표 구조를 깨지 않도록 colspan 처리
  document.querySelectorAll("table.findings tbody tr").forEach(function (tr) {
    var d = tr.querySelector("td .detail");
    if (d) { var td = d.parentElement; td.colSpan = tr.children.length; while (td.nextSibling) tr.removeChild(td.nextSibling); if (d.hidden) tr.style.display = "none"; }
    var g = tr.querySelector("td .grp");
    if (g) { var tg = g.parentElement; tg.colSpan = tr.children.length; while (tg.nextSibling) tr.removeChild(tg.nextSibling); tg.style.background = "#fff"; }
  });
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest("a[data-toggle]");
    if (!a) return;
    var d = document.getElementById(a.getAttribute("data-toggle"));
    if (d) { var tr = d.closest("tr"); if (tr) tr.style.display = d.hidden ? "none" : ""; }
  });
})();

// v7.0 AI 도우미 — 오른쪽 확장 봇창 (대화는 이 브라우저 sessionStorage 에만 · 서버에는 질문과 앞 3턴만 전송)
(function () {
  var box = document.getElementById("aibot"), fab = document.getElementById("aibot-fab");
  if (!box || !fab) return;
  var log = document.getElementById("aibot-log"), q = document.getElementById("aibot-q"), send = document.getElementById("aibot-send");
  var prov = document.getElementById("aibot-prov"), enabled = box.getAttribute("data-enabled") === "1";
  var hist = [];
  try { hist = JSON.parse(sessionStorage.getItem("aibot.hist") || "[]"); } catch (e) { hist = []; }
  var save = function () { try { sessionStorage.setItem("aibot.hist", JSON.stringify(hist.slice(-20))); } catch (e) { console.debug("aibot.save", e); } };
  var render = function (el, text) {        // 아주 가벼운 마크다운: ```코드``` · `코드` — DOM 노드로만 만든다(innerHTML 사용 안 함)
    var parts = String(text).split(/```/);
    for (var i = 0; i < parts.length; i++) {
      if (i % 2 === 1) { var pre = document.createElement("pre"); pre.textContent = parts[i].replace(/^\w*\n/, ""); el.appendChild(pre); continue; }
      var segs = parts[i].split(/`([^`\n]+)`/);
      for (var k = 0; k < segs.length; k++) {
        if (k % 2 === 1) { var c = document.createElement("code"); c.textContent = segs[k]; el.appendChild(c); }
        else if (segs[k]) { el.appendChild(document.createTextNode(segs[k])); }
      }
    }
  };
  var add = function (role, text, meta) {
    var d = document.createElement("div"); d.className = "aibot-msg " + role;
    if (role === "bot") { render(d, text); } else { d.textContent = text; }
    if (meta) { var m = document.createElement("span"); m.className = "meta"; m.textContent = meta; d.appendChild(m); }
    log.appendChild(d); log.scrollTop = log.scrollHeight; return d;
  };
  hist.forEach(function (h) { add(h.role === "user" ? "user" : "bot", h.content); });
  var open = function (on) {
    box.classList.toggle("closed", !on); document.body.classList.toggle("aibot-open", on);
    fab.classList.toggle("hidden", on); fab.setAttribute("aria-expanded", on ? "true" : "false");
    try { sessionStorage.setItem("aibot.open", on ? "1" : "0"); } catch (e) { console.debug("aibot.open", e); }
    if (on) { q.focus(); log.scrollTop = log.scrollHeight; }
  };
  fab.addEventListener("click", function () { open(true); });
  document.getElementById("aibot-close").addEventListener("click", function () { open(false); });
  document.getElementById("aibot-clear").addEventListener("click", function () { hist = []; save(); log.innerHTML = ""; });
  var busy = false;
  var ask = function () {
    var text = (q.value || "").trim();
    if (!text || busy) return;
    if (!enabled) { add("err", "AI 연동이 꺼져 있습니다. [AI 연동] 메뉴에서 시스템 관리자가 켤 수 있습니다."); return; }
    q.value = ""; add("user", text); hist.push({ role: "user", content: text }); save();
    var typing = document.createElement("div"); typing.className = "aibot-typing"; typing.textContent = (prov.options[prov.selectedIndex] || {}).text || "AI"; log.appendChild(typing); log.scrollTop = log.scrollHeight;
    busy = true; send.disabled = true;
    var body = new URLSearchParams();
    body.set("_csrf", box.getAttribute("data-csrf")); body.set("q", text); body.set("provider", prov.value || "");
    body.set("context", box.getAttribute("data-context") || ""); body.set("history", JSON.stringify(hist.slice(-7, -1)));
    fetch("/ai/chat", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString(), credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        typing.remove();
        if (d && d.ok) { add("bot", d.answer, (d.provider_name || d.provider) + " · " + d.model + " · " + d.ms + "ms"); hist.push({ role: "assistant", content: d.answer }); save(); }
        else { add("err", (d && d.error) || "응답을 받지 못했습니다."); }
      })
      .catch(function (e) { typing.remove(); add("err", "서버와 통신하지 못했습니다: " + e); })
      .then(function () { busy = false; send.disabled = false; q.focus(); });
  };
  send.addEventListener("click", ask);
  q.addEventListener("keydown", function (ev) { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); ask(); } });
  try { if (sessionStorage.getItem("aibot.open") === "1") open(true); } catch (e) { console.debug("aibot.restore", e); }
})();
