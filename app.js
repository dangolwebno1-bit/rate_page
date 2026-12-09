'use strict';
/* 금리표 사이트
 * data.enc.json : 휴대폰 버튼이 암호화해 올린 전체 금리표 → 비밀번호로만 풀림
 * 암호 방식은 shortcut/update.js 와 짝 (PBKDF2-SHA256 키 → HMAC-SHA256 카운터 XOR + HMAC 태그)
 */
(function () {
  const $ = s => document.querySelector(s);
  const enc = new TextEncoder();
  const SKEY = 'rp_session';   // 이 탭을 닫으면 사라짐
  const ITER = 600000;

  const BANKS = [['kb', '국민'], ['shinhan', '신한'], ['hana', '하나'], ['woori', '우리'], ['nh', '농협'], ['ibk', '기업']];
  const M_COLS = [
    ['3개월<br>변동', ['3개월']], ['6개월<br>변동', ['6개월']], ['12개월<br>변동', ['1년', '12개월']],
    ['5년<br>혼합', ['5년혼합']], ['5년<br>주기', ['5년주기']], ['10년<br>주기', ['10년주기', '10년고정']],
  ];
  const J_COLS = [['3개월<br>변동', ['3개월']], ['6개월<br>변동', ['6개월']], ['12개월<br>변동', ['1년']], ['2년<br>고정', ['2년']]];
  const GUAR = [['hf', 'HF', '한국주택금융공사'], ['hug', 'HUG', '주택도시보증공사'], ['sgi', 'SGI', '서울보증보험']];

  // ---------- 암호 ----------
  const hex = buf => Array.from(new Uint8Array(buf), x => x.toString(16).padStart(2, '0')).join('');
  async function hmac(keyStr, msg) {
    const k = await crypto.subtle.importKey('raw', enc.encode(keyStr), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
  }
  async function deriveKey(pw, salt, iter) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
    return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: iter }, base, 256));
  }
  function safeEqual(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
  async function openBox(box, k) {   // 틀린 키면 null
    const encKey = hex(await hmac(k, 'enc')), macKey = hex(await hmac(k, 'mac'));
    if (!safeEqual(hex(await hmac(macKey, box.nonce + ':' + box.ct)), box.tag)) return null;
    const ct = Uint8Array.from(atob(box.ct), c => c.charCodeAt(0));
    const pt = new Uint8Array(ct.length);
    for (let i = 0, blk = 0; i < ct.length; blk++) {
      const ks = await hmac(encKey, box.nonce + ':' + blk);
      for (let j = 0; j < 32 && i < ct.length; j++, i++) pt[i] = ct[i] ^ ks[j];
    }
    return JSON.parse(new TextDecoder().decode(pt));
  }

  // ---------- 화면 전환 ----------
  function show(id) { ['lock', 'setup', 'main'].forEach(v => { $('#' + v).hidden = v !== id; }); }

  async function fetchBox() {
    const r = await fetch('data.enc.json', { cache: 'no-store' });
    if (r.status === 404) throw new Error('아직 저장된 금리가 없습니다. 휴대폰 버튼을 먼저 눌러 주세요.');
    if (!r.ok) throw new Error('금리를 불러오지 못했습니다 (' + r.status + ')');
    return r.json();
  }

  let fails = 0;
  $('#lockForm').addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('#unlockBtn'), msg = $('#lockMsg');
    btn.disabled = true; msg.textContent = '';
    try {
      if (fails > 2) await new Promise(r => setTimeout(r, Math.min(fails, 10) * 1000));   // 연속 실패 시 점점 느리게
      const box = await fetchBox();
      const k = await deriveKey($('#pw').value, box.salt, box.iter);
      const data = await openBox(box, k);
      if (!data) { fails++; msg.textContent = '비밀번호가 틀렸습니다.'; return; }
      fails = 0; $('#pw').value = '';
      try { sessionStorage.setItem(SKEY, box.salt + '$' + k); } catch (_) {}
      render(data); show('main');
    } catch (err) { msg.textContent = err.message; }
    finally { btn.disabled = false; }
  });

  $('#lockBtn').addEventListener('click', () => {
    try { sessionStorage.removeItem(SKEY); } catch (_) {}
    $('#mortTable').innerHTML = ''; $('#p-jeonse').innerHTML = '';
    show('lock');
  });
  $('#toSetup').addEventListener('click', () => { show('setup'); });
  $('#toLock').addEventListener('click', () => { $('#codeBox').hidden = true; $('#code').value = ''; show('lock'); });

  // ---------- 처음 설정 ----------
  $('#setupForm').addEventListener('submit', async e => {
    e.preventDefault();
    const p1 = $('#pw1').value, p2 = $('#pw2').value, msg = $('#setupMsg'), btn = $('#setupBtn');
    msg.textContent = '';
    if (p1.length < 10) { msg.textContent = '10자 이상으로 정해 주세요.'; return; }
    if (p1 !== p2) { msg.textContent = '두 비밀번호가 다릅니다.'; return; }
    btn.disabled = true; btn.textContent = '만드는 중…';
    try {
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      const k = await deriveKey(p1, salt, ITER);
      $('#code').value = 'v1$' + salt + '$' + ITER + '$' + k;
      $('#codeBox').hidden = false; $('#pw1').value = ''; $('#pw2').value = '';
    } catch (err) { msg.textContent = '만들기 실패: ' + err.message; }
    finally { btn.disabled = false; btn.textContent = '설정 코드 만들기'; }
  });
  $('#copyBtn').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('#code').value); $('#copyBtn').textContent = '복사됨'; }
    catch (_) { $('#code').select(); document.execCommand('copy'); $('#copyBtn').textContent = '복사됨'; }
    setTimeout(() => { $('#copyBtn').textContent = '복사'; }, 1500);
  });

  // ---------- 금리표 ----------
  const pick = (row, srcs) => { if (!row) return null; for (const s of srcs) if (typeof row[s] === 'number') return { v: row[s], src: s }; return null; };
  const fmtDay = s => { const d = new Date(s + 'T00:00:00'); return s.replace(/-/g, '.') + ' (' + '일월화수목금토'[d.getDay()] + ')'; };

  function table(cols, rows, asof) {
    const mins = cols.map((_, i) => { const n = rows.map(r => r.vals[i]).filter(x => x != null); return n.length > 1 ? Math.min(...n) : null; });
    let h = '<table><thead><tr><th class="bk">은행</th>' + cols.map(c => '<th>' + c[0] + '</th>').join('') + '</tr></thead><tbody>';
    rows.forEach(r => {
      h += '<tr><td class="bk"><i class="c-' + r.id + '"></i>' + r.name + (r.asof && r.asof !== asof ? '<sup>*</sup>' : '') + '</td>';
      r.vals.forEach((v, i) => { h += v == null ? '<td class="na">–</td>' : '<td' + (v === mins[i] ? ' class="best"' : '') + '>' + v.toFixed(2) + '</td>'; });
      h += '</tr>';
    });
    return h + '</tbody></table>';
  }

  let DATA = null, ROW = '매매';
  function renderMort() {
    const notes = new Set();
    const rows = BANKS.map(([id, name]) => {
      const b = DATA.mort[id] || {};
      return { id, name, asof: b.asof, vals: M_COLS.map(([, srcs], ci) => {
        const p = pick(b[ROW], srcs);
        if (p && ci === 5 && p.src !== '10년주기') notes.add(name + '은행 10년 값은 원본 표기 "' + p.src + '"');
        return p ? p.v : null;
      }) };
    });
    $('#mortSub').textContent = ROW + ' · 연 %';
    $('#mortTable').innerHTML = table(M_COLS, rows, DATA.asof);
    return [...notes];
  }

  function render(data) {
    DATA = data;
    $('#asof').textContent = fmtDay(data.asof);
    const u = new Date(data.updated);
    $('#updated').textContent = String(u.getHours()).padStart(2, '0') + ':' + String(u.getMinutes()).padStart(2, '0') + ' 수집';
    const mNotes = renderMort();
    $('#p-jeonse').innerHTML = GUAR.map(([g, nm, full]) => {
      const rows = BANKS.map(([id, name]) => { const b = DATA.jeonse[id] || {}; return { id, name, asof: b.asof, vals: J_COLS.map(([, s]) => { const p = pick(b[g], s); return p ? p.v : null; }) }; });
      return '<div class="card"><h2>' + nm + '<em>' + full + ' · 연 %</em></h2>' + table(J_COLS, rows, DATA.asof) + '</div>';
    }).join('');
    const stale = BANKS.some(([id]) => (DATA.mort[id] && DATA.mort[id].asof !== DATA.asof) || (DATA.jeonse[id] && DATA.jeonse[id].asof !== DATA.asof));
    $('#foot').innerHTML = '<b>빨간 숫자</b> = 해당 상품 최저 금리 · – = 원본에 금리 없음<br>'
      + (stale ? '<span class="old">* 오늘 금리가 아직 안 올라와 지난 금리를 보여주는 은행</span><br>' : '')
      + mNotes.concat(data.notes || []).map(s => s.replace(/</g, '&lt;') + '<br>').join('')
      + '출처: findsr.kr';
  }

  document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.toggle('on', x === t));
    $('#p-mort').hidden = t.dataset.tab !== 'mort'; $('#p-jeonse').hidden = t.dataset.tab !== 'jeonse';
  }));
  document.querySelectorAll('.seg button').forEach(b => b.addEventListener('click', () => {
    document.querySelectorAll('.seg button').forEach(x => x.classList.toggle('on', x === b));
    ROW = b.dataset.row; if (DATA) renderMort();
  }));

  // 같은 탭에서 새로고침하면 다시 묻지 않음 (탭을 닫으면 잠김)
  (async () => {
    let s = null; try { s = sessionStorage.getItem(SKEY); } catch (_) {}
    if (!s) return show('lock');
    try {
      const box = await fetchBox(), [salt, k] = s.split('$');
      const data = salt === box.salt ? await openBox(box, k) : null;
      if (data) { render(data); show('main'); } else { sessionStorage.removeItem(SKEY); show('lock'); }
    } catch (_) { show('lock'); }
  })();
})();
