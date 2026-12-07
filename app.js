/* Chain Guard front end. No build step, no dependencies. */
(function () {
  'use strict';

  // The probe runs on a small serverless function; the page can be hosted anywhere.
  var PROD = 'https://chain-guard-chi.vercel.app';
  var API_BASE = (location.origin === PROD ? '' : PROD) + '/api/check';
  var DEADLINE = Date.UTC(2027, 2, 15);

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function daysLeft() {
    return Math.max(0, Math.ceil((DEADLINE - Date.now()) / 86400000));
  }

  function fmtDate(iso) {
    if (!iso) return '-';
    var d = new Date(iso);
    if (isNaN(d)) return '-';
    return d.toISOString().slice(0, 10);
  }

  /* ---------- tabs ---------- */
  $$('.tab').forEach(function (btn) {
    btn.addEventListener('click', function () {
      $$('.tab').forEach(function (b) { b.classList.remove('is-active'); b.setAttribute('aria-selected', 'false'); });
      btn.classList.add('is-active');
      btn.setAttribute('aria-selected', 'true');
      $$('.panel').forEach(function (p) { p.classList.remove('is-active'); });
      var panel = $('#panel-' + btn.dataset.tab);
      if (panel) panel.classList.add('is-active');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
  });

  /* ---------- check ---------- */
  var statusEl = $('#status');
  var resultEl = $('#result');
  var goBtn = $('#go');

  function setStatus(msg, isError) {
    if (!msg) { statusEl.hidden = true; statusEl.textContent = ''; return; }
    statusEl.hidden = false;
    statusEl.textContent = msg;
    statusEl.className = 'status' + (isError ? ' error' : '');
  }

  function check(domain, asReport) {
    setStatus('Reading the certificate chain for ' + domain + ' ...');
    resultEl.hidden = true;
    goBtn.disabled = true;
    return fetch(API_BASE, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domain: domain })
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data || data.ok !== true) {
          setStatus((data && data.error) ? data.error : 'The check failed. Try again in a moment.', true);
          return;
        }
        setStatus('');
        render(data);
        if (asReport) showReport(data, true);
      })
      .catch(function (err) {
        setStatus('Could not reach the checker (' + (err && err.message ? err.message : 'network error') + ').', true);
      })
      .then(function () { goBtn.disabled = false; });
  }

  function render(data) {
    var v = data.verdict;
    var html = '';
    html += '<div class="verdict ' + esc(v.risk) + '">';
    html += '<span class="badge ' + esc(v.risk) + '">' + (v.risk === 'breaks' ? 'Breaks 15 Mar 2027' : v.risk === 'safe' ? 'No P-256 CA' : 'Inconclusive') + '</span>';
    html += '<h3>' + esc(v.headline) + '</h3>';
    html += '<div class="meta">' + esc(data.domain) + ' &middot; checked ' + esc(fmtDate(data.checkedAt)) +
            ' &middot; <b>' + esc(v.daysLeft) + '</b> days left &middot; ' + esc(v.caCount) + ' CA certificate' + (v.caCount === 1 ? '' : 's') + ' read</div>';
    html += '</div>';

    if (v.trust) {
      if (v.trust.validated) {
        html += '<div class="cert"><div class="row1"><div><div class="cn">Trust</div><div class="role">The chain validates against the public trust store.</div></div><span class="badge safe">ok</span></div></div>';
      } else if (v.trust.rebuiltOk) {
        html += '<div class="cert"><div class="row1"><div><div class="cn">Trust: incomplete chain on the server</div><div class="role">The server did not send every certificate. The chain below was rebuilt from the certificates it did send plus their CA Issuers links, and it does verify up to a root in the public store. Browsers will still have to fetch the missing certificate, and some clients fail.</div></div><span class="badge inconclusive">warning</span></div></div>';
      } else {
        html += '<div class="cert bad"><div class="row1"><div><div class="cn">Trust: this chain does not validate</div><div class="role">' + esc(v.trust.reason || 'the chain did not validate') + '. Browsers reject this chain today, whatever the P-256 answer is.</div></div><span class="badge breaks">untrusted</span></div></div>';
      }
    }

    if (data.keyExchange) {
      var kx = data.keyExchange;
      var kxText = kx.supported === true
        ? 'accepted (TLS 1.3)'
        : kx.supported === false
          ? 'not accepted: ' + (kx.error || 'the server refused the group')
          : 'could not be tested: ' + (kx.error || 'no answer');
      var kxBadge = kx.supported === true ? 'safe' : kx.supported === false ? 'inconclusive' : 'grey';
      html += '<div class="cert"><div class="row1"><div><div class="cn">Key exchange: X25519MLKEM768</div><div class="role">' + esc(kxText) + '</div></div><span class="badge ' + kxBadge + '">' + (kx.supported === true ? 'hybrid PQ' : 'check') + '</span></div></div>';
    }

    if (v.affectedCAs && v.affectedCAs.length) {
      html += '<h4>P-256 CA keys in this chain</h4><ul class="chain">';
      v.affectedCAs.forEach(function (ca) {
        html += '<li class="cert bad"><div class="row1"><div><div class="cn">' + esc(ca.cn) + '</div><div class="role">CA certificate with an ECDSA P-256 key</div></div><span class="badge breaks">P-256</span></div></li>';
      });
      html += '</ul>';
    }

    html += '<h4>What to do</h4><ul class="steps">';
    v.recommendations.forEach(function (r) { html += '<li>' + esc(r) + '</li>'; });
    html += '</ul>';

    html += '<h4>Chain as read from the server</h4><ul class="chain">';
    data.chain.forEach(function (c) {
      var bad = c.isP256CA;
      html += '<li class="cert' + (bad ? ' bad' : '') + '">';
      html += '<div class="row1"><div><div class="cn">' + esc(c.cn || c.subject) + '</div><div class="role">' + esc(c.role) + '</div></div>';
      html += '<span class="badge ' + (bad ? 'breaks' : 'grey') + '">' + esc(c.keyLabel) + '</span></div>';
      html += '<div class="kv">issuer: ' + esc(c.issuer) + '</div>';
      html += '<div class="kv">valid ' + esc(fmtDate(c.validFrom)) + ' to ' + esc(fmtDate(c.validTo)) + (c.selfSigned ? ' &middot; self-signed root' : '') + '</div>';
      html += '</li>';
    });
    html += '</ul>';

    if (data.notes && data.notes.length) {
      html += '<ul class="notes">';
      data.notes.forEach(function (n) { html += '<li>' + esc(n) + '</li>'; });
      html += '</ul>';
    }

    html += '<p><button class="primary" id="makeReport" type="button">One-page report</button></p>';

    if (data.cbom) {
      html += '<h4>Machine-readable output</h4>';
      html += '<p class="lede">A CycloneDX 1.7 cryptographically-relevant bill of materials for this chain, validated against the official 1.7 schema.</p>';
      html += '<button class="primary" id="dlCbom" type="button">Download CBOM (.json)</button>';
    }

    html += '<details><summary>Evidence (raw result)</summary><pre>' + esc(JSON.stringify(data, null, 2)) + '</pre></details>';
    html += '<details><summary>Limits of this check</summary><ul class="notes">';
    data.limits.forEach(function (l) { html += '<li>' + esc(l) + '</li>'; });
    html += '</ul></details>';

    resultEl.innerHTML = html;
    resultEl.hidden = false;
    var mk = document.getElementById('makeReport');
    if (mk) mk.addEventListener('click', function () { showReport(data); });
    var dl = document.getElementById('dlCbom');
    if (dl) {
      dl.addEventListener('click', function () {
        var blob = new Blob([JSON.stringify(data.cbom, null, 2)], { type: 'application/vnd.cyclonedx+json' });
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'cbom-' + data.domain + '.cdx.json';
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      });
    }
    resultEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  $('#checkForm').addEventListener('submit', function (e) {
    e.preventDefault();
    var d = $('#domain').value.trim();
    if (d) check(d);
  });

  $$('.chip').forEach(function (chip) {
    chip.addEventListener('click', function () {
      $('#domain').value = chip.dataset.domain;
      check(chip.dataset.domain);
    });
  });

  /* ---------- one-page report ---------- */
  var reportEl = $('#reportView');
  var panels = $$('.panel');

  function fact(label, value) {
    return '<tr><th scope="row">' + esc(label) + '</th><td>' + value + '</td></tr>';
  }

  function showReport(data, fromLink) {
    var v = data.verdict;
    var caName = data.chain && data.chain[0] && data.chain[0].issuer ? data.chain[0].issuer : 'your certificate authority';
    var leaf = data.chain && data.chain[0] ? data.chain[0] : null;
    var p256 = (v.affectedCAs || []).map(function (c) { return c.cn; });
    var trustText = v.trust
      ? (v.trust.validated
          ? 'validates against the public trust store'
          : (v.trust.rebuiltOk
              ? 'the server does not send every certificate; the chain was rebuilt from CA Issuers links and does verify'
              : 'does not validate: ' + esc(v.trust.reason || 'the chain did not validate')))
      : 'not reported';

    var h = '';
    h += '<div class="report-bar">';
    h += '<button class="primary" id="printReport" type="button">Print or save as PDF</button>';
    h += '<button id="copyReportLink" type="button">Copy link</button>';
    h += '<button id="closeReport" type="button">Back</button>';
    h += '</div>';
    h += '<article class="sheet">';
    h += '<header class="sheet-head"><div class="sheet-brand">Chain Guard</div>';
    h += '<h1>P-256 CA readiness report</h1>';
    h += '<div class="sheet-domain">' + esc(data.domain) + '</div>';
    h += '<div class="sheet-when">Checked ' + esc(new Date(data.checkedAt).toISOString().slice(0, 16).replace('T', ' ') + ' UTC') +
         ' &middot; ' + esc(v.daysLeft) + ' days until 15 March 2027</div></header>';
    h += '<div class="sheet-verdict ' + esc(v.risk) + '"><span class="badge ' + esc(v.risk) + '">' +
         (v.risk === 'breaks' ? 'Breaks 15 Mar 2027' : v.risk === 'safe' ? 'No P-256 CA' : 'Inconclusive') + '</span><p>' + esc(v.headline) + '</p></div>';
    h += '<table class="sheet-facts">';
    h += fact('Verdict', esc(v.risk === 'breaks' ? 'This chain breaks in Chrome on 15 March 2027' : v.risk === 'safe' ? 'No P-256 CA key in this chain' : 'Inconclusive'));
    h += fact('P-256 CA certificate', p256.length ? '<b>yes</b> - ' + esc(p256.join(', ')) : 'none found');
    h += fact('Trust', trustText);
    h += fact('Key exchange (X25519MLKEM768)', esc(data.keyExchange && data.keyExchange.supported === true ? 'accepted' : data.keyExchange && data.keyExchange.supported === false ? 'not accepted: ' + (data.keyExchange.error || 'refused') : 'could not be tested' + (data.keyExchange && data.keyExchange.error ? ': ' + data.keyExchange.error : '')));
    h += fact('Leaf certificate expires', esc(leaf ? fmtDate(leaf.validTo) : '-'));
    h += fact('CA certificates read', esc(v.caCount));
    h += '</table>';
    h += '<h2>What to ask your CA</h2><ol class="asks">';
    v.recommendations.forEach(function (r) { h += '<li>' + esc(r) + '</li>'; });
    h += '</ol>';
    h += '<p class="bywhen"><b>By when:</b> at your next renewal, and no later than 15 March 2027 (Chrome 164 and later).';
    if (leaf && leaf.validTo) h += ' This certificate expires ' + esc(fmtDate(leaf.validTo)) + ', so that renewal is the natural place to ask.';
    h += '</p>';
    h += '<p class="bywhen"><b>Who to ask:</b> ' + esc(caName) + ' (the issuer on the certificate this server sent).</p>';
    h += '<h2>Chain as read from the server</h2><table class="sheet-chain"><thead><tr><th>Certificate</th><th>Role</th><th>Key</th><th>Valid to</th></tr></thead><tbody>';
    data.chain.forEach(function (c) {
      h += '<tr' + (c.isP256CA ? ' class="bad"' : '') + '><td>' + esc(c.cn || c.subject) + '</td><td>' + esc(c.role) + '</td><td>' + esc(c.keyLabel) + '</td><td>' + esc(fmtDate(c.validTo)) + '</td></tr>';
    });
    h += '</tbody></table>';
    h += '<footer class="sheet-foot">Read live from a TLS handshake on ' + esc(fmtDate(data.checkedAt)) + '. Sources: Google Security Blog, 3 Dec 2026; Chrome Root Program notice to the CCADB, 3 Dec 2026. One probe from one location, once; a CDN can serve a different chain elsewhere. Not a compliance opinion.</footer>';
    h += '</article>';

    reportEl.innerHTML = h;
    reportEl.hidden = false;
    panels.forEach(function (p) { p.classList.remove('is-active'); });
    document.body.classList.add('reporting');
    if (!fromLink) {
      try { history.replaceState(null, '', '?report=' + encodeURIComponent(data.domain)); } catch (e) {}
    }
    document.title = data.domain + ' - P-256 CA readiness report';
    $('#printReport').addEventListener('click', function () { window.print(); });
    $('#copyReportLink').addEventListener('click', function () {
      var url = location.origin + location.pathname + '?report=' + encodeURIComponent(data.domain);
      var btn = this;
      function done() { btn.textContent = 'Link copied'; setTimeout(function () { btn.textContent = 'Copy link'; }, 2000); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(url).then(done, function () { window.prompt('Copy this link', url); });
      else window.prompt('Copy this link', url);
    });
    $('#closeReport').addEventListener('click', function () {
      reportEl.hidden = true;
      reportEl.innerHTML = '';
      document.body.classList.remove('reporting');
      try { history.replaceState(null, '', location.pathname); } catch (e) {}
      document.title = 'Chain Guard - P-256 certificate check for 15 March 2027';
      $('#panel-check').classList.add('is-active');
      $$('.tab').forEach(function (b) { var on = b.dataset.tab === 'check'; b.classList.toggle('is-active', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
    });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ---------- portfolio ---------- */
  var PORTFOLIO_MAX = 25;
  var STORE_KEY = 'cg-portfolio';
  var batchGo = $('#batchGo');
  var batchResult = $('#batchResult');
  var batchSummary = $('#batchSummary');
  var batchInput = $('#batchInput');
  var batchCsv = $('#batchCsv');
  var batchClear = $('#batchClear');
  var lastRows = [];

  function parseList(text) {
    var seen = {};
    return text.split(/[\s,;]+/).map(function (s) { return s.trim().toLowerCase(); })
      .filter(function (v) {
        if (!v || seen[v]) return false;
        seen[v] = true;
        return true;
      });
  }

  function loadList() {
    try { return localStorage.getItem(STORE_KEY) || ''; } catch (e) { return ''; }
  }
  function saveList(v) {
    try { localStorage.setItem(STORE_KEY, v); } catch (e) { /* private mode */ }
  }

  // The portfolio column has to agree with the verdict: a hostname mismatch is not
  // an incomplete chain, even though the chain rebuilds fine.
  function trustShort(v) {
    if (!v || !v.trust) return '-';
    var t = v.trust;
    var code = String(t.code || '');
    if (t.validated) return 'validates';
    if (v.risk === 'safe' && t.rebuiltOk) return 'incomplete chain';
    if (/ALTNAME/.test(code)) return 'hostname mismatch';
    if (/EXPIRED/.test(code)) return 'expired';
    if (/SELF_SIGNED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|DEPTH_ZERO/.test(code)) return 'untrusted root';
    if (/UNABLE_TO_GET_ISSUER_CERT/.test(code)) return 'incomplete chain';
    return 'does not validate';
  }

  var csvOf = (window.ChainGuardCsv && window.ChainGuardCsv.of) || function () { return ''; };

  function renderPortfolio(rows) {
    var counts = { breaks: 0, safe: 0, inconclusive: 0, error: 0 };
    rows.forEach(function (r) { counts[r.risk || 'error'] += 1; });
    var parts = [];
    if (counts.breaks) parts.push(counts.breaks + ' break' + (counts.breaks === 1 ? '' : 's') + ' on 15 Mar 2027');
    if (counts.safe) parts.push(counts.safe + ' clear');
    if (counts.inconclusive) parts.push(counts.inconclusive + ' inconclusive');
    if (counts.error) parts.push(counts.error + ' could not be checked');
    batchSummary.hidden = false;
    batchSummary.className = 'status' + (counts.breaks || counts.error ? ' error' : '');
    batchSummary.textContent = rows.length + ' domain' + (rows.length === 1 ? '' : 's') + ': ' + parts.join(' - ') + '.';

    var h = '<div class="tablewrap"><table class="portfolio"><thead><tr><th>Domain</th><th>Verdict</th><th>P-256 CA</th><th>Trust</th><th>Leaf expires</th><th>Report</th></tr></thead><tbody>';
    rows.forEach(function (r) {
      var risk = r.risk || 'error';
      var label = risk === 'breaks' ? 'Breaks' : risk === 'safe' ? 'Clear' : risk === 'inconclusive' ? 'Inconclusive' : 'Error';
      h += '<tr class="' + esc(risk) + '">';
      h += '<td class="dom">' + esc(r.domain) + (r.error ? '<div class="kve">' + esc(r.error) + '</div>' : '') + '</td>';
      h += '<td data-label="Verdict"><span class="badge ' + esc(risk === 'error' ? 'grey' : risk) + '">' + label + '</span></td>';
      h += '<td data-label="P-256 CA">' + (r.p256 && r.p256.length ? esc(r.p256.join(', ')) : '-') + '</td>';
      h += '<td data-label="Trust">' + esc(r.trust || '-') + '</td>';
      h += '<td data-label="Leaf expires">' + esc(r.expires || '-') + '</td>';
      h += '<td data-label="Report">' + (risk === 'error' ? '-' : '<a href="?report=' + encodeURIComponent(r.domain) + '">Open</a>') + '</td>';
      h += '</tr>';
    });
    h += '</tbody></table></div>';
    h += '<p class="fine">Each row was read live, once, from this serverless probe. A CDN can serve a different chain elsewhere. Open a row for the one-page report you can print or send.</p>';
    batchResult.innerHTML = h;
    batchCsv.disabled = !rows.length;
  }

  function runPortfolio(list) {
    var rows = [];
    lastRows = rows;
    batchGo.disabled = true;
    batchCsv.disabled = true;
    batchResult.innerHTML = '';
    batchSummary.hidden = true;
    var i = 0;
    function next() {
      if (i >= list.length) {
        batchGo.disabled = false;
        renderPortfolio(rows);
        return;
      }
      var d = list[i++];
      batchSummary.hidden = false;
      batchSummary.className = 'status';
      batchSummary.textContent = 'Checking ' + d + ' (' + i + ' of ' + list.length + ') ...';
      fetch(API_BASE, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain: d }) })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data && data.ok === true) {
            var v = data.verdict;
            rows.push({
              domain: data.domain || d,
              risk: v.risk,
              headline: v.headline,
              p256: (v.affectedCAs || []).map(function (c) { return c.cn; }),
              trust: trustShort(v),
              expires: data.chain && data.chain[0] ? fmtDate(data.chain[0].validTo) : '',
              caCount: v.caCount,
              checkedAt: data.checkedAt
            });
          } else {
            rows.push({ domain: d, risk: 'error', error: (data && data.error) || 'the check failed' });
          }
        })
        .catch(function (err) {
          rows.push({ domain: d, risk: 'error', error: 'network error' + (err && err.message ? ': ' + err.message : '') });
        })
        .then(next);
    }
    next();
  }

  batchInput.value = loadList();
  batchGo.addEventListener('click', function () {
    var list = parseList(batchInput.value);
    if (!list.length) {
      batchSummary.hidden = false;
      batchSummary.className = 'status error';
      batchSummary.textContent = 'Add at least one domain.';
      return;
    }
    var capped = list.slice(0, PORTFOLIO_MAX);
    var note = list.length > PORTFOLIO_MAX ? 'Only the first ' + PORTFOLIO_MAX + ' domains were checked (the limit per run).' : '';
    saveList(capped.join('\n'));
    runPortfolio(capped);
    if (note) {
      setTimeout(function () {
        var extra = document.createElement('p');
        extra.className = 'fine';
        extra.textContent = note;
        batchResult.appendChild(extra);
      }, 0);
    }
  });

  batchCsv.addEventListener('click', function () {
    if (!lastRows.length) return;
    var blob = new Blob([csvOf(lastRows)], { type: 'text/csv;charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'chain-guard-portfolio-' + new Date().toISOString().slice(0, 10) + '.csv';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  });

  batchClear.addEventListener('click', function () {
    batchInput.value = '';
    saveList('');
    batchResult.innerHTML = '';
    batchSummary.hidden = true;
    batchCsv.disabled = true;
    lastRows = [];
  });

  /* ---------- audit log ---------- */
  var AUDIT = window.CHAIN_GUARD_AUDIT || [];
  var auditEl = $('#auditList');
  if (auditEl && AUDIT.length) {
    var html = '';
    AUDIT.forEach(function (stage) {
      html += '<article class="audit-stage"><h3>' + esc(stage.stage) + '</h3><div class="when">' + esc(stage.when) + '</div><ul>';
      stage.items.forEach(function (item) {
        html += '<li><span class="tag ' + esc(item.tag) + '">' + esc(item.tag) + '</span>' + esc(item.text) + '</li>';
      });
      html += '</ul></article>';
    });
    auditEl.innerHTML = html;
  }

  var reportParam = null;
  try { reportParam = new URLSearchParams(location.search).get('report'); } catch (e) {}
  if (reportParam) {
    $('#domain').value = reportParam;
    check(reportParam, true);
  }

  $('#daysLeft').textContent = daysLeft();
})();
