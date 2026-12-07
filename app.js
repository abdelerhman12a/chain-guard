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

  function check(domain) {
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
          : 'not tested: ' + (kx.error || 'no answer');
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

  /* ---------- batch ---------- */
  var batchGo = $('#batchGo');
  var batchResult = $('#batchResult');

  batchGo.addEventListener('click', function () {
    var list = $('#batchInput').value.split(/[\s,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
    list = list.filter(function (v, i) { return list.indexOf(v) === i; }).slice(0, 12);
    if (!list.length) { batchResult.innerHTML = '<p class="status error">Add at least one domain.</p>'; return; }
    batchGo.disabled = true;
    var rows = [];
    var i = 0;
    function next() {
      if (i >= list.length) {
        var html = '<table><thead><tr><th>Domain</th><th>Result</th><th>P-256 CA</th></tr></thead><tbody>';
        rows.forEach(function (r) {
          html += '<tr><td>' + esc(r.domain) + '</td><td>' + esc(r.label) + '</td><td>' + esc(r.ca) + '</td></tr>';
        });
        html += '</tbody></table>';
        batchResult.innerHTML = html;
        batchGo.disabled = false;
        return;
      }
      var d = list[i++];
      batchResult.innerHTML = '<p class="status">Checking ' + esc(d) + ' (' + i + '/' + list.length + ') ...</p>';
      fetch(API_BASE, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain: d }) })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data && data.ok) {
            rows.push({
              domain: d,
              label: data.verdict.risk === 'breaks' ? 'Breaks 15 Mar 2027' : data.verdict.risk === 'safe' ? 'No P-256 CA' : 'Inconclusive',
              ca: data.verdict.affectedCAs.map(function (c) { return c.cn; }).join(', ') || '-'
            });
          } else {
            rows.push({ domain: d, label: 'Error: ' + ((data && data.error) || 'failed'), ca: '-' });
          }
        })
        .catch(function () { rows.push({ domain: d, label: 'Network error', ca: '-' }); })
        .then(next);
    }
    next();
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

  $('#daysLeft').textContent = daysLeft();
})();
