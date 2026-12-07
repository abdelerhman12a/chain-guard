/* CSV for the portfolio export. Kept in its own file so tests/csv.mjs can run it. */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.ChainGuardCsv = api;
})(typeof window !== 'undefined' ? window : null, function () {
  'use strict';

  function cell(v) {
    return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  }

  var HEAD = ['domain', 'verdict', 'headline', 'p256_ca_certificates', 'trust', 'leaf_expires', 'ca_certificates_read', 'checked_at'];

  function of(rows) {
    var out = [HEAD.map(cell).join(',')];
    rows.forEach(function (r) {
      out.push([
        r.domain,
        r.risk || 'error',
        r.headline || r.error || '',
        (r.p256 || []).join('; '),
        r.trust || '',
        r.expires || '',
        r.caCount == null ? '' : r.caCount,
        r.checkedAt || ''
      ].map(cell).join(','));
    });
    return out.join('\r\n') + '\r\n';
  }

  return { of: of, cell: cell, HEAD: HEAD };
});
