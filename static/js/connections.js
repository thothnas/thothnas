// Copyright (c) 2026-2027 Aaron Murray
//
// SPDX-License-Identifier: GPL-3.0-only
//
// The table of who is connected (Sharing › Connections, and the Connected
// tabs of the NFS and Samba pages), with a button to end each connection.

function connWhen(v) {
  if (v === null || v === undefined || v === '') return '';
  const d = new Date(typeof v === 'number' ? v * 1000 : v);
  return isNaN(d) ? String(v) : d.toLocaleString(TN_I18N.lang, { dateStyle: 'short', timeStyle: 'short' });
}

// What ending one means, per service: the warning to confirm
function connConfirm(c, target) {
  const who = c.user || c.address;
  switch (c.service) {
    case 'nfs': return _('Disconnect {address}? Its open files and locks are dropped. It connects again by itself as long as the export allows it.', { address: c.address });
    case 'samba': return _('Disconnect {who} at {address}? Files open on it are closed, and unsaved changes in them may be lost. The device connects again when the share is next used.', { who, address: c.address });
    case 'ssh':
    case 'sftp': return _('End the session of {who} from {address}? Anything running in it stops.', { who, address: c.address });
    case 'iscsi': return _('Disconnect {initiator} from {target}? Writes in progress may be lost, and it connects again by itself as long as the target allows it.', { initiator: c.user, target });
  }
  return _('Disconnect {address}?', { address: c.address });
}

// Render opts.rows into opts.tbody. opts.services comes with the list;
// opts.showService adds the service column; opts.reload runs after a disconnect.
function renderConnections(opts) {
  const { tbody, rows, services, showService, reload } = opts;
  const names = Object.fromEntries(services.map(s => [s.id, s.name]));
  const cols = showService ? 6 : 5;
  if (!rows.length) {
    const on = services.filter(s => s.running);
    const msg = !on.length
      ? (services.length === 1 ? _('{service} is off.', { service: services[0].name }) : _('None of the sharing services is running.'))
      : _('Nobody is connected.');
    tbody.innerHTML = `<tr><td colspan="${cols}" class="text-muted">${esc(msg)}</td></tr>`;
    return;
  }
  tbody.innerHTML = '';
  rows.forEach(c => {
    const tr = document.createElement('tr');
    const user = c.user ? `<span translate="no">${esc(c.user)}</span>`
      : c.guest ? esc(_('guest')) : '<span class="text-muted">–</span>';
    const badges = [c.detail ? `<span class="badge badge-muted" translate="no">${esc(c.detail)}</span>` : '',
      c.encrypted ? `<span class="badge badge-success">${esc(_('encrypted'))}</span>` : ''].filter(Boolean).join(' ');
    const files = c.file_count ? `<details class="text-sm mt-1"><summary>${esc(_n('{n} open file', '{n} open files', c.file_count))}</summary>
        <div class="font-mono text-sm" translate="no" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(c.files.join('\n'))}${
          c.file_count > c.files.length ? `\n${esc(_('…and {n} more', { n: c.file_count - c.files.length }))}` : ''}</div></details>` : '';
    const what = c.what.length ? `<span translate="no">${esc(c.what.join(', '))}</span>` : '';
    tr.innerHTML = (showService ? `<td translate="no">${esc(names[c.service] || c.service)}</td>` : '')
      + `<td>${user}</td>
      <td><span class="font-mono text-sm" translate="no">${esc(c.address)}</span>${c.client ? `<div class="text-sm text-muted" translate="no">${esc(c.client)}</div>` : ''}</td>
      <td>${badges}${what ? `<div class="text-sm">${what}</div>` : ''}${files}</td>
      <td class="text-sm">${esc(connWhen(c.since))}</td>
      <td><div class="row-actions">${c.can_disconnect
        ? `<button class="btn btn-sm btn-danger needs-manage"><i class="fa fa-plug-circle-xmark"></i> ${esc(_('Disconnect'))}</button>`
        : `<span class="text-muted" title="${esc(_("This kind of connection can't be ended from here."))}"><i class="fa fa-circle-info"></i></span>`}</div></td>`;
    const btn = tr.querySelector('button');
    if (btn) btn.onclick = async () => {
      if (!await confirmDialog({ ask: connConfirm(c, c.what.join(', ')), confirm: _('Disconnect') })) return;
      try {
        await post('/connections/api/disconnect', { service: c.service, id: c.id });
        showToast(_('Disconnected.'), 'success');
      } catch (e) { showToast(e.message, 'error'); }
      if (reload) reload();
    };
    tbody.appendChild(tr);
  });
}

// Fetch one service's connections (or all of them) and render them
async function loadConnections(opts) {
  let r;
  try { r = await get('/connections/api/list' + (opts.service ? `?service=${encodeURIComponent(opts.service)}` : '')); }
  catch (e) { showToast(e.message, 'error'); return null; }
  const rows = opts.filter ? r.connections.filter(opts.filter) : r.connections;
  renderConnections({ ...opts, rows, services: r.services });
  return r;
}
