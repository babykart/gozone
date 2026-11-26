// gozone - PowerDNS Admin Interface

var SUN_SVG = '<svg aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
var MOON_SVG = '<svg aria-hidden="true" viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function updateThemeIcon() {
    var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    var svg = isDark ? MOON_SVG : SUN_SVG;
    var buttons = document.querySelectorAll('.theme-toggle');
    for (var i = 0; i < buttons.length; i++) {
        buttons[i].innerHTML = svg;
    }
}

// storageGet/storageSet wrap localStorage defensively: the storage can be
// unavailable or throw on every access (Safari private mode, blocked cookies,
// quota exhausted, enterprise policies). An unguarded access in the boot
// block used to abort the whole script before initDelegatedListeners ran,
// killing every interaction on the page. Persistence is best-effort: when
// the storage is blocked the UI still works, the preference just does not
// survive navigation.
function storageGet(key) {
    try {
        return localStorage.getItem(key);
    } catch (e) {
        return null;
    }
}

function storageSet(key, value) {
    try {
        localStorage.setItem(key, value);
    } catch (e) {
        /* best-effort persistence only */
    }
}

// Best-effort sessionStorage access (same contract as storageGet/Set): used
// to carry the bulk-delete summary across the page reload so partial-failure
// reasons stay visible on the fresh page.
function sessionGet(key) {
    try {
        return sessionStorage.getItem(key);
    } catch (e) {
        return null;
    }
}

function sessionSet(key, value) {
    try {
        sessionStorage.setItem(key, value);
    } catch (e) {
        /* best-effort persistence only */
    }
}

// replayBulkResult surfaces the bulk-delete summary saved before the reload
// that follows a bulk delete: without it the (possibly partial) result —
// including the failure reasons — vanished before the operator could read
// it. The entry is single-use: removed before showing.
function replayBulkResult() {
    var raw = sessionGet('gozone.bulk-result');
    if (!raw) return;
    try {
        sessionStorage.removeItem('gozone.bulk-result');
    } catch (e) {
        /* best-effort persistence only */
    }
    try {
        var payload = JSON.parse(raw);
        if (payload && payload.message) {
            showNotification(payload.message, payload.type || 'success');
        }
    } catch (e) {
        /* malformed payload: nothing to replay */
    }
}

(function() {
    // Browser-only boot: restore the persisted sidebar state and paint the
    // theme-toggle icon. Both need the <body> DOM that is present once
    // app.js runs at the end of <body>. Guarded so the file also loads inert
    // under Node (unit tests in web/jstest/) where no DOM exists.
    if (typeof document === 'undefined') return;
    var collapsed = storageGet('gozone-sidebar') === 'true';
    if (collapsed) {
        document.body.classList.add('sidebar-collapsed');
    }

    updateThemeIcon();
})();

function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme');
    var next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    storageSet('gozone-theme', next);
    updateThemeIcon();
}

function toggleSidebar() {
    document.body.classList.toggle('sidebar-collapsed');
    var collapsed = document.body.classList.contains('sidebar-collapsed');
    storageSet('gozone-sidebar', collapsed);
}

// generateTSIGSecret fills the key textarea with fresh random bytes, sized to
// the selected algorithm (the digest length is a sensible default for each).
// It no longer force-selects hmac-sha512: the overwrite silently reverted an
// operator's deliberate algorithm choice the moment they clicked Generate.
// The default is only applied when the placeholder is still selected.
function generateTSIGSecret() {
    var algo = document.getElementById('algorithm');
    var byteLen = 64;
    switch (algo ? algo.value : '') {
        case 'hmac-md5':
            byteLen = 16;
            break;
        case 'hmac-sha256':
            byteLen = 32;
            break;
        case 'hmac-sha384':
            byteLen = 48;
            break;
        case 'hmac-sha512':
            byteLen = 64;
            break;
    }
    var bytes = new Uint8Array(byteLen);
    crypto.getRandomValues(bytes);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    var base64 = btoa(binary);
    var keyEl = document.getElementById('key');
    if (keyEl) keyEl.value = base64;
    if (algo && algo.value === '') {
        algo.value = 'hmac-sha512';
    }
}

function editRecordRow(btn) {
    var row = btn.closest('tr');
    toggleEditMode(row, true);
}

function cancelEditRow(btn) {
    var row = btn.closest('tr');
    toggleEditMode(row, false);
    resetRowValues(row);
}

function toggleEditMode(row, editing) {
    var displayEls = row.querySelectorAll('.rv');
    var editEls = row.querySelectorAll('.ev');
    // Toggle a .hidden class (display:none) rather than mutating inline
    // style.display: the edit fields start hidden via the same class, and
    // classList keeps the markup free of inline styles (CSP style-src has no
    // 'unsafe-inline').
    for (var i = 0; i < displayEls.length; i++) displayEls[i].classList.toggle('hidden', editing);
    for (var j = 0; j < editEls.length; j++) editEls[j].classList.toggle('hidden', !editing);
}

function resetRowValues(row) {
    var editContent = row.querySelector('.ev-content');
    var editTTL = row.querySelector('.ev-ttl');
    var editPrio = row.querySelector('.ev-prio');
    var editDisabled = row.querySelector('.ev-disabled');
    var editComments = row.querySelector('.ev-comments');
    var editCommentClear = row.querySelector('.ev-comment-clear-cb');

    var origContent = row.querySelector('.rv-content');
    var origTTL = row.querySelector('.rv-ttl');
    var origPrio = row.querySelector('.rv-prio');
    var origComments = row.querySelector('.rv-comments');

    if (editContent && origContent) editContent.value = origContent.textContent;
    if (editTTL && origTTL) editTTL.value = origTTL.textContent;
    if (editPrio && origPrio) editPrio.value = (origPrio.textContent === '-' ? '0' : origPrio.textContent);
    if (editDisabled) editDisabled.checked = row.getAttribute('data-disabled') === 'true';
    if (editComments && origComments) editComments.value = origComments.textContent;
    if (editCommentClear) editCommentClear.checked = false;
}

// notificationTimer holds the pending auto-hide timeout so a new
// notification cancels the previous one: without this, a message shown
// within 5 seconds of the previous one was hidden early by the earlier
// timer.
var notificationTimer = null;

// showNotification flashes a message in the shared #notification live region.
// Visibility toggles the .hidden class — never inline style.display — per the
// CSP/inline-style convention, and so screen readers register the region
// appearing: a live region that sits in display:none is not announced.
function showNotification(message, type) {
    var el = document.getElementById('notification');
    if (!el) {
        // Fallback for pages without the notification container
        console.error(message);
        return;
    }
    if (notificationTimer !== null) {
        clearTimeout(notificationTimer);
        notificationTimer = null;
    }
    el.textContent = message;
    // Recompose the classes without inline styles: drop the previous type
    // modifier and the hidden state, apply the new type. The base
    // "notification" class is on the element from the template.
    el.classList.remove('notification-success', 'notification-error', 'notification-warning', 'hidden');
    el.classList.add('notification-' + (type || 'error'));
    notificationTimer = setTimeout(function() {
        el.classList.add('hidden');
        el.textContent = '';
        notificationTimer = null;
    }, 5000);
}

// inlineEditFailureMessage picks the most specific error message from a
// failed inline-update response body: a server-provided JSON `error` string,
// a plain-text body verbatim, or a generic fallback carrying the HTTP status.
function inlineEditFailureMessage(status, bodyText) {
    if (bodyText) {
        var trimmed = bodyText.trim();
        if (trimmed.charAt(0) === '{' ) {
            try {
                var parsed = JSON.parse(trimmed);
                if (parsed && typeof parsed.error === 'string' && parsed.error !== '') {
                    return parsed.error;
                }
            } catch (e) { /* not JSON: fall through to the generic message */ }
        } else if (trimmed !== '' && trimmed.charAt(0) !== '[') {
            return trimmed;
        }
    }
    return 'HTTP ' + status;
}

function saveRecordRow(btn) {
    var row = btn.closest('tr');
    var zoneID = row.getAttribute('data-zone-id');
    var csrfToken = row.getAttribute('data-csrf');
    var name = row.getAttribute('data-name');
    var recordType = row.getAttribute('data-type');
    var content = row.querySelector('.ev-content').value.trim();
    var ttl = row.querySelector('.ev-ttl').value;
    var prio = row.querySelector('.ev-prio').value;
    var disabled = row.querySelector('.ev-disabled') ? row.querySelector('.ev-disabled').checked : false;
    var comment = row.querySelector('.ev-comments') ? row.querySelector('.ev-comments').value : '';
    var commentClear = row.querySelector('.ev-comment-clear-cb') ? row.querySelector('.ev-comment-clear-cb').checked : false;

    if (!content) { showNotification('Content is required', 'error'); return; }

    var formData = new URLSearchParams();
    if (csrfToken) formData.append('gorilla.csrf.Token', csrfToken);
    formData.append('name', name);
    formData.append('type', recordType);
    formData.append('content', content);
    formData.append('ttl', ttl);
    formData.append('priority', prio);
    formData.append('disabled', disabled ? 'true' : 'false');
    formData.append('original_content', row.getAttribute('data-original-content'));
    formData.append('original_priority', row.getAttribute('data-original-priority'));
    formData.append('comment', comment);
    if (commentClear) formData.append('comment_clear', '1');

    fetch('/zones/' + encodeURIComponent(zoneID) + '/records/inline-update', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: formData.toString()
    })
    .then(function(resp) {
        if (!resp.ok) {
            return resp.text().then(function(text) {
                if (resp.status === 409) {
                    var conflict = null;
                    try { conflict = JSON.parse(text); } catch (e) { /* non-JSON body */ }
                    // Only the stale-before-image conflict carries reload=true:
                    // the server merged nothing, so reloading shows the
                    // authoritative state. Other 409s on this endpoint (zone
                    // busy, PowerDNS conflicts) keep the operator's edits on
                    // screen and surface their message instead.
                    if (conflict && conflict.reload === 'true') {
                        window.location.reload();
                        return new Promise(function() {});
                    }
                }
                throw new Error(inlineEditFailureMessage(resp.status, text));
            });
        }
        // Session expired: the auth middleware 303-redirects to /login, which
        // fetch follows transparently, so resp is now the HTML login page (200)
        // and resp.json() would throw an opaque "Unexpected token <". Detect the
        // redirect and surface a clear, actionable message instead.
        if (resp.redirected) {
            throw new Error('Session expired. Please reload the page to log in again.');
        }
        var ct = resp.headers.get('Content-Type') || '';
        if (ct.indexOf('application/json') === -1) {
            throw new Error('Unexpected response from server (not JSON).');
        }
        return resp.json();
    })
    .then(function(data) {
        if (!data.success) {
            showNotification('Error: ' + (data.error || 'Unknown error'), 'error');
            return;
        }
        // Resync the row from the server's view of the record: the typed
        // content is not the stored content (trailing dots, TXT quoting,
        // MX/SRV priority split back out). A payload without the saved
        // record cannot resync anything — reload instead of leaving the
        // row desynchronised.
        if (!data.updated || !data.record) {
            window.location.reload();
            return;
        }
        updateRowComments(row, comment, commentClear);
        applyRecordUpdate(row, data.updated, data.record.ttl);
        // TTL and comments are RRSet-wide: the other rows of the same
        // name+type must follow, or a later edit of a sibling submits the
        // stale TTL/comment for the whole set.
        syncSiblingRows(row, data.record, comment, commentClear);
        toggleEditMode(row, false);
        showNotification('Record updated', 'success');
    })
    .catch(function(err) {
        showNotification('Request failed: ' + err.message, 'error');
    });
}

// applyRecordUpdate resynchronises an inline-edit row with the record as the
// server stored it. Every record-identifying attribute must follow the
// normalised content: data-original-content/priority feed the next inline
// edit (a stale value makes the merge append a duplicate record instead of
// replacing) and the Delete form submits content+priority (a stale value
// makes Delete target a record that no longer exists).
function applyRecordUpdate(row, rec, ttl) {
    var content = rec.content;
    var priority = rec.priority || 0;
    var disabled = !!rec.disabled;

    row.setAttribute('data-original-content', content);
    row.setAttribute('data-original-priority', String(priority));
    row.setAttribute('data-disabled', disabled ? 'true' : 'false');

    var rvContent = row.querySelector('.rv-content');
    if (rvContent) rvContent.textContent = content;
    var rvTTL = row.querySelector('.rv-ttl');
    if (rvTTL) rvTTL.textContent = ttl;
    var rvPrio = row.querySelector('.rv-prio');
    if (rvPrio) rvPrio.textContent = priority > 0 ? String(priority) : '-';
    var statusCell = row.querySelector('.rv-status');
    if (statusCell) {
        statusCell.innerHTML = disabled
            ? '<span class="badge badge-disabled">Disabled</span>'
            : '<span class="badge badge-active">Active</span>';
    }

    // Keep the edit widgets aligned with the saved values so re-entering
    // edit mode (single or bulk) starts from what is actually stored.
    var evContent = row.querySelector('.ev-content');
    if (evContent) evContent.value = content;
    var evTTL = row.querySelector('.ev-ttl');
    if (evTTL) evTTL.value = ttl;
    var evPrio = row.querySelector('.ev-prio');
    if (evPrio) evPrio.value = String(priority);
    var evDisabled = row.querySelector('.ev-disabled');
    if (evDisabled) evDisabled.checked = disabled;

    var deleteForm = row.querySelector('form.record-delete');
    if (deleteForm) {
        var contentInput = deleteForm.querySelector('input[name=content]');
        if (contentInput) contentInput.value = content;
        var prioInput = deleteForm.querySelector('input[name=priority]');
        if (prioInput) prioInput.value = String(priority);
    }
}

// syncSiblingRows propagates an inline save to the other rows of the same
// RRSet. TTL and comments are RRSet-wide in PowerDNS, but the zone view
// renders one row per record: after editing one row, sibling rows still
// display the old TTL and hold the old comment text in their textarea,
// which the next sibling edit would silently resubmit for the whole set.
// A purge must also empty every textarea, or the old text is resubmitted
// and the purged comment resurrected.
function syncSiblingRows(row, rrset, comment, commentClear) {
    var container = document.getElementById('record-rows');
    if (!container) return;
    var name = row.getAttribute('data-name');
    var type = row.getAttribute('data-type');
    var trimmedComment = comment.replace(/^\s+|\s+$/g, '');
    var rows = container.querySelectorAll('.record-row');
    for (var i = 0; i < rows.length; i++) {
        var sib = rows[i];
        if (sib === row) continue;
        if (sib.getAttribute('data-name') !== name || sib.getAttribute('data-type') !== type) continue;
        var rvTTL = sib.querySelector('.rv-ttl');
        if (rvTTL) rvTTL.textContent = rrset.ttl;
        var evTTL = sib.querySelector('.ev-ttl');
        if (evTTL) evTTL.value = rrset.ttl;
        // An empty comment without the clear flag means "leave unchanged" on
        // the server: sibling comment state must be left alone too, or the
        // display would desynchronise from what is stored.
        if (commentClear || trimmedComment) {
            updateRowComments(sib, comment, commentClear);
            // Mirror the RRSet comment into the sibling textarea: it edits the
            // RRSet, so its textarea must start from what is actually stored.
            var evComments = sib.querySelector('.ev-comments');
            if (evComments) evComments.value = commentClear ? '' : trimmedComment;
        }
    }
}

// updateRowComments refreshes the read-only comment block of an inline row
// after a save, from the comment text the user just submitted.
function updateRowComments(row, comment, commentClear) {
    var rvComments = row.querySelector('.rv-comments');
    var trimmedComment = comment.replace(/^\s+|\s+$/g, '');
    if (commentClear) {
        if (rvComments && rvComments.parentNode) {
            rvComments.parentNode.removeChild(rvComments);
        }
    } else if (rvComments) {
        if (trimmedComment) {
            if (rvComments.parentNode) {
                rvComments.textContent = trimmedComment + '\n';
            }
        } else if (rvComments.parentNode) {
            rvComments.parentNode.removeChild(rvComments);
        }
    } else if (trimmedComment) {
        // No read-only comment block exists yet — create one. Since
        // the dedicated Comment column landed in zone_view.html,
        // .ev-comments lives in the .col-comment cell, NOT in the
        // Content cell. Insert the new read-only block into the
        // comment cell, before the edit textarea, so the
        // read-only block stays visually paired with the textarea
        // that created it.
        var commentCell = row.querySelector('.ev-comments').parentNode;
        var newRv = document.createElement('div');
        newRv.className = 'rv rv-comments record-comments';
        newRv.textContent = trimmedComment + '\n';
        var editComments = row.querySelector('.ev-comments');
        commentCell.insertBefore(newRv, editComments);
    }
    var clearCb = row.querySelector('.ev-comment-clear-cb');
    if (clearCb) clearCb.checked = false;
    // A purge must not leave the old text in the textarea: the next save
    // would resubmit it and resurrect the comment that was just purged.
    if (commentClear) {
        var evComments = row.querySelector('.ev-comments');
        if (evComments) evComments.value = '';
    }
}

// syncCommentClearValue mirrors the state of the unnamed "Clear all
// comments" checkbox into its row's hidden comment_clear input. The flag is
// submitted by the hidden input (exactly one value per row): a checkbox-named
// field would be sparse — unchecked boxes are not submitted — and its indices
// drifted against the name/type/content rows, so checking row 2 cleared row
// 1's comments.
function syncCommentClearValue(checkbox) {
    var row = checkbox.closest('.record-row');
    if (!row) return;
    var hidden = row.querySelector('input[type=hidden][name=comment_clear]');
    if (!hidden) return;
    hidden.value = checkbox.checked ? '1' : '0';
}

function addRecordRow() {
    var container = document.getElementById('record-rows');
    var rows = container.querySelectorAll('.record-row');
    var template = rows[0].cloneNode(true);
    var idx = rows.length;
    // Re-scope label associations to unique ids for the cloned row:
    // cloneNode would otherwise duplicate the template row's ids, breaking the
    // for/id pairing and producing invalid HTML. Each id/for ends with the
    // template row's index (0); rewrite the trailing "-<n>" to the new index.
    var labels = template.querySelectorAll('label[for]');
    for (var k = 0; k < labels.length; k++) {
        labels[k].setAttribute('for', labels[k].getAttribute('for').replace(/-\d+$/, '-' + idx));
    }
    var idEls = template.querySelectorAll('[id]');
    for (var m = 0; m < idEls.length; m++) {
        idEls[m].setAttribute('id', idEls[m].getAttribute('id').replace(/-\d+$/, '-' + idx));
    }
    var inputs = template.querySelectorAll('input[type=text], input[type=number]');
    for (var i = 0; i < inputs.length; i++) {
        if (inputs[i].name === 'priority') {
            inputs[i].value = '0';
        } else {
            // Includes ttl: an empty field means "no preference" — the server
            // keeps the existing RRSet TTL when merging and applies the 3600
            // default for a new RRSet, so a cloned row never silently rewrites
            // the TTL of records already in the set.
            inputs[i].value = '';
        }
    }
    var textareas = template.querySelectorAll('textarea');
    for (var j = 0; j < textareas.length; j++) {
        textareas[j].value = '';
    }
    // Reset the per-row "Clear all comments" flag: cloneNode copies the
    // checked state, and a cloned row that silently kept the flag would
    // purge the comments of the RRSet it lands on.
    var clearBoxes = template.querySelectorAll('input[type=checkbox][data-action="toggle-comment-clear"]');
    for (var cb = 0; cb < clearBoxes.length; cb++) {
        clearBoxes[cb].checked = false;
    }
    var clearHidden = template.querySelectorAll('input[type=hidden][name=comment_clear]');
    for (var ch = 0; ch < clearHidden.length; ch++) {
        clearHidden[ch].value = '0';
    }
    var select = template.querySelector('select[name=type]');
    if (select) select.value = select.querySelector('option').value;
    var prioGrp = template.querySelector('.record-prio-group');
    if (prioGrp) prioGrp.classList.add('hidden');
    container.appendChild(template);
}

function copyAPIKey() {
    var reveal = document.querySelector('.api-key-reveal');
    if (!reveal) return;
    var text = reveal.getAttribute('data-key');
    if (!text) return;
    if (navigator.clipboard && window.isSecureContext) {
        // The write can be denied (clipboard permission policy, document not
        // focused): surface it instead of leaving a rejected promise that
        // dies as an unhandled rejection in the console.
        navigator.clipboard.writeText(text).then(function() {
            updateCopyButton(reveal);
        }).catch(function() {
            showNotification('Copy failed — select the key and copy it manually', 'error');
        });
        return;
    }
    // Fallback for non-secure contexts (plain HTTP). #nosec G103 -- not used for exec of untrusted input
    var ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    updateCopyButton(reveal);
}

function updateCopyButton(reveal) {
    var btn = reveal.querySelector('.btn');
    if (btn) {
        btn.textContent = 'Copied!';
        setTimeout(function() { btn.textContent = 'Copy'; }, 2000);
    }
}

function toggleTemplateVars(select) {
    var targetId = select.getAttribute('data-target') || 'template-vars';
    var target = document.getElementById(targetId);
    if (!target) return;
    // Toggle .hidden per the CSP/inline-style convention (see toggleEditMode).
    target.classList.toggle('hidden', !select.value);
}

function applyPerPage(select) {
    var prefix = select.getAttribute('data-prefix') || '';
    // Merge into the current query so the other section's pagination (and any
    // search) is preserved; only this section's page size changes and its page
    // resets to 1.
    var params = new URLSearchParams(window.location.search);
    params.set(prefix + 'PerPage', select.value);
    params.delete(prefix + 'Page');
    var searchInput = document.querySelector('input[name=search]');
    if (searchInput) {
        if (searchInput.value) {
            params.set('search', searchInput.value);
        } else {
            params.delete('search');
        }
    }
    window.location.href = '?' + params.toString();
}

function togglePriority(select) {
    var t = select.value;
    var row = select.closest('.record-row');
    if (!row) return;
    var grp = row.querySelector('.record-prio-group');
    if (!grp) return;
    // Toggle .hidden (display:none) instead of inline style.display so no
    // inline style attribute is left behind (CSP style-src has no
    // 'unsafe-inline').
    grp.classList.toggle('hidden', !(t === 'MX' || t === 'SRV'));
}

function initRecordPriority() {
    var selects = document.querySelectorAll('select[data-action="toggle-priority"]');
    for (var i = 0; i < selects.length; i++) {
        togglePriority(selects[i]);
    }
}

// Surface zone-import feedback carried via the ?import_skipped query param set
// by ImportZone when BIND lines could not be parsed. Shows a one-shot
// warning notification, then strips the param so it does not recur on refresh.
function initImportFeedback() {
    var params = new URLSearchParams(window.location.search);
    var skipped = params.get('import_skipped');
    if (!skipped) return;
    showNotification('Import completed, but ' + skipped + ' line(s) could not be parsed and were skipped. See server logs for details.', 'warning');
    params.delete('import_skipped');
    var clean = params.toString();
    window.history.replaceState(null, '', clean ? '?' + clean : window.location.pathname);
}

// --- Bulk selection ---
//
// Every list view (zone records, zones, TSIG keys, API keys, users, groups,
// templates) exposes the same shape: per-row checkboxes, a header "select all"
// checkbox, a selected-count label, and a "Delete selected" button that POSTs
// the selection as form data and reloads on success. The seven previous
// hand-written, near-identical copies (~600 lines) collapse into one factory
// driven by a per-table spec.

// bulkFailedSuffix formats the "; N failed: a, b" tail appended to the success
// notification when a best-effort bulk delete skips some items.
function bulkFailedSuffix(n, list) {
    return '; ' + n + ' failed: ' + list.join(', ');
}

// makeBulkController builds the selection + delete helpers for one list table
// from a spec:
//   name           — short key used to reach this controller (e.g. 'records')
//   checkboxClass  — class on each row's checkbox (without the dot)
//   countId        — id of the selected-count label element
//   noun           — singular item noun, used for the count label, the
//                    "select at least one" warning and the "Deleted N <noun>(s)"
//                    success line
//   selectAllAction— data-action of the header "select all" checkbox
//   deleteAction   — data-action of the "Delete selected" button
//   barId          — id of the bulk-action bar (carries data-csrf and, for
//                    records, data-zone-id)
//   endpoint       — string URL, or function(bar) returning the URL
//   idField/idAttr — single-id families: form field name + row attribute holding
//                    the id (mutually exclusive with appendRowFields)
//   appendRowFields— override for multi-field rows (records: name/type/...),
//                    called as appendRowFields(formData, row)
//   confirmNoun    — noun used in the confirm dialog (defaults to noun; TSIG and
//                    API keys use the fuller "TSIG key"/"API key")
//   failedSuffix   — function(n, list) formatting the "; ... failed ..." tail,
//                    or null when the endpoint never reports failures (records)
function makeBulkController(spec) {
    function selectedRows() {
        var boxes = document.querySelectorAll('.' + spec.checkboxClass);
        var rows = [];
        for (var i = 0; i < boxes.length; i++) {
            if (boxes[i].checked) rows.push(boxes[i].closest('tr'));
        }
        return rows;
    }

    function updateCount() {
        var rows = selectedRows();
        var countEl = document.getElementById(spec.countId);
        if (countEl) {
            countEl.textContent = rows.length + ' ' + spec.noun + (rows.length === 1 ? '' : 's') + ' selected';
        }
        var selectAll = document.querySelector('[data-action="' + spec.selectAllAction + '"]');
        var boxes = document.querySelectorAll('.' + spec.checkboxClass);
        if (selectAll) {
            var allChecked = boxes.length > 0;
            for (var i = 0; i < boxes.length; i++) {
                if (!boxes[i].checked) { allChecked = false; break; }
            }
            selectAll.checked = allChecked;
        }
    }

    function toggleSelectAll(cb) {
        var boxes = document.querySelectorAll('.' + spec.checkboxClass);
        for (var i = 0; i < boxes.length; i++) boxes[i].checked = cb.checked;
        updateCount();
    }

    async function bulkDelete() {
        var rows = selectedRows();
        if (rows.length === 0) { showNotification('Select at least one ' + spec.noun + ' first', 'warning'); return; }
        var confirmNoun = spec.confirmNoun || spec.noun;
        if (!await confirmDialog('Delete ' + rows.length + ' selected ' + confirmNoun + '(s)? This cannot be undone.', { danger: true, confirmText: 'Delete' })) return;

        var bar = document.getElementById(spec.barId);
        var csrfToken = bar ? bar.getAttribute('data-csrf') : '';
        var endpoint = typeof spec.endpoint === 'function' ? spec.endpoint(bar) : spec.endpoint;

        var formData = new URLSearchParams();
        if (csrfToken) formData.append('gorilla.csrf.Token', csrfToken);
        for (var i = 0; i < rows.length; i++) {
            if (spec.appendRowFields) {
                spec.appendRowFields(formData, rows[i]);
            } else {
                formData.append(spec.idField, rows[i].getAttribute(spec.idAttr));
            }
        }

        fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: formData.toString()
        })
        .then(function(resp) {
            // Session expired: the auth middleware 303-redirects to /login, which
            // fetch follows transparently. Detect it and surface a clear message.
            if (resp.redirected) {
                throw new Error('Session expired. Please reload the page to log in again.');
            }
            var ct = resp.headers.get('Content-Type') || '';
            if (ct.indexOf('application/json') === -1) {
                throw new Error('Unexpected response from server (not JSON).');
            }
            return resp.json().then(function(data) {
                if (!resp.ok || !data.success) {
                    throw new Error(data.error || ('HTTP ' + resp.status));
                }
                return data;
            });
        })
        .then(function(data) {
            var msg = 'Deleted ' + data.deleted + ' ' + spec.noun + '(s)';
            var type = 'success';
            if (spec.failedSuffix && data.failed && data.failed.length > 0) {
                msg += spec.failedSuffix(data.failed.length, data.failed);
                type = 'warning';
            }
            // Keep the summary across the reload that follows: the partial-
            // failure reasons would otherwise vanish with the page.
            sessionSet('gozone.bulk-result', JSON.stringify({ message: msg, type: type }));
            showNotification(msg, type);
            window.location.reload();
        })
        .catch(function(err) {
            showNotification('Delete failed: ' + err.message, 'error');
        });
    }

    return { selectedRows: selectedRows, updateCount: updateCount, toggleSelectAll: toggleSelectAll, bulkDelete: bulkDelete };
}

// One spec per list table. The records table is special: its endpoint is
// zone-scoped (read from the bar's data-zone-id), each row contributes four id
// fields (name/type/content/priority) instead of a single id, and the response
// carries only {deleted} (no failed list) — so it overrides endpoint/
// appendRowFields and sets failedSuffix=null.
var bulkSpecs = [
    {
        name: 'records',
        checkboxClass: 'record-select',
        countId: 'bulk-selected-count',
        noun: 'record',
        selectAllAction: 'select-all-records',
        deleteAction: 'bulk-delete-selected',
        barId: 'bulk-actions-bar',
        endpoint: function(bar) { return '/zones/' + encodeURIComponent(bar.getAttribute('data-zone-id')) + '/records/bulk-delete'; },
        appendRowFields: function(fd, row) {
            fd.append('name', row.getAttribute('data-name'));
            fd.append('type', row.getAttribute('data-type'));
            fd.append('original_content', row.getAttribute('data-original-content'));
            fd.append('original_priority', row.getAttribute('data-original-priority'));
        },
        failedSuffix: null
    },
    {
        name: 'zones',
        checkboxClass: 'zone-select', countId: 'bulk-zones-count', noun: 'zone',
        selectAllAction: 'select-all-zones', deleteAction: 'bulk-delete-zones',
        barId: 'bulk-zones-bar', endpoint: '/zones/bulk-delete',
        idField: 'zone_id', idAttr: 'data-zone-id', failedSuffix: bulkFailedSuffix
    },
    {
        name: 'tsig',
        checkboxClass: 'tsig-select', countId: 'bulk-tsig-count', noun: 'key',
        selectAllAction: 'select-all-tsig', deleteAction: 'bulk-delete-tsig',
        barId: 'bulk-tsig-bar', endpoint: '/tsigkeys/bulk-delete',
        idField: 'key_id', idAttr: 'data-key-id',
        confirmNoun: 'TSIG key', failedSuffix: bulkFailedSuffix
    },
    {
        name: 'apikeys',
        checkboxClass: 'apikey-select', countId: 'bulk-apikey-count', noun: 'key',
        selectAllAction: 'select-all-apikeys', deleteAction: 'bulk-delete-apikeys',
        barId: 'bulk-apikey-bar', endpoint: '/profile/api-keys/bulk-delete',
        idField: 'key_id', idAttr: 'data-key-id',
        confirmNoun: 'API key', failedSuffix: bulkFailedSuffix
    },
    {
        name: 'users',
        checkboxClass: 'user-select', countId: 'bulk-users-count', noun: 'user',
        selectAllAction: 'select-all-users', deleteAction: 'bulk-delete-users',
        barId: 'bulk-users-bar', endpoint: '/users/bulk-delete',
        idField: 'user_id', idAttr: 'data-user-id',
        failedSuffix: function(n, list) { return '; ' + n + ' skipped (self/last-admin): ' + list.join(', '); }
    },
    {
        name: 'groups',
        checkboxClass: 'group-select', countId: 'bulk-groups-count', noun: 'group',
        selectAllAction: 'select-all-groups', deleteAction: 'bulk-delete-groups',
        barId: 'bulk-groups-bar', endpoint: '/groups/bulk-delete',
        idField: 'group_id', idAttr: 'data-group-id', failedSuffix: bulkFailedSuffix
    },
    {
        name: 'templates',
        checkboxClass: 'template-select', countId: 'bulk-templates-count', noun: 'template',
        selectAllAction: 'select-all-templates', deleteAction: 'bulk-delete-templates',
        barId: 'bulk-templates-bar', endpoint: '/templates/bulk-delete',
        idField: 'template_id', idAttr: 'data-template-id',
        failedSuffix: function(n, list) { return '; ' + n + ' failed (built-in/missing): ' + list.join(', '); }
    }
];

// Build the controllers and the dispatcher lookup tables in one pass.
var bulkControllers = {};
var bulkDeleteByAction = {};
var bulkSelectAllByAction = {};
var bulkUpdateByCheckboxClass = {};
for (var i = 0; i < bulkSpecs.length; i++) {
    var ctrl = makeBulkController(bulkSpecs[i]);
    bulkControllers[bulkSpecs[i].name] = ctrl;
    bulkDeleteByAction[bulkSpecs[i].deleteAction] = ctrl.bulkDelete;
    bulkSelectAllByAction[bulkSpecs[i].selectAllAction] = ctrl.toggleSelectAll;
    bulkUpdateByCheckboxClass[bulkSpecs[i].checkboxClass] = ctrl.updateCount;
}

// bulkEditSelected flips every checked record row into inline edit mode. It is
// specific to the zone-records table (the other lists only support delete), so
// it stays standalone and reuses the records controller to read the selection.
function bulkEditSelected() {
    var rows = bulkControllers.records.selectedRows();
    if (rows.length === 0) { showNotification('Select at least one record first', 'warning'); return; }
    for (var i = 0; i < rows.length; i++) toggleEditMode(rows[i], true);
    showNotification(rows.length + (rows.length === 1 ? ' record' : ' records') + ' in edit mode', 'success');
}

// syncAllBulkCounts refreshes every list's count label + select-all indicator
// (called at init and after per-row checkbox changes affect the page).
function syncAllBulkCounts() {
    for (var i = 0; i < bulkSpecs.length; i++) {
        bulkControllers[bulkSpecs[i].name].updateCount();
    }
}

// --- Custom confirm dialog ---
//
// Replaces window.confirm (blocking, unthemeable, and announced inconsistently
// by screen readers). confirmDialog returns a Promise<boolean> so call sites
// can `await` it; the dialog is non-blocking, focus-trapped, and Escape cancels.
var confirmDialogEl = null;
var confirmDialogResolve = null;
var confirmDialogLastFocus = null;

function ensureConfirmDialog() {
    if (confirmDialogEl) return;
    confirmDialogEl = document.createElement('div');
    // .modal-overlay defaults to display:flex; .hidden (later in the
    // stylesheet) overrides it — visibility stays class-based, no inline
    // styles (CSP/inline-style convention).
    confirmDialogEl.className = 'modal-overlay hidden';
    confirmDialogEl.setAttribute('role', 'dialog');
    confirmDialogEl.setAttribute('aria-modal', 'true');
    confirmDialogEl.setAttribute('aria-labelledby', 'confirm-dialog-title');
    confirmDialogEl.setAttribute('aria-hidden', 'true');
    confirmDialogEl.innerHTML =
        '<div class="modal-dialog" role="document">' +
        '<h3 class="modal-title" id="confirm-dialog-title">Confirm</h3>' +
        '<p class="modal-message" id="confirm-dialog-message"></p>' +
        '<div class="modal-actions">' +
        '<button type="button" class="btn btn-secondary" data-confirm-cancel>Cancel</button>' +
        '<button type="button" class="btn btn-primary" data-confirm-ok>Confirm</button>' +
        '</div>' +
        '</div>';
    document.body.appendChild(confirmDialogEl);

    var okBtn = confirmDialogEl.querySelector('[data-confirm-ok]');
    var cancelBtn = confirmDialogEl.querySelector('[data-confirm-cancel]');
    okBtn.addEventListener('click', function() { closeConfirmDialog(true); });
    cancelBtn.addEventListener('click', function() { closeConfirmDialog(false); });
    confirmDialogEl.addEventListener('click', function(e) {
        // Click on the backdrop (the overlay itself, not its children) cancels.
        if (e.target === confirmDialogEl) closeConfirmDialog(false);
    });
    document.addEventListener('keydown', function(e) {
        if (!confirmDialogEl || confirmDialogEl.getAttribute('aria-hidden') === 'true') return;
        if (e.key === 'Escape') {
            e.preventDefault();
            closeConfirmDialog(false);
            return;
        }
        if (e.key === 'Tab') {
            // Keep focus cycling between the two action buttons while open.
            var group = [cancelBtn, okBtn];
            var idx = group.indexOf(document.activeElement);
            if (idx === -1) { e.preventDefault(); cancelBtn.focus(); return; }
            var next = e.shiftKey ? (idx - 1 + group.length) % group.length : (idx + 1) % group.length;
            e.preventDefault();
            group[next].focus();
        }
    });
}

function confirmDialog(message, opts) {
    opts = opts || {};
    ensureConfirmDialog();
    document.getElementById('confirm-dialog-message').textContent = message;
    var okBtn = confirmDialogEl.querySelector('[data-confirm-ok]');
    okBtn.textContent = opts.confirmText || 'Confirm';
    okBtn.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
    confirmDialogEl.classList.remove('hidden');
    confirmDialogEl.setAttribute('aria-hidden', 'false');
    confirmDialogLastFocus = document.activeElement;
    // Focus Cancel first so a stray Enter does not confirm a destructive
    // action; Tab reaches Confirm.
    confirmDialogEl.querySelector('[data-confirm-cancel]').focus();
    return new Promise(function(resolve) { confirmDialogResolve = resolve; });
}

function closeConfirmDialog(ok) {
    if (!confirmDialogEl) return;
    confirmDialogEl.classList.add('hidden');
    confirmDialogEl.setAttribute('aria-hidden', 'true');
    var resolve = confirmDialogResolve;
    confirmDialogResolve = null;
    if (resolve) resolve(ok);
    if (confirmDialogLastFocus && typeof confirmDialogLastFocus.focus === 'function') {
        confirmDialogLastFocus.focus();
    }
}

// filterOptions narrows the options of the <select> referenced by the filter
// input's data-target attribute to those whose label contains the typed text
// (case-insensitive). An empty query restores every option. Without JS the
// page degrades to the plain native select.
//
// Submission semantics — hidden options keep their value, so the form still
// posts every selected option; to keep the visible state honest:
//   - multi-select: options the operator chose stay visible even when they
//     fall outside the filter. They are part of the pending submission, so
//     hiding them would post values nobody can see.
//   - single-select: the closed control would keep displaying — and the Add
//     button would keep posting — an option the operator can no longer see
//     once it is filtered out. The selection therefore moves to the first
//     visible option, and is cleared entirely when the filter matches
//     nothing (the server then rejects the empty submit instead of silently
//     adding a filtered-out value).
function filterOptions(input) {
    var select = document.getElementById(input.getAttribute('data-target'));
    if (!select) return;
    var query = (input.value || '').trim().toLowerCase();
    var options = select.options;
    var firstVisible = -1;
    var selectedVisible = false;
    for (var i = 0; i < options.length; i++) {
        var label = (options[i].textContent || '').trim().toLowerCase();
        var matches = query === '' || label.indexOf(query) !== -1;
        // Pin chosen options on multi-selects only; on a single-select the
        // browser auto-selects the first option, so pinning it would defeat
        // the selection move below.
        options[i].hidden = !matches && !(select.multiple && options[i].selected);
        if (!options[i].hidden) {
            if (firstVisible === -1) firstVisible = i;
            if (i === select.selectedIndex) selectedVisible = true;
        }
    }
    if (!select.multiple && query !== '' && !selectedVisible) {
        // firstVisible is -1 when the filter matches nothing, which clears
        // the selection.
        select.selectedIndex = firstVisible;
    }
}

// Activity log: "View change" toggles the entry's full-width diff row
// (colspan=5, start-hidden via the .hidden class) below its log row. The
// button keeps aria-expanded/aria-controls in sync; the table's main
// columns never re-flow because the diff is not inside a cell.
function toggleActivityChange(btn) {
    var panel = document.getElementById(btn.getAttribute('aria-controls'));
    if (!panel) return;
    var show = panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !show);
    btn.setAttribute('aria-expanded', show ? 'true' : 'false');
}

function initDelegatedListeners() {
    document.addEventListener('click', function(e) {
        var actionTarget = e.target.closest('[data-action]');
        if (actionTarget) {
            var action = actionTarget.getAttribute('data-action');
            switch (action) {
                case 'toggle-theme':
                    e.preventDefault();
                    toggleTheme();
                    return;
                case 'toggle-sidebar':
                    e.preventDefault();
                    toggleSidebar();
                    return;
                case 'generate-tsig':
                    generateTSIGSecret();
                    return;
                case 'copy-api-key':
                    e.preventDefault();
                    copyAPIKey();
                    return;
                case 'add-record-row':
                    addRecordRow();
                    return;
                case 'edit-record':
                    e.preventDefault();
                    editRecordRow(actionTarget);
                    return;
                case 'save-record':
                    e.preventDefault();
                    saveRecordRow(actionTarget);
                    return;
                case 'cancel-edit':
                    e.preventDefault();
                    cancelEditRow(actionTarget);
                    return;
                case 'bulk-edit-selected':
                    e.preventDefault();
                    bulkEditSelected();
                    return;
                case 'toggle-activity-change':
                    e.preventDefault();
                    toggleActivityChange(actionTarget);
                    return;
            }
            // Bulk-delete buttons dispatch through the factory-built controllers.
            var bulkDelete = bulkDeleteByAction[action];
            if (bulkDelete) {
                e.preventDefault();
                bulkDelete();
                return;
            }
        }

        var confirmForm = e.target.closest('form[data-confirm]');
        var confirmTrigger = e.target.closest('button, input[type=submit]');
        if (confirmForm && confirmTrigger) {
            // The native click would submit the form; stop it unconditionally,
            // show the modal, and submit programmatically only on confirm.
            // HTMLFormElement.submit() bypasses the event dispatch (no re-entry
            // into this click handler) and these simple action forms carry
            // their target id + CSRF as hidden inputs.
            e.preventDefault();
            var message = confirmForm.getAttribute('data-confirm');
            var label = (confirmTrigger.textContent || '').trim() || 'Confirm';
            confirmDialog(message, { danger: true, confirmText: label }).then(function(ok) {
                if (ok) confirmForm.submit();
            });
        }
    });

    document.addEventListener('change', function(e) {
        var actionTarget = e.target.closest('[data-action]');
        if (actionTarget) {
            var action = actionTarget.getAttribute('data-action');
            if (action === 'toggle-template-vars' || action === 'toggle-apply-template-vars') {
                toggleTemplateVars(actionTarget);
                return;
            }
            if (action === 'per-page') {
                applyPerPage(actionTarget);
                return;
            }
            if (action === 'toggle-priority') {
                togglePriority(actionTarget);
                return;
            }
            if (action === 'toggle-comment-clear') {
                syncCommentClearValue(actionTarget);
                return;
            }
            var selectAll = bulkSelectAllByAction[action];
            if (selectAll) {
                selectAll(actionTarget);
                return;
            }
        }
        // Per-row selection checkbox (no data-action): keep the count and the
        // header "select all" indicator in sync as individual rows toggle.
        if (e.target.classList) {
            for (var ci = 0; ci < e.target.classList.length; ci++) {
                var rowUpdate = bulkUpdateByCheckboxClass[e.target.classList[ci]];
                if (rowUpdate) { rowUpdate(); break; }
            }
        }
    });

    document.addEventListener('input', function(e) {
        var actionTarget = e.target.closest('[data-action]');
        if (actionTarget && actionTarget.getAttribute('data-action') === 'filter-options') {
            filterOptions(actionTarget);
        }
    });

    document.addEventListener('keydown', function(e) {
        // Enter in a select-filter input would implicitly submit the
        // enclosing form (group create, add-member, add-zone) with whatever
        // the paired select currently holds — typically the first option of
        // the unfiltered list — silently adding a wrong member/zone to a
        // permissions object. The filter's only role is to narrow the list,
        // so Enter is swallowed instead of submitting.
        if (e.key !== 'Enter') return;
        var actionTarget = e.target.closest('[data-action]');
        if (actionTarget && actionTarget.getAttribute('data-action') === 'filter-options') {
            e.preventDefault();
        }
    });
}

// Browser boot: wire the delegated listeners and the per-page initializers.
// Guarded so the file loads inert under Node (unit tests in web/jstest/);
// tests call initDelegatedListeners explicitly against a DOM stub.
if (typeof document !== 'undefined' && typeof window !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() {
            initDelegatedListeners();
            initRecordPriority();
            initImportFeedback();
            syncAllBulkCounts();
            replayBulkResult();
        });
    } else {
        initDelegatedListeners();
        initRecordPriority();
        initImportFeedback();
        syncAllBulkCounts();
        replayBulkResult();
    }
}

// Node unit-test export (web/jstest/). Browsers never define `module`, so
// this block is inert in production.
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        applyPerPage: applyPerPage,
        applyRecordUpdate: applyRecordUpdate,
        bulkFailedSuffix: bulkFailedSuffix,
        copyAPIKey: copyAPIKey,
        filterOptions: filterOptions,
        generateTSIGSecret: generateTSIGSecret,
        initDelegatedListeners: initDelegatedListeners,
        inlineEditFailureMessage: inlineEditFailureMessage,
        makeBulkController: makeBulkController,
        replayBulkResult: replayBulkResult,
        saveRecordRow: saveRecordRow,
        sessionGet: sessionGet,
        sessionSet: sessionSet,
        showNotification: showNotification,
        storageGet: storageGet,
        storageSet: storageSet,
        syncCommentClearValue: syncCommentClearValue,
        syncSiblingRows: syncSiblingRows,
        toggleActivityChange: toggleActivityChange,
        updateRowComments: updateRowComments
    };
}
