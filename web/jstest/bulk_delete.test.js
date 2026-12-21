'use strict';

// Unit tests for makeBulkController().bulkDelete() in web/static/js/app.js,
// run with `node --test web/jstest/`. Kept in its own file so each run gets a
// fresh module instance (confirmDialog caches its overlay element on first
// use, so driving it from a second document inside app.test.js would reuse
// the earlier test's cached dialog).
//
// Covers the non-JSON response branch: a gateway/proxy error page (e.g. a 502
// text/html body) must surface the HTTP status instead of the opaque
// "Unexpected response from server (not JSON)." message.

var test = require('node:test');
var assert = require('node:assert');

var app = require('../static/js/app.js');

// withClassList attaches a minimal classList backed by el.className, matching
// the helper in app.test.js (ES5 syntax only).
function withClassList(el) {
    var classes = function() {
        return (el.className || '').split(/\s+/).filter(Boolean);
    };
    el.classList = {
        add: function() {
            var set = new Set(classes());
            for (var i = 0; i < arguments.length; i++) set.add(arguments[i]);
            el.className = Array.from(set).join(' ');
        },
        remove: function() {
            var drop = new Set(arguments);
            el.className = classes().filter(function(c) { return !drop.has(c); }).join(' ');
        },
        contains: function(name) { return classes().indexOf(name) !== -1; }
    };
    return el;
}

// stubConfirmDialog models the overlay ensureConfirmDialog() builds via
// document.createElement, exposing clickOk() to confirm the deletion.
function stubConfirmDialog() {
    var okListeners = [];
    var okBtn = {
        textContent: '',
        className: '',
        addEventListener: function(type, fn) { if (type === 'click') okListeners.push(fn); },
        focus: function() {}
    };
    var cancelBtn = {
        textContent: '',
        className: '',
        addEventListener: function() {},
        focus: function() {}
    };
    var el = {
        className: '',
        innerHTML: '',
        attrs: {},
        setAttribute: function(name, value) { this.attrs[name] = value; },
        getAttribute: function(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; },
        querySelector: function(sel) {
            if (sel === '[data-confirm-ok]') return okBtn;
            if (sel === '[data-confirm-cancel]') return cancelBtn;
            return null;
        },
        addEventListener: function() {},
        clickOk: function() { for (var i = 0; i < okListeners.length; i++) okListeners[i](); }
    };
    return withClassList(el);
}

function stubBulkDeletePage() {
    var dialog = stubConfirmDialog();
    var row = {
        getAttribute: function(name) { return name === 'data-id' ? 'example.com.' : null; }
    };
    var checkbox = {
        checked: true,
        closest: function(sel) { return sel === 'tr' ? row : null; }
    };
    var bar = {
        getAttribute: function(name) { return name === 'data-csrf' ? 'csrf-token' : null; }
    };
    var notification = withClassList({ textContent: '', className: 'notification hidden' });
    var elements = {
        'bulk-bar': bar,
        'notification': notification,
        'confirm-dialog-message': { textContent: '' }
    };
    var doc = {
        activeElement: null,
        addEventListener: function() {},
        body: { appendChild: function() {} },
        createElement: function() { return dialog; },
        getElementById: function(id) { return elements[id] || null; },
        querySelector: function() { return null; },
        querySelectorAll: function(sel) { return sel === '.bulk-box' ? [checkbox] : []; }
    };
    return { doc: doc, dialog: dialog, notification: notification };
}

test('bulkDelete non-JSON error response includes the HTTP status in the notification', async function() {
    var page = stubBulkDeletePage();
    var prevDocument = global.document;
    var prevWindow = global.window;
    var prevFetch = global.fetch;
    var prevSetTimeout = global.setTimeout;
    var prevClearTimeout = global.clearTimeout;
    var reloads = 0;
    var jsonCalls = 0;
    var requestedUrl = null;

    global.document = page.doc;
    global.window = { location: { reload: function() { reloads++; } } };
    global.setTimeout = function() { return 1; }; // keep the notification visible
    global.clearTimeout = function() {};
    global.fetch = function(url) {
        requestedUrl = url;
        return Promise.resolve({
            status: 502,
            ok: false,
            redirected: false,
            headers: { get: function() { return 'text/html'; } },
            json: function() { jsonCalls++; return Promise.resolve({}); }
        });
    };

    try {
        var ctrl = app.makeBulkController({
            name: 'zones', checkboxClass: 'bulk-box', countId: 'bulk-count',
            noun: 'zone', selectAllAction: 'select-all', deleteAction: 'bulk-delete',
            barId: 'bulk-bar', endpoint: '/zones/bulk-delete',
            idField: 'zone_id', idAttr: 'data-id', failedSuffix: null
        });
        var pending = ctrl.bulkDelete();
        // bulkDelete runs synchronously up to `await confirmDialog(...)`, so
        // the dialog is open and ready to confirm before the fetch starts.
        page.dialog.clickOk();
        await pending;
        // bulkDelete does not return the fetch() promise chain; let its
        // .then/.catch handlers settle before restoring globals.
        await new Promise(function(res) { prevSetTimeout(res, 10); });
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
        global.fetch = prevFetch;
        global.setTimeout = prevSetTimeout;
        global.clearTimeout = prevClearTimeout;
    }

    assert.strictEqual(requestedUrl, '/zones/bulk-delete');
    assert.strictEqual(jsonCalls, 0, 'a text/html body must not be parsed as JSON');
    assert.strictEqual(
        page.notification.textContent,
        'Delete failed: Unexpected response from server (HTTP 502).',
        'the non-JSON branch must carry the HTTP status, got "' + page.notification.textContent + '"'
    );
    assert.ok(page.notification.className.indexOf('notification-error') !== -1);
    assert.strictEqual(reloads, 0, 'a failed bulk delete must not reload the page');
});
