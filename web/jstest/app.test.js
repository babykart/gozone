'use strict';

// Unit tests for the browser logic in web/static/js/app.js, run with
// `node --test web/jstest/` (also wired into CI). app.js is a classic
// browser script, not a module, so it is loaded via require() with its
// boot blocks inert (they are guarded on typeof document) and exercised
// against the minimal DOM stubs below — enough surface for the functions
// under test, without a jsdom dependency.
//
// The select-filter coverage is the regression suite for the group-form
// filtering bugs: Enter submitting the enclosing form, a single select
// keeping a hidden option selected, and a multi-select hiding options that
// were still part of the submission.

const test = require('node:test');
const assert = require('node:assert');

const app = require('../static/js/app.js');

// --- Minimal DOM stubs ------------------------------------------------------

// stubOption/stubSelect model just enough of HTMLOptionElement/HTMLSelectElement:
// label text, per-option hidden/selected flags and the selectedIndex field.
function stubOption(label) {
    return { textContent: label, hidden: false, selected: false };
}

function stubSelect(labels, multiple) {
    const options = labels.map(stubOption);
    return {
        multiple: !!multiple,
        options: options,
        selectedIndex: options.length ? 0 : -1
    };
}

// stubFilterInput models the <input data-action="filter-options"
// data-target="…"> element. closest() reports the element itself for the
// data-action probe the delegated listeners perform.
function stubFilterInput(targetId) {
    return {
        value: '',
        attrs: { 'data-action': 'filter-options', 'data-target': targetId },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; },
        closest() { return this; }
    };
}

// stubDocument captures addEventListener registrations and maps ids to
// elements, so the delegated keydown/input handlers can be driven with
// synthetic events.
function stubDocument() {
    const listeners = {};
    const elements = {};
    return {
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        getElementById(id) { return elements[id] || null; },
        setElement(id, el) { elements[id] = el; },
        dispatch(type, target) {
            let prevented = false;
            const event = {
                key: type === 'keydown' ? target.key : undefined,
                target: target,
                preventDefault() { prevented = true; }
            };
            for (const fn of listeners[type] || []) fn(event);
            return prevented;
        }
    };
}

// withDocument installs a stub document for the duration of fn and restores
// the previous global afterwards.
function withDocument(doc, fn) {
    const prev = global.document;
    global.document = doc;
    try {
        fn();
    } finally {
        global.document = prev;
    }
}

// --- bulkFailedSuffix ---------------------------------------------------------

test('bulkFailedSuffix formats the failure tail', () => {
    assert.strictEqual(
        app.bulkFailedSuffix(2, ['a.example.com.', 'b.example.com.']),
        '; 2 failed: a.example.com., b.example.com.'
    );
});

// --- filterOptions: single select --------------------------------------------

test('single select moves selection to first visible option when selected is filtered out', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob', 'carol']);
    doc.setElement('user_id', select);
    const input = stubFilterInput('user_id');

    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.selectedIndex, 0, 'initial selection is the first option');
    assert.strictEqual(select.options[0].hidden, false);

    input.value = 'car';
    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.options[0].hidden, true, 'alice off-filter');
    assert.strictEqual(select.options[1].hidden, true, 'bob off-filter');
    assert.strictEqual(select.options[2].hidden, false, 'carol matches');
    assert.strictEqual(select.selectedIndex, 2, 'selection moves to the first (only) visible option');
});

test('single select clears selection when the filter matches nothing', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob']);
    doc.setElement('user_id', select);
    const input = stubFilterInput('user_id');

    input.value = 'zzz';
    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.options[0].hidden, true);
    assert.strictEqual(select.options[1].hidden, true);
    assert.strictEqual(select.selectedIndex, -1, 'no visible option — selection cleared so Add posts nothing');
});

test('single select keeps a matching selection untouched', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob', 'carol']);
    select.selectedIndex = 1; // bob
    doc.setElement('user_id', select);
    const input = stubFilterInput('user_id');

    input.value = 'bob';
    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.selectedIndex, 1, 'visible selection must not move');
    assert.strictEqual(select.options[1].hidden, false);
});

// --- filterOptions: multi select ----------------------------------------------

test('multi select keeps chosen options visible while filtering', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob', 'carol'], true);
    select.options[1].selected = true; // bob chosen by the operator
    doc.setElement('user_ids', select);
    const input = stubFilterInput('user_ids');

    input.value = 'ali';
    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.options[0].hidden, false, 'alice matches');
    assert.strictEqual(select.options[1].hidden, false, 'bob is selected: pinned visible even off-filter');
    assert.strictEqual(select.options[2].hidden, true, 'carol off-filter and unselected');
});

test('multi select with no selection hides every non-matching option', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob'], true);
    doc.setElement('user_ids', select);
    const input = stubFilterInput('user_ids');

    input.value = 'bob';
    withDocument(doc, () => app.filterOptions(input));

    assert.strictEqual(select.options[0].hidden, true);
    assert.strictEqual(select.options[1].hidden, false);
});

test('empty query restores every option and never forces a selection', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob', 'carol']);
    select.selectedIndex = 2;
    doc.setElement('user_id', select);
    const input = stubFilterInput('user_id');

    input.value = 'zzz';
    withDocument(doc, () => app.filterOptions(input));
    input.value = '';
    withDocument(doc, () => app.filterOptions(input));

    for (const opt of select.options) {
        assert.strictEqual(opt.hidden, false, 'empty query must unhide every option');
    }
    // The no-match filter cleared the selection; clearing the query restores
    // visibility but must not force a new selection (the adjust block only
    // runs for a non-empty query). The operator re-picks explicitly.
    assert.strictEqual(select.selectedIndex, -1, 'empty query must not force a selection');
});

// --- delegated listeners ------------------------------------------------------

test('Enter in a filter input is swallowed instead of submitting the form', () => {
    const doc = stubDocument();
    const input = stubFilterInput('user_id');

    let prevented = false;
    withDocument(doc, () => {
        app.initDelegatedListeners();
        input.key = 'Enter';
        prevented = doc.dispatch('keydown', input);
    });
    assert.strictEqual(prevented, true, 'Enter on a filter input must call preventDefault (no implicit form submission)');
});

test('other keys and non-filter targets are not intercepted', () => {
    const doc = stubDocument();
    const input = stubFilterInput('user_id');
    const plain = { key: 'Enter', closest() { return null; } }; // no data-action ancestor

    let typingPrevented = false;
    let plainPrevented = false;
    withDocument(doc, () => {
        app.initDelegatedListeners();
        input.key = 'a';
        typingPrevented = doc.dispatch('keydown', input);
        plainPrevented = doc.dispatch('keydown', plain);
    });
    assert.strictEqual(typingPrevented, false, 'plain typing must not be intercepted');
    assert.strictEqual(plainPrevented, false, 'Enter outside a filter input must not be intercepted');
});

test('input event drives filterOptions through the delegated listener', () => {
    const doc = stubDocument();
    const select = stubSelect(['alice', 'bob']);
    doc.setElement('user_id', select);
    const input = stubFilterInput('user_id');
    input.value = 'ali';

    withDocument(doc, () => {
        app.initDelegatedListeners();
        doc.dispatch('input', input);
    });

    assert.strictEqual(select.options[0].hidden, false, 'alice matches the typed text');
    assert.strictEqual(select.options[1].hidden, true, 'bob filtered out via the delegated input handler');
});

// withClassList attaches a minimal classList implementation to a stub element,
// backed by its className string (like the browser's live classList).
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
        toggle: function(name, force) {
            var has = classes().indexOf(name) !== -1;
            var want = force === undefined ? !has : !!force;
            if (want && !has) el.classList.add(name);
            if (!want && has) el.classList.remove(name);
            return want;
        },
        contains: function(name) { return classes().indexOf(name) !== -1; }
    };
    return el;
}

// --- Bulk result replay (replayBulkResult) -----------------------------------
//
// The bulk-delete summary is persisted to sessionStorage before the page
// reloads, and replayed once on the fresh page — otherwise the partial-
// failure reasons vanished before the operator could read them.

function stubSessionStorage(initial) {
    const store = Object.assign({}, initial);
    return {
        getItem(k) { return k in store ? store[k] : null; },
        setItem(k, v) { store[k] = String(v); },
        removeItem(k) { delete store[k]; },
        store
    };
}

test('replayBulkResult shows the stored bulk summary once and clears it', () => {
    const el = withClassList({ textContent: '', className: 'notification hidden' });
    const doc = stubDocument();
    doc.setElement('notification', el);
    const prevSession = global.sessionStorage;
    const prevSetTimeout = global.setTimeout;
    let hideFn = null;
    global.setTimeout = (fn) => { hideFn = fn; return 1; }; // isolate the auto-hide timer
    global.sessionStorage = stubSessionStorage({
        'gozone.bulk-result': JSON.stringify({ message: 'Deleted 2 zone(s); 1 failed: example.org.', type: 'warning' })
    });
    try {
        withDocument(doc, () => {
            app.replayBulkResult();
            assert.strictEqual(el.textContent, 'Deleted 2 zone(s); 1 failed: example.org.');
            assert.ok(el.className.indexOf('notification-warning') !== -1, 'warning styling');
            // Single-use: the entry is consumed, a second replay has nothing.
            el.textContent = '';
            app.replayBulkResult();
            assert.strictEqual(el.textContent, '');
        });
        // Run the captured auto-hide so the module's notification timer state
        // resets for the next test.
        if (hideFn) hideFn();
    } finally {
        global.sessionStorage = prevSession;
        global.setTimeout = prevSetTimeout;
    }
});

test('replayBulkResult is a no-op without an entry or with a malformed payload', () => {
    const el = withClassList({ textContent: '', className: 'notification hidden' });
    const doc = stubDocument();
    doc.setElement('notification', el);
    const prevSession = global.sessionStorage;
    try {
        withDocument(doc, () => {
            global.sessionStorage = stubSessionStorage({});
            app.replayBulkResult();
            assert.strictEqual(el.textContent, '');

            global.sessionStorage = stubSessionStorage({ 'gozone.bulk-result': '{not json' });
            app.replayBulkResult();
            assert.strictEqual(el.textContent, '');
        });
    } finally {
        global.sessionStorage = prevSession;
    }
});

// --- Notifications (showNotification) ----------------------------------------
//
// A notification shown within 5 seconds of the previous one used to be hidden
// early by the earlier timer, and visibility was driven by inline
// style.display (against the classList convention, and hiding the aria-live
// region from screen readers).

test('showNotification cancels the previous timer and toggles .hidden', () => {
    const el = withClassList({ textContent: '', className: 'notification hidden' });
    const doc = stubDocument();
    doc.setElement('notification', el);

    const timeouts = [];
    const clears = [];
    const prevSet = global.setTimeout;
    const prevClear = global.clearTimeout;
    global.setTimeout = (fn) => { timeouts.push(fn); return timeouts.length; };
    global.clearTimeout = (id) => { clears.push(id); };
    try {
        withDocument(doc, () => {
            app.showNotification('first', 'error');
            app.showNotification('second', 'success');
        });
    } finally {
        global.setTimeout = prevSet;
        global.clearTimeout = prevClear;
    }

    assert.strictEqual(timeouts.length, 2, 'each notification schedules one hide timer');
    assert.deepStrictEqual(clears, [1], 'the first timer must be cancelled when a second notification arrives');
    assert.strictEqual(el.textContent, 'second');
    assert.ok(!el.classList.contains('hidden'), 'visible via .hidden removal, not inline style');
    assert.ok(el.classList.contains('notification-success'), 'type modifier applied');
    assert.ok(!el.classList.contains('notification-error'), 'previous type modifier dropped');

    // Fire the pending timer: hides via .hidden and clears the text.
    timeouts[1]();
    assert.ok(el.classList.contains('hidden'));
    assert.strictEqual(el.textContent, '');
});

// --- TSIG Generate (generateTSIGSecret) --------------------------------------
//
// The Generate button used to force-select hmac-sha512, silently reverting an
// operator's deliberate algorithm choice. It must respect the selection (and
// size the key to it), only defaulting when the placeholder is still chosen.

function stubTsigPage(algorithmValue) {
    const algo = { value: algorithmValue };
    const key = { value: '' };
    const doc = {
        getElementById(id) {
            if (id === 'algorithm') return algo;
            if (id === 'key') return key;
            return null;
        }
    };
    return { algo: algo, key: key, doc: doc };
}

function withDocumentRun(doc, fn) {
    const prev = global.document;
    global.document = doc;
    try {
        fn();
    } finally {
        global.document = prev;
    }
}

test('generateTSIGSecret keeps the operator-selected algorithm', () => {
    const page = stubTsigPage('hmac-sha256');
    withDocumentRun(page.doc, () => app.generateTSIGSecret());
    assert.strictEqual(page.algo.value, 'hmac-sha256', 'a chosen algorithm must not be overwritten');
    // 32 raw bytes -> 44 base64 chars (with padding).
    assert.strictEqual(page.key.value.length, 44, 'key material must be sized to hmac-sha256 (32 bytes)');
});

test('generateTSIGSecret defaults the algorithm only from the placeholder', () => {
    const page = stubTsigPage('');
    withDocumentRun(page.doc, () => app.generateTSIGSecret());
    assert.strictEqual(page.algo.value, 'hmac-sha512', 'no explicit choice -> default hmac-sha512');
    // 64 raw bytes -> 88 base64 chars.
    assert.strictEqual(page.key.value.length, 88, 'default key material must be sized to hmac-sha512 (64 bytes)');
});

test('generateTSIGSecret sizes the material per algorithm', () => {
    const cases = [
        ['hmac-md5', 16, 24],
        ['hmac-sha256', 32, 44],
        ['hmac-sha384', 48, 64],
        ['hmac-sha512', 64, 88]
    ];
    for (const [algo, raw, b64] of cases) {
        const page = stubTsigPage(algo);
        withDocumentRun(page.doc, () => app.generateTSIGSecret());
        assert.strictEqual(page.key.value.length, b64, `${algo}: expected ${raw} bytes (${b64} base64 chars), got ${page.key.value.length}`);
        assert.strictEqual(page.algo.value, algo);
    }
});

// --- copyAPIKey rejection handling -------------------------------------------
//
// The clipboard write can be denied (permission policy, document not
// focused): the rejected promise used to die as an unhandled rejection; the
// user now gets an actionable notification instead.

test('copyAPIKey surfaces a denied clipboard write instead of an unhandled rejection', async () => {
    const reveal = {
        attrs: { 'data-key': 'gozone_secret' },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; },
        querySelector() { return null; } // no .btn inside for updateCopyButton
    };

    const notificationEl = withClassList({ textContent: '', className: 'notification hidden' });
    const doc = stubDocument();
    doc.setElement('notification', notificationEl);
    doc.querySelector = (sel) => (sel === '.api-key-reveal' ? reveal : null);

    const prevDocument = global.document;
    const prevWindow = global.window;
    const navigatorDescriptor = Object.getOwnPropertyDescriptor(global, 'navigator');
    const prevSetTimeout = global.setTimeout;
    global.document = doc;
    global.window = { isSecureContext: true };
    Object.defineProperty(global, 'navigator', {
        value: { clipboard: { writeText: () => Promise.reject(new Error('not allowed')) } },
        configurable: true,
        writable: true
    });
    global.setTimeout = () => 1; // never fire the notification auto-hide

    try {
        await app.copyAPIKey();
        // Let the rejection propagate to the .catch.
        await new Promise((res) => prevSetTimeout(res, 10));
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
        if (navigatorDescriptor) Object.defineProperty(global, 'navigator', navigatorDescriptor);
        else delete global.navigator;
        global.setTimeout = prevSetTimeout;
    }

    assert.ok(notificationEl.textContent.indexOf('Copy failed') !== -1,
        `a denied write must notify, got "${notificationEl.textContent}"`);
});

// --- Bulk controller (makeBulkController) ------------------------------------
//
// The factory drives every list's selection state; these tests pin the
// count label, the select-all indicator and the row resolution.

function stubBulkDocument(boxes, countEl, selectAll) {
    return {
        getElementById(id) { return id === 'bulk-count' ? countEl : null; },
        querySelector(sel) { return sel === '[data-action="select-all"]' ? selectAll : null; },
        querySelectorAll(sel) { return sel === '.bulk-box' ? boxes : []; }
    };
}

test('makeBulkController.updateCount reports the selection and syncs select-all', () => {
    const countEl = { textContent: '' };
    const selectAll = { checked: false };
    const boxes = [
        { checked: true, closest: () => ({ id: 'r1' }) },
        { checked: true, closest: () => ({ id: 'r2' }) },
        { checked: false, closest: () => ({ id: 'r3' }) }
    ];
    const doc = stubBulkDocument(boxes, countEl, selectAll);

    const ctrl = app.makeBulkController({
        name: 'zones', checkboxClass: 'bulk-box', countId: 'bulk-count',
        noun: 'zone', selectAllAction: 'select-all', deleteAction: 'd',
        barId: 'bar', endpoint: '/zones/bulk-delete',
        idField: 'zone_id', idAttr: 'data-zone-id', failedSuffix: null
    });

    withDocument(doc, () => ctrl.updateCount());
    assert.strictEqual(countEl.textContent, '2 zones selected');
    assert.strictEqual(selectAll.checked, false, 'select-all stays off with a partial selection');

    boxes[2].checked = true;
    withDocument(doc, () => ctrl.updateCount());
    assert.strictEqual(countEl.textContent, '3 zones selected');
    assert.strictEqual(selectAll.checked, true, 'select-all flips on when every box is checked');

    // Singular noun for a single item.
    boxes[1].checked = false;
    boxes[2].checked = false;
    withDocument(doc, () => ctrl.updateCount());
    assert.strictEqual(countEl.textContent, '1 zone selected');
});

test('makeBulkController.selectedRows resolves the checked rows', () => {
    const row1 = { id: 'r1' };
    const row2 = { id: 'r2' };
    const boxes = [
        { checked: true, closest: () => row1 },
        { checked: false, closest: () => row2 }
    ];
    const doc = stubBulkDocument(boxes, { textContent: '' }, { checked: false });
    const ctrl = app.makeBulkController({
        name: 'zones', checkboxClass: 'bulk-box', countId: 'bulk-count',
        noun: 'zone', selectAllAction: 'select-all', deleteAction: 'd',
        barId: 'bar', endpoint: '/zones/bulk-delete',
        idField: 'zone_id', idAttr: 'data-zone-id', failedSuffix: null
    });
    withDocument(doc, () => {
        const rows = ctrl.selectedRows();
        assert.strictEqual(rows.length, 1);
        assert.strictEqual(rows[0], row1);
    });
});

// --- Per-page selector (applyPerPage) ----------------------------------------

test('applyPerPage builds the href from window.location', () => {
    const select = { attrs: { 'data-prefix': 'log' }, value: '20' };
    select.getAttribute = function(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; };
    const searchInput = { value: 'foo' };

    const doc = stubDocument();
    doc.querySelector = () => searchInput;

    const prevDocument = global.document;
    const prevWindow = global.window;
    let captured = '';
    global.document = doc;
    global.window = {
        location: {
            search: '?logPage=3&logPerPage=10&Page=2&search=foo',
            get href() { return ''; },
            set href(v) { captured = v; }
        }
    };
    try {
        app.applyPerPage(select);
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
    }

    const params = new URLSearchParams(captured.replace(/^\?/, ''));
    assert.strictEqual(params.get('logPerPage'), '20', 'this section size changes');
    assert.strictEqual(params.has('logPage'), false, 'this section page resets');
    assert.strictEqual(params.get('Page'), '2', 'the other section is preserved');
    assert.strictEqual(params.get('search'), 'foo', 'the search is preserved');
});

test('applyPerPage drops an emptied search and works with no prefix', () => {
    const select = { attrs: {}, value: '0' };
    select.getAttribute = function(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; };
    const searchInput = { value: '' };

    const doc = stubDocument();
    doc.querySelector = () => searchInput;

    const prevDocument = global.document;
    const prevWindow = global.window;
    let captured = '';
    global.document = doc;
    global.window = {
        location: {
            search: '?Page=7&PerPage=10&search=old',
            set href(v) { captured = v; }
        }
    };
    try {
        app.applyPerPage(select);
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
    }

    const params = new URLSearchParams(captured.replace(/^\?/, ''));
    assert.strictEqual(params.get('PerPage'), '0', 'All');
    assert.strictEqual(params.has('Page'), false, 'page resets');
    assert.strictEqual(params.has('search'), false, 'an emptied search is dropped');
});

test('applyPerPage with a member prefix keeps the zone section and the searches', () => {
    const select = { attrs: { 'data-prefix': 'member' }, value: '20' };
    select.getAttribute = function(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; };
    const searchInput = { value: '' };

    const doc = stubDocument();
    doc.querySelector = () => searchInput;

    const prevDocument = global.document;
    const prevWindow = global.window;
    let captured = '';
    global.document = doc;
    global.window = {
        location: {
            search: '?memberPage=2&memberPerPage=10&zonePage=3&zonePerPage=50&uq=ali&zq=bet',
            set href(v) { captured = v; }
        }
    };
    try {
        app.applyPerPage(select);
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
    }

    const params = new URLSearchParams(captured.replace(/^\?/, ''));
    assert.strictEqual(params.get('memberPerPage'), '20', 'this section size changes');
    assert.strictEqual(params.has('memberPage'), false, 'this section page resets');
    assert.strictEqual(params.get('zonePage'), '3', 'the other section page is preserved');
    assert.strictEqual(params.get('zonePerPage'), '50', 'the other section size is preserved');
    assert.strictEqual(params.get('uq'), 'ali', 'the user search is preserved');
    assert.strictEqual(params.get('zq'), 'bet', 'the zone search is preserved');
});

// --- Blocked-storage safety (storageGet/storageSet) -------------------------
//
// localStorage can be unavailable or throw on every access (Safari private
// mode, blocked cookies, quota, enterprise policies). The boot block used to
// hit it unguarded, aborting the whole script before the delegated listeners
// were wired — every interaction on the page died with the preference.

test('storageGet returns the stored value when the storage works', () => {
    const store = { 'gozone-sidebar': 'true' };
    const prev = global.localStorage;
    global.localStorage = {
        getItem: (k) => Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null,
        setItem: (k, v) => { store[k] = String(v); }
    };
    try {
        assert.strictEqual(app.storageGet('gozone-sidebar'), 'true');
        assert.strictEqual(app.storageGet('missing'), null);
        app.storageSet('gozone-theme', 'dark');
        assert.strictEqual(store['gozone-theme'], 'dark');
    } finally {
        global.localStorage = prev;
    }
});

test('storageGet/storageSet survive a storage that throws on every access', () => {
    const prev = global.localStorage;
    const boom = () => { throw new Error('SecurityError: storage blocked'); };
    global.localStorage = { getItem: boom, setItem: boom };
    try {
        assert.strictEqual(app.storageGet('gozone-sidebar'), null, 'a blocked read must yield null, not throw');
        assert.doesNotThrow(() => app.storageSet('gozone-theme', 'dark'), 'a blocked write must be swallowed');
    } finally {
        global.localStorage = prev;
    }
});

test('storageGet/storageSet survive localStorage being entirely undefined', () => {
    const prev = global.localStorage;
    delete global.localStorage;
    try {
        assert.strictEqual(app.storageGet('gozone-sidebar'), null);
        assert.doesNotThrow(() => app.storageSet('gozone-sidebar', true));
    } finally {
        global.localStorage = prev;
    }
});

// --- Batch "Clear all comments" flag sync -----------------------------------
//
// The flag is submitted by a per-row hidden input (exactly one 0/1 value per
// row); the checkbox carries no name and only mirrors its state. These tests
// pin the mirror function: a checkbox-named field was sparse (unchecked
// boxes are not submitted) and its indices drifted against the rows, so
// checking row 2 cleared row 1's comments.

function stubCommentClearRow(hiddenValue, checked) {
    const hidden = { name: 'comment_clear', type: 'hidden', value: hiddenValue };
    const row = {
        querySelector(sel) {
            if (sel === 'input[type=hidden][name=comment_clear]') return hidden;
            return null;
        }
    };
    const checkbox = {
        checked: checked,
        closest(sel) { return sel === '.record-row' ? row : null; }
    };
    return { hidden: hidden, checkbox: checkbox };
}

test('syncCommentClearValue writes 1 into the hidden input when checked', () => {
    const ctx = stubCommentClearRow('0', true);
    app.syncCommentClearValue(ctx.checkbox);
    assert.strictEqual(ctx.hidden.value, '1');
});

test('syncCommentClearValue writes 0 into the hidden input when unchecked', () => {
    const ctx = stubCommentClearRow('1', false);
    app.syncCommentClearValue(ctx.checkbox);
    assert.strictEqual(ctx.hidden.value, '0');
});

test('syncCommentClearValue is a no-op outside a record row', () => {
    const orphan = { checked: true, closest() { return null; } };
    app.syncCommentClearValue(orphan); // must not throw
});

// --- Inline edit row resync (saveRecordRow / applyRecordUpdate) -------------
//
// The server normalises record content (FQDN targets dotted, TXT quoted,
// MX/SRV priority embedded then split back out for display). These tests pin
// the resync: after a save, the row attributes (data-original-content,
// data-original-priority, data-disabled), the read-only cells, the status
// badge and the Delete form must all hold the server-normalised values —
// not what the user typed. A desynchronised row made the next inline edit
// append a duplicate record and the Delete form target a stale one.

function stubDeleteForm() {
    const inputs = {
        'content': { name: 'content', value: 'old.target.example.com.' },
        'priority': { name: 'priority', value: '0' }
    };
    return {
        querySelector(sel) {
            const name = sel.replace(/^input\[name=/, '').replace(/\]$/, '');
            return Object.prototype.hasOwnProperty.call(inputs, name) ? inputs[name] : null;
        }
    };
}

function stubInlineRow() {
    const attrs = {
        'data-zone-id': 'example.com',
        'data-csrf': 'csrf-token',
        'data-name': 'www.example.com',
        'data-type': 'CNAME',
        'data-original-content': 'old.target.example.com.',
        'data-original-priority': '0',
        'data-disabled': 'false'
    };
    const els = {
        '.ev-content': { value: 'backup.example.com' },
        '.ev-ttl': { value: '3600' },
        '.ev-prio': { value: '0' },
        '.ev-disabled': { checked: false },
        '.ev-comments': { value: '' },
        '.ev-comment-clear-cb': { checked: false },
        '.rv-content': { textContent: 'old.target.example.com.' },
        '.rv-ttl': { textContent: '300' },
        '.rv-prio': { textContent: '-' },
        '.rv-status': { innerHTML: '<span class="badge badge-active">Active</span>' },
        '.rv-comments': null,
        'form.record-delete': stubDeleteForm()
    };
    return {
        attrs: attrs,
        els: els,
        deleteForm: els['form.record-delete'],
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null; },
        setAttribute(name, value) { attrs[name] = String(value); },
        querySelector(sel) { return Object.prototype.hasOwnProperty.call(els, sel) ? els[sel] : null; },
        querySelectorAll() { return []; }
    };
}

test('applyRecordUpdate resyncs the row from the server-normalised record', () => {
    const row = stubInlineRow();
    app.applyRecordUpdate(row, { content: 'backup.example.com.', priority: 0, disabled: false }, 3600);

    assert.strictEqual(row.attrs['data-original-content'], 'backup.example.com.', 'original-content must hold the normalised content for the next edit');
    assert.strictEqual(row.attrs['data-original-priority'], '0');
    assert.strictEqual(row.attrs['data-disabled'], 'false');
    assert.strictEqual(row.els['.rv-content'].textContent, 'backup.example.com.');
    assert.strictEqual(row.els['.rv-ttl'].textContent, 3600, 'TTL cell follows the saved RRSet');
    assert.strictEqual(row.els['.rv-prio'].textContent, '-');
    assert.strictEqual(row.els['.ev-content'].value, 'backup.example.com.', 'edit textarea stays aligned with the stored value');
    assert.strictEqual(row.deleteForm.querySelector('input[name=content]').value, 'backup.example.com.', 'Delete form content follows the saved record');
});

test('applyRecordUpdate updates the Delete form target', () => {
    const row = stubInlineRow();
    app.applyRecordUpdate(row, { content: 'backup.example.com.', priority: 20, disabled: true }, 60);

    const content = row.deleteForm.querySelector('input[name=content]');
    const prio = row.deleteForm.querySelector('input[name=priority]');
    assert.strictEqual(content.value, 'backup.example.com.', 'Delete must submit the post-edit content');
    assert.strictEqual(prio.value, '20', 'Delete must submit the post-edit priority');
});

test('applyRecordUpdate reads the badge from the saved record, not records[0]', () => {
    const row = stubInlineRow();
    // disabled flag lives on the updated record; a records[0]-based badge
    // shows the wrong status on a multi-record RRSet.
    app.applyRecordUpdate(row, { content: 'x.example.com.', priority: 0, disabled: true }, 3600);
    assert.strictEqual(row.attrs['data-disabled'], 'true');
    assert.ok(row.els['.rv-status'].innerHTML.indexOf('badge-disabled') !== -1, 'badge must reflect the saved record');

    app.applyRecordUpdate(row, { content: 'x.example.com.', priority: 0, disabled: false }, 3600);
    assert.ok(row.els['.rv-status'].innerHTML.indexOf('badge-active') !== -1);
});

test('applyRecordUpdate displays a positive priority and dashes zero', () => {
    const row = stubInlineRow();
    app.applyRecordUpdate(row, { content: 'backup.example.com.', priority: 10, disabled: false }, 3600);
    assert.strictEqual(row.els['.rv-prio'].textContent, '10');
    assert.strictEqual(row.els['.ev-prio'].value, '10');

    app.applyRecordUpdate(row, { content: 'a.example.com.', priority: 0, disabled: false }, 3600);
    assert.strictEqual(row.els['.rv-prio'].textContent, '-');
});

test('saveRecordRow posts the row identity and resyncs from the response', async () => {
    const row = stubInlineRow();
    const btn = { closest(sel) { return sel === 'tr' ? row : null; } };

    const payload = {
        success: true,
        record: {
            name: 'www.example.com', type: 'MX', ttl: 3600,
            records: [{ content: '20 backup.example.com.', priority: 0, disabled: false }]
        },
        updated: { content: 'backup.example.com.', priority: 20, disabled: true }
    };
    const doc = stubDocument();
    doc.setElement('notification', withClassList({ textContent: '', className: 'notification hidden' }));
    const prevDocument = global.document;
    const prevFetch = global.fetch;
    const calls = [];

    global.fetch = function(url, opts) {
        calls.push({ url: url, body: opts.body });
        return Promise.resolve({
            ok: true,
            redirected: false,
            headers: { get: function() { return 'application/json'; } },
            json: function() { return Promise.resolve(payload); }
        });
    };
    global.document = doc;

    try {
        app.saveRecordRow(btn);
        await new Promise(function(res) { setTimeout(res, 10); });
    } finally {
        global.fetch = prevFetch;
        global.document = prevDocument;
    }

    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0].url, '/zones/example.com/records/inline-update');
    const body = calls[0].body;
    assert.ok(body.indexOf('original_content=old.target.example.com.') !== -1, 'request carries the pre-edit content');
    assert.ok(body.indexOf('original_priority=0') !== -1);
    assert.ok(body.indexOf('content=backup.example.com') !== -1);

    // Row now holds the server-normalised identity.
    assert.strictEqual(row.attrs['data-original-content'], 'backup.example.com.');
    assert.strictEqual(row.attrs['data-original-priority'], '20');
    assert.strictEqual(row.attrs['data-disabled'], 'true');
    assert.strictEqual(row.els['.rv-ttl'].textContent, 3600);
    assert.ok(row.els['.rv-status'].innerHTML.indexOf('badge-disabled') !== -1, 'badge from updated.disabled, not records[0].disabled');
    assert.strictEqual(row.deleteForm.querySelector('input[name=content]').value, 'backup.example.com.');
});

// --- RRSet-wide sync (syncSiblingRows / comment purge) -----------------------
//
// TTL and comments are RRSet-wide, but the zone view renders one row per
// record. These tests pin the sync: after an inline save, every sibling row
// of the same name+type must follow the saved TTL and comment state, and a
// purge must empty the textareas — a stale sibling textarea resubmits the old
// comment for the whole RRSet on the next edit.

function stubContainerWith(rows) {
    return { querySelectorAll(sel) { return sel === '.record-row' ? rows : []; } };
}

test('updateRowComments empties the textarea after a purge', () => {
    const row = stubInlineRow();
    row.els['.ev-comments'].value = 'stale comment';
    row.els['.rv-comments'] = {
        textContent: 'stale comment\n',
        parentNode: { removeChild() { row.els['.rv-comments'] = null; } }
    };
    app.updateRowComments(row, 'stale comment', true);
    assert.strictEqual(row.els['.ev-comments'].value, '', 'purge must empty the textarea or the next save resurrects the comment');
    assert.strictEqual(row.els['.ev-comment-clear-cb'].checked, false);
});

test('syncSiblingRows syncs TTL and comments across the RRSet rows', () => {
    const edited = stubInlineRow();
    const sib = stubInlineRow();
    sib.els['.rv-ttl'].textContent = '300';
    sib.els['.ev-ttl'].value = '300';
    sib.els['.ev-comments'].value = 'old rset comment';
    sib.els['.rv-comments'] = {
        textContent: 'old rset comment\n',
        parentNode: { removeChild() { sib.els['.rv-comments'] = null; } }
    };
    sib.els['.ev-comment-clear-cb'].checked = true;
    const other = stubInlineRow();
    other.attrs['data-type'] = 'A';
    other.els['.rv-ttl'].textContent = '300';

    const doc = stubDocument();
    doc.setElement('record-rows', stubContainerWith([edited, sib, other]));
    withDocument(doc, function() {
        app.syncSiblingRows(edited, { ttl: 60 }, 'new rset comment', false);
    });

    assert.strictEqual(sib.els['.rv-ttl'].textContent, 60, 'sibling TTL cell follows the saved RRSet');
    assert.strictEqual(sib.els['.ev-ttl'].value, 60, 'sibling edit widget follows the saved RRSet');
    assert.strictEqual(sib.els['.ev-comments'].value, 'new rset comment', 'sibling textarea mirrors the saved comment');
    assert.strictEqual(sib.els['.rv-comments'].textContent, 'new rset comment\n');
    assert.strictEqual(sib.els['.ev-comment-clear-cb'].checked, false);
    assert.strictEqual(other.els['.rv-ttl'].textContent, '300', 'a different RRSet must not be touched');
});

test('syncSiblingRows purge clears sibling comments and textareas', () => {
    const edited = stubInlineRow();
    const sib = stubInlineRow();
    sib.els['.ev-comments'].value = 'old rset comment';
    sib.els['.rv-comments'] = {
        textContent: 'old rset comment\n',
        parentNode: { removeChild() { sib.els['.rv-comments'] = null; } }
    };

    const doc = stubDocument();
    doc.setElement('record-rows', stubContainerWith([edited, sib]));
    withDocument(doc, function() {
        app.syncSiblingRows(edited, { ttl: 60 }, 'old rset comment', true);
    });

    assert.strictEqual(sib.els['.rv-comments'], null, 'purge removes the sibling read-only comment block');
    assert.strictEqual(sib.els['.ev-comments'].value, '', 'purge empties the sibling textarea');
});

test('syncSiblingRows leaves comments untouched on an empty non-clear save', () => {
    const edited = stubInlineRow();
    const sib = stubInlineRow();
    sib.els['.ev-comments'].value = 'kept comment';
    sib.els['.rv-comments'] = { textContent: 'kept comment\n', parentNode: { removeChild() { sib.els['.rv-comments'] = null; } } };

    const doc = stubDocument();
    doc.setElement('record-rows', stubContainerWith([edited, sib]));
    withDocument(doc, function() {
        // Empty comment without the clear flag means "leave unchanged" on
        // the server — the sibling comment state must stay as stored.
        app.syncSiblingRows(edited, { ttl: 60 }, '', false);
    });

    assert.strictEqual(sib.els['.rv-ttl'].textContent, 60, 'TTL still syncs');
    assert.strictEqual(sib.els['.rv-comments'].textContent, 'kept comment\n', 'comment display must not desynchronise');
    assert.strictEqual(sib.els['.ev-comments'].value, 'kept comment', 'textarea keeps the stored comment');
});

test('saveRecordRow syncs sibling rows of a multi-record RRSet', async () => {
    const row = stubInlineRow();
    const sib = stubInlineRow();
    sib.els['.rv-ttl'].textContent = '300';
    sib.els['.ev-ttl'].value = '300';
    sib.els['.ev-comments'].value = 'old rset comment';
    sib.els['.rv-comments'] = {
        textContent: 'old rset comment\n',
        parentNode: { removeChild() { sib.els['.rv-comments'] = null; } }
    };
    const btn = { closest(sel) { return sel === 'tr' ? row : null; } };

    const payload = {
        success: true,
        record: {
            name: 'www.example.com', type: 'CNAME', ttl: 60,
            records: [
                { content: 'backup.example.com.', priority: 0, disabled: false },
                { content: 'other.example.com.', priority: 0, disabled: false }
            ]
        },
        updated: { content: 'backup.example.com.', priority: 0, disabled: false }
    };
    const doc = stubDocument();
    doc.setElement('notification', withClassList({ textContent: '', className: 'notification hidden' }));
    doc.setElement('record-rows', stubContainerWith([row, sib]));
    const prevDocument = global.document;
    const prevFetch = global.fetch;

    global.fetch = function() {
        return Promise.resolve({
            ok: true,
            redirected: false,
            headers: { get: function() { return 'application/json'; } },
            json: function() { return Promise.resolve(payload); }
        });
    };
    global.document = doc;

    try {
        app.saveRecordRow(btn);
        await new Promise(function(res) { setTimeout(res, 10); });
    } finally {
        global.fetch = prevFetch;
        global.document = prevDocument;
    }

    assert.strictEqual(row.els['.rv-ttl'].textContent, 60, 'edited row shows the saved TTL');
    assert.strictEqual(sib.els['.rv-ttl'].textContent, 60, 'sibling row follows the RRSet-wide TTL');
    assert.strictEqual(sib.els['.ev-comments'].value, 'old rset comment', 'empty non-clear save preserves the stored comment in the sibling textarea');
});

// --- Inline-edit failure feedback (inlineEditFailureMessage) ------------------
//
// The !resp.ok branch used to throw 'HTTP <status>: <raw body>', so a 409
// conflict (JSON body) dumped raw JSON into the notification and never
// reloaded the page. The server contract is now two-fold: the stale
// before-image conflict carries `reload: "true"` in its JSON body (the server
// merged nothing — the page must resync) while other 409s on the endpoint
// (zone busy, PowerDNS conflicts) surface their message and keep the
// operator's edits on screen. inlineEditFailureMessage extracts a
// server-provided `error` string or a plain-text body; the saveRecordRow
// branch treats a reload-flagged 409 as terminal: exactly one reload, no
// notification, nothing propagated downstream.

test('inlineEditFailureMessage returns the server-provided JSON error string', () => {
    assert.strictEqual(app.inlineEditFailureMessage(500, '{"error":"boom"}'), 'boom');
});

test('inlineEditFailureMessage trims and returns a plain-text body', () => {
    assert.strictEqual(
        app.inlineEditFailureMessage(502, '  cache upstream hiccup\n'),
        'cache upstream hiccup'
    );
});

test('inlineEditFailureMessage ignores JSON without a non-empty string error', () => {
    assert.strictEqual(
        app.inlineEditFailureMessage(500, '{"message":"x"}'),
        'HTTP 500'
    );
    assert.strictEqual(
        app.inlineEditFailureMessage(500, '{"error":""}'),
        'HTTP 500'
    );
    assert.strictEqual(
        app.inlineEditFailureMessage(500, '{"error":123}'),
        'HTTP 500'
    );
    assert.strictEqual(
        app.inlineEditFailureMessage(500, '[{"error":"boom"}]'),
        'HTTP 500'
    );
});

test('inlineEditFailureMessage falls back to the generic message on empty or whitespace bodies', () => {
    assert.strictEqual(app.inlineEditFailureMessage(500, ''), 'HTTP 500');
    assert.strictEqual(app.inlineEditFailureMessage(500, '   '), 'HTTP 500');
});

// driveSaveRecordRow stubs fetch/document/window around a single saveRecordRow
// call. status/body model an error response (ok:false); payload models a
// success response (ok:true, JSON). The notification auto-hide timer is
// replaced with a never-firing stub so textContent survives the assertion.
function driveSaveRecordRow(status, body, payload) {
    const row = stubInlineRow();
    const btn = { closest(sel) { return sel === 'tr' ? row : null; } };
    const notificationEl = withClassList({ textContent: '', className: 'notification hidden' });
    const doc = stubDocument();
    doc.setElement('notification', notificationEl);

    let reloads = 0;
    const prevDocument = global.document;
    const prevWindow = global.window;
    const prevFetch = global.fetch;
    const prevSetTimeout = global.setTimeout;
    global.document = doc;
    global.window = { location: { reload: function() { reloads++; } } };
    global.setTimeout = function() { return 1; }; // never fire the auto-hide
    if (payload !== undefined) {
        global.fetch = function() {
            return Promise.resolve({
                ok: true,
                redirected: false,
                headers: { get: function() { return 'application/json'; } },
                json: function() { return Promise.resolve(payload); }
            });
        };
    } else {
        global.fetch = function() {
            return Promise.resolve({
                ok: false,
                status: status,
                text: function() { return Promise.resolve(body); }
            });
        };
    }

    return {
        row: row,
        notificationEl: notificationEl,
        reloadCount: function() { return reloads; },
        run: async function() {
            try {
                app.saveRecordRow(btn);
                // Let the fetch promise chain settle (microtasks + a macrotask).
                await new Promise(function(res) { prevSetTimeout(res, 10); });
            } finally {
                global.document = prevDocument;
                global.window = prevWindow;
                global.fetch = prevFetch;
                global.setTimeout = prevSetTimeout;
            }
        }
    };
}

test('saveRecordRow reloads exactly once on a reload-flagged 409 and shows no error notification', async () => {
    const ctx = driveSaveRecordRow(409, JSON.stringify({ error: 'stale before-image', reload: 'true' }));
    await ctx.run();

    assert.strictEqual(ctx.reloadCount(), 1, 'a reload-flagged 409 means the before-image is stale: the page must reload');
    assert.strictEqual(ctx.notificationEl.textContent, '', 'no notification on the terminal 409 branch');
    assert.ok(
        ctx.notificationEl.className.indexOf('notification-error') === -1,
        'the 409 branch must not surface a "Request failed" error notification'
    );
});

test('saveRecordRow keeps the edits on screen for a zone-busy 409 and surfaces its message', async () => {
    const ctx = driveSaveRecordRow(409, JSON.stringify({ error: 'Zone is busy, try again later' }));
    await ctx.run();

    assert.strictEqual(ctx.reloadCount(), 0, 'a zone-busy 409 must NOT reload: the operator keeps their edits');
    assert.ok(ctx.notificationEl.textContent.indexOf('Zone is busy') !== -1,
        'the zone-busy message must reach the notification, got "' + ctx.notificationEl.textContent + '"');
    assert.ok(ctx.notificationEl.textContent.indexOf('{') === -1,
        'the notification must never contain a raw JSON dump, got "' + ctx.notificationEl.textContent + '"');
});

test('saveRecordRow surfaces a server JSON error without dumping raw JSON', async () => {
    const ctx = driveSaveRecordRow(500, '{"error":"boom"}');
    await ctx.run();

    assert.ok(ctx.notificationEl.textContent.indexOf('boom') !== -1,
        'the server-provided error string must reach the notification, got "' + ctx.notificationEl.textContent + '"');
    assert.ok(ctx.notificationEl.textContent.indexOf('{') === -1,
        'the notification must never contain a raw JSON dump, got "' + ctx.notificationEl.textContent + '"');
    assert.strictEqual(ctx.reloadCount(), 0);
});

test('saveRecordRow shows a plain-text error body verbatim', async () => {
    const ctx = driveSaveRecordRow(500, 'cache upstream hiccup');
    await ctx.run();

    assert.strictEqual(ctx.notificationEl.textContent, 'Request failed: cache upstream hiccup');
});

test('saveRecordRow falls back to a generic message when the JSON error field is missing', async () => {
    const ctx = driveSaveRecordRow(500, '{"message":"x"}');
    await ctx.run();

    assert.ok(ctx.notificationEl.textContent.indexOf('{') === -1,
        'must not dump raw JSON, got "' + ctx.notificationEl.textContent + '"');
    assert.ok(ctx.notificationEl.textContent.indexOf('HTTP 500') !== -1,
        'generic message must carry the status, got "' + ctx.notificationEl.textContent + '"');
});

test('saveRecordRow falls back to a generic message on an empty error body', async () => {
    const ctx = driveSaveRecordRow(500, '');
    await ctx.run();

    assert.ok(ctx.notificationEl.textContent.indexOf('{') === -1,
        'must not dump raw JSON, got "' + ctx.notificationEl.textContent + '"');
    assert.ok(ctx.notificationEl.textContent.indexOf('HTTP 500') !== -1,
        'generic message must carry the status, got "' + ctx.notificationEl.textContent + '"');
});

test('saveRecordRow success path still shows a success notification and does not reload', async () => {
    const ctx = driveSaveRecordRow(null, null, {
        success: true,
        record: { name: 'www.example.com', type: 'CNAME', ttl: 60, records: [] },
        updated: { content: 'backup.example.com.', priority: 0, disabled: false }
    });
    await ctx.run();

    assert.strictEqual(ctx.reloadCount(), 0, 'a successful save must not reload');
    assert.strictEqual(ctx.notificationEl.textContent, 'Record updated');
    assert.ok(ctx.notificationEl.className.indexOf('notification-success') !== -1);
    assert.ok(ctx.notificationEl.className.indexOf('notification-error') === -1);
});

// --- Activity log "View change" toggle (toggleActivityChange) -----------------
//
// The Before/After diff of an activity entry lives in a full-width sibling row
// (colspan=5) that starts hidden via the .hidden class; the toggle button is
// wired through the delegated click listener so opening a change never
// re-flows the log row's cells (the old in-cell <details> did).

// stubActivityToggle models the <button data-action="toggle-activity-change"
// aria-controls="…" aria-expanded="false"> element. closest() reports the
// element itself for the delegated [data-action] probe and null otherwise,
// so the click handler does not mistake the button for a confirm form.
function stubActivityToggle(panelId) {
    const attrs = { 'data-action': 'toggle-activity-change', 'aria-controls': panelId, 'aria-expanded': 'false' };
    return {
        attrs,
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null; },
        setAttribute(name, value) { attrs[name] = value; },
        closest(sel) { return sel === '[data-action]' ? this : null; }
    };
}

// driveToggle wires the delegated listeners against doc and clicks the button
// while the stub document is still installed (the handler runs at dispatch).
function driveToggle(doc, btn) {
    withDocument(doc, () => {
        app.initDelegatedListeners();
        doc.dispatch('click', btn);
    });
}

test('toggleActivityChange shows the hidden change row and flips aria-expanded', () => {
    const doc = stubDocument();
    const panel = withClassList({ className: 'activity-change-row hidden' });
    doc.setElement('activity-change-7', panel);
    const btn = stubActivityToggle('activity-change-7');

    driveToggle(doc, btn);

    assert.strictEqual(panel.classList.contains('hidden'), false, 'first click removes .hidden from the change row');
    assert.strictEqual(btn.attrs['aria-expanded'], 'true', 'aria-expanded reflects the open row');
});

test('toggleActivityChange hides the change row again on the second click', () => {
    const doc = stubDocument();
    const panel = withClassList({ className: 'activity-change-row hidden' });
    doc.setElement('activity-change-7', panel);
    const btn = stubActivityToggle('activity-change-7');

    withDocument(doc, () => {
        app.initDelegatedListeners();
        doc.dispatch('click', btn);
        doc.dispatch('click', btn);
    });

    assert.strictEqual(panel.classList.contains('hidden'), true, 'second click re-adds .hidden');
    assert.strictEqual(btn.attrs['aria-expanded'], 'false', 'aria-expanded reflects the closed row');
});

test('toggleActivityChange is a no-op when the change row is missing', () => {
    const doc = stubDocument();
    // No element registered for the id: getElementById returns null.
    const btn = stubActivityToggle('activity-change-7');

    driveToggle(doc, btn);

    assert.strictEqual(btn.attrs['aria-expanded'], 'false', 'a missing panel leaves aria-expanded untouched');
});

// --- RFC 2317 zone IDs in generated fetch URLs -------------------------------
//
// Reverse-delegation zones carry a slash in their PowerDNS zone ID
// ("0/25.2.0.192.in-addr.arpa."). The zone ID is read raw from data-zone-id
// (a dataset value, correctly unescaped) and interpolated into the request
// path; without encodeURIComponent the slash makes the ID span two path
// segments, so the {zone_id} route value truncates to "0" and the request
// 404s or hits the wrong zone.

test('saveRecordRow percent-encodes a slash-carrying (RFC 2317) zone ID in the fetch URL', async () => {
    const row = stubInlineRow();
    row.attrs['data-zone-id'] = '0/25.2.0.192.in-addr.arpa.';
    const btn = { closest(sel) { return sel === 'tr' ? row : null; } };

    const payload = {
        success: true,
        record: {
            name: 'www.example.com', type: 'CNAME', ttl: 60,
            records: [{ content: 'backup.example.com.', priority: 0, disabled: false }]
        },
        updated: { content: 'backup.example.com.', priority: 0, disabled: false }
    };
    const doc = stubDocument();
    doc.setElement('notification', withClassList({ textContent: '', className: 'notification hidden' }));
    const prevDocument = global.document;
    const prevFetch = global.fetch;
    const calls = [];

    global.fetch = function(url, opts) {
        calls.push({ url: url, body: opts.body });
        return Promise.resolve({
            ok: true,
            redirected: false,
            headers: { get: function() { return 'application/json'; } },
            json: function() { return Promise.resolve(payload); }
        });
    };
    global.document = doc;

    try {
        app.saveRecordRow(btn);
        await new Promise(function(res) { setTimeout(res, 10); });
    } finally {
        global.fetch = prevFetch;
        global.document = prevDocument;
    }

    assert.strictEqual(calls.length, 1, 'exactly one inline-update request');
    assert.strictEqual(
        calls[0].url,
        '/zones/0%2F25.2.0.192.in-addr.arpa./records/inline-update',
        'the slash in the zone ID must be %2F-encoded so the ID stays one path segment'
    );
    assert.strictEqual(
        row.attrs['data-zone-id'],
        '0/25.2.0.192.in-addr.arpa.',
        'the row dataset keeps the raw zone ID — only the URL is encoded'
    );
});

// stubConfirmDialogElement models the modal confirmDialog() lazily builds via
// document.createElement: an overlay with Cancel/Confirm buttons whose click
// listeners are captured so the test can resolve the dialog. classList comes
// from withClassList (backed by className, like the browser's live classList).
function stubConfirmDialogElement() {
    const listeners = { ok: [], cancel: [], overlay: [] };
    const okBtn = {
        textContent: '',
        className: '',
        addEventListener(type, fn) { if (type === 'click') listeners.ok.push(fn); },
        focus() {}
    };
    const cancelBtn = {
        textContent: '',
        className: '',
        addEventListener(type, fn) { if (type === 'click') listeners.cancel.push(fn); },
        focus() {}
    };
    const el = {
        className: '',
        innerHTML: '',
        attrs: {},
        setAttribute(name, value) { this.attrs[name] = value; },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; },
        querySelector(sel) {
            if (sel === '[data-confirm-ok]') return okBtn;
            if (sel === '[data-confirm-cancel]') return cancelBtn;
            return null;
        },
        addEventListener(type, fn) { if (type === 'click') listeners.overlay.push(fn); },
        clickOk() { for (const fn of listeners.ok) fn(); }
    };
    return withClassList(el);
}

// stubBulkDeleteDocument wires the DOM surface the records bulk-delete flow
// touches: one checked record row, the bulk bar carrying the raw zone ID, the
// confirm-dialog element createElement() hands out, and the notification
// region. Returns the dialog stub so the test can click Confirm.
function stubBulkDeleteDocument(zoneID) {
    const doc = stubDocument();
    const dialog = stubConfirmDialogElement();
    const recordRow = {
        attrs: {
            'data-name': 'www.example.com',
            'data-type': 'A',
            'data-original-content': '192.0.2.1',
            'data-original-priority': '0'
        },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; }
    };
    const checkbox = { checked: true, closest(sel) { return sel === 'tr' ? recordRow : null; } };
    const bar = {
        attrs: { 'data-csrf': 'csrf-token', 'data-zone-id': zoneID },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; }
    };
    doc.createElement = () => dialog;
    doc.body = { appendChild() {} };
    doc.querySelectorAll = (sel) => (sel === '.record-select' ? [checkbox] : []);
    doc.setElement('confirm-dialog-message', { textContent: '' });
    doc.setElement('bulk-actions-bar', bar);
    doc.setElement('notification', withClassList({ textContent: '', className: 'notification hidden' }));
    return { doc, dialog };
}

test('records bulk delete percent-encodes a slash-carrying (RFC 2317) zone ID in the endpoint URL', async () => {
    const ctx = stubBulkDeleteDocument('0/25.2.0.192.in-addr.arpa.');
    const btn = {
        attrs: { 'data-action': 'bulk-delete-selected' },
        getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; },
        closest(sel) { return sel === '[data-action]' ? this : null; }
    };

    const prevDocument = global.document;
    const prevWindow = global.window;
    const prevFetch = global.fetch;
    const prevSetTimeout = global.setTimeout;
    const calls = [];
    let reloads = 0;

    global.document = ctx.doc;
    global.window = { location: { reload() { reloads++; } } };
    global.setTimeout = function() { return 1; }; // never fire the notification auto-hide
    global.fetch = function(url, opts) {
        calls.push({ url: url, body: opts.body });
        return Promise.resolve({
            ok: true,
            redirected: false,
            headers: { get: function() { return 'application/json'; } },
            json: function() { return Promise.resolve({ success: true, deleted: 1 }); }
        });
    };

    try {
        app.initDelegatedListeners();
        // Click "Delete selected": bulkDelete runs up to the confirm dialog.
        ctx.doc.dispatch('click', btn);
        await new Promise((res) => prevSetTimeout(res, 10));
        // Operator confirms: the fetch must go out against the encoded URL.
        ctx.dialog.clickOk();
        await new Promise((res) => prevSetTimeout(res, 10));
    } finally {
        global.document = prevDocument;
        global.window = prevWindow;
        global.fetch = prevFetch;
        global.setTimeout = prevSetTimeout;
    }

    assert.strictEqual(calls.length, 1, 'exactly one bulk-delete request after confirmation');
    assert.strictEqual(
        calls[0].url,
        '/zones/0%2F25.2.0.192.in-addr.arpa./records/bulk-delete',
        'the slash in the zone ID must be %2F-encoded so the ID stays one path segment'
    );
    assert.strictEqual(reloads, 1, 'a successful bulk delete reloads the page');
});
