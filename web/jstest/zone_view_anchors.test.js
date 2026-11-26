'use strict';

// Contract test between web/static/js/app.js and the REAL
// web/templates/zone_view.html, run with `node --test web/jstest/`.
//
// syncSiblingRows (app.js) propagates an inline save's TTL/comment to the
// other rows of the same RRSet, but it locates those rows through
// document.getElementById('record-rows') + querySelectorAll('.record-row').
// Those anchors were introduced for the record_create batch form; the zone
// view's records <tbody> never carried them, so on the zone view the lookup
// returned null and the propagation silently did nothing — the next sibling
// edit resubmitted its stale TTL and resurrected purged comments.
//
// The app.test.js suite exercises syncSiblingRows against a stub DOM that
// declares the anchors itself, so it passed while the real page lacked them.
// That is why this test loads the real template file instead of a stub: the
// contract under test is precisely "the markup the server renders carries
// the anchors the shipped JS queries".

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const templatePath = path.join(__dirname, '..', 'templates', 'zone_view.html');
const appJsPath = path.join(__dirname, '..', 'static', 'js', 'app.js');

// recordsTbodyBlock slices the records <tbody> out of the template. The
// records table is the only one carrying the records-table class; the tbody
// we want is the first one after it (the metadata/DNSSEC/activity tables
// come later in the file and must not be picked up).
function recordsTbodyBlock(src) {
    const tableIdx = src.indexOf('records-table');
    assert.ok(tableIdx !== -1, 'zone_view.html must render the records table (records-table class)');
    const tbodyMatch = /<tbody[^>]*>/.exec(src.slice(tableIdx));
    assert.ok(tbodyMatch, 'records table must contain a <tbody>');
    const start = tableIdx + tbodyMatch.index;
    const end = src.indexOf('</tbody>', start);
    assert.ok(end > start, 'records <tbody> must have a closing </tbody>');
    return src.slice(start, end);
}

test('zone_view.html records tbody carries id="record-rows"', () => {
    const src = fs.readFileSync(templatePath, 'utf8');
    // syncSiblingRows does document.getElementById('record-rows'); the
    // records <tbody> is the container it must find on the zone view. Assert
    // on the exact tbody block (not the whole file) so the id must sit on
    // the records tbody itself, not on any unrelated one.
    const block = recordsTbodyBlock(src);
    assert.match(block, /(^|\s)id="record-rows"/,
        'the records <tbody> in zone_view.html must carry id="record-rows" ' +
        '(syncSiblingRows looks the container up by that id)');
});

test('zone_view.html record rows carry class="record-row"', () => {
    const src = fs.readFileSync(templatePath, 'utf8');
    const block = recordsTbodyBlock(src);
    const rowTags = block.match(/<tr[^>]*data-name="[^"]*"[^>]*>/g) || [];
    assert.ok(rowTags.length > 0,
        'the records <tbody> must render at least one <tr data-name="..."> record row');
    for (const tag of rowTags) {
        // Match record-row as a whitespace-delimited class token: a substring
        // check would also accept unrelated classes like "record-row-old".
        const classAttr = /class="([^"]*)"/.exec(tag);
        const tokens = classAttr ? classAttr[1].trim().split(/\s+/) : [];
        assert.ok(tokens.includes('record-row'),
            'every record row <tr> must carry class="record-row" ' +
            '(syncSiblingRows finds sibling rows via querySelectorAll(\'.record-row\')), got: ' + tag);
    }
});

test('app.js still queries the record-rows anchors (selector drift guard)', () => {
    const src = fs.readFileSync(appJsPath, 'utf8');
    // If the JS anchors are ever renamed, the template assertions above must
    // be revisited in the same change — this guard keeps the test meaningful
    // instead of silently testing anchors nothing looks up anymore.
    assert.ok(src.includes("getElementById('record-rows')"),
        "app.js must still look the records container up via getElementById('record-rows')");
    assert.ok(src.includes("querySelectorAll('.record-row')"),
        "app.js must still find sibling rows via querySelectorAll('.record-row')");
});
