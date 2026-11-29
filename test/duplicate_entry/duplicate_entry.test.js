"use strict";

// GHSA-p634-w6r4-rjp2: an archive can declare the same entry name twice. adm-zip
// kept both entries in its entry list (walked by extractAllTo/getEntries) but only
// the last one in its name table (used by getEntry/readFile), so an application
// that validated getEntry(name) before extracting could approve one file while
// different bytes were written to disk under that name. Such archives are now
// rejected when their entries are read.

const assert = require("assert");
const fs = require("fs");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

const DUPLICATE = /Duplicate entry name/;

// Builds an archive with two entries named "b.txt": the first holds "FIRST",
// the second "SECOND" (reproduces the advisory's PoC).
function makeDuplicateArchive() {
    const zip = new Zip({ noSort: true });
    zip.addFile("a.txt", Buffer.from("FIRST"));
    zip.addFile("b.txt", Buffer.from("SECOND"));
    const buf = Buffer.from(zip.toBuffer());

    // rename "a.txt" to "b.txt" in both the local and the central header
    const from = Buffer.from("a.txt");
    const to = Buffer.from("b.txt");
    let renamed = 0;
    let pos = buf.indexOf(from);
    while (pos !== -1) {
        to.copy(buf, pos);
        renamed++;
        pos = buf.indexOf(from, pos + from.length);
    }
    assert.strictEqual(renamed, 2, "expected the name in one local and one central header");
    return buf;
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    const destination = pth.join(__dirname, "xxx");

    afterEach((done) => rimraf(destination, done));

    it("getEntry() refuses an archive with a duplicated entry name", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.getEntry("b.txt"), DUPLICATE);
    });

    it("readFile() refuses an archive with a duplicated entry name", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.readFile("b.txt"), DUPLICATE);
    });

    it("getEntries() refuses an archive with a duplicated entry name", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.getEntries(), DUPLICATE);
    });

    it("rejects the archive at load time when entries are read eagerly", () => {
        const buf = makeDuplicateArchive();
        assert.throws(() => new Zip(buf, { readEntries: true }), DUPLICATE);
    });

    it("extractAllTo() refuses the archive and writes nothing to disk", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.extractAllTo(destination, true), DUPLICATE);
        assert.strictEqual(fs.existsSync(pth.join(destination, "b.txt")), false);
    });

    it("extractAllToAsync() rejects the archive and writes nothing to disk", () => {
        const zip = new Zip(makeDuplicateArchive());
        return zip.extractAllToAsync(destination, true).then(
            () => assert.fail("extractAllToAsync should have rejected the duplicate entry"),
            (err) => {
                assert.ok(DUPLICATE.test(err.message), err.message);
                assert.strictEqual(fs.existsSync(pth.join(destination, "b.txt")), false);
            }
        );
    });

    it("getEntry() and extractAllTo() cannot resolve one name to different content", () => {
        // validate-then-extract workflow from the advisory
        const buf = makeDuplicateArchive();
        let approved = null;
        try {
            approved = new Zip(buf).readFile("b.txt");
        } catch (e) {
            assert.ok(DUPLICATE.test(e.message), e.message);
        }
        if (approved !== null) {
            // default policy (no overwrite): the first "b.txt" is the one kept on disk
            new Zip(buf).extractAllTo(destination);
            const written = fs.readFileSync(pth.join(destination, "b.txt"));
            assert.strictEqual(written.toString(), approved.toString());
        }
        assert.strictEqual(approved, null, "archive with a duplicated entry name was accepted");
    });

    it("still reads archives whose entry names are distinct", () => {
        const zip = new Zip({ noSort: true });
        zip.addFile("a.txt", Buffer.from("FIRST"));
        zip.addFile("b.txt", Buffer.from("SECOND"));
        const reopened = new Zip(zip.toBuffer(), { readEntries: true });
        assert.strictEqual(reopened.readFile("a.txt").toString(), "FIRST");
        assert.strictEqual(reopened.readFile("b.txt").toString(), "SECOND");

        reopened.extractAllTo(destination, true);
        assert.strictEqual(fs.readFileSync(pth.join(destination, "a.txt")).toString(), "FIRST");
        assert.strictEqual(fs.readFileSync(pth.join(destination, "b.txt")).toString(), "SECOND");
    });

    it("does not treat Object.prototype member names as duplicates", () => {
        const names = ["toString", "hasOwnProperty", "valueOf", "constructor", "__proto__"];
        const zip = new Zip();
        names.forEach((name) => zip.addFile(name, Buffer.from("content of " + name)));
        const reopened = new Zip(zip.toBuffer(), { readEntries: true });
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            names.slice().sort()
        );
        names.forEach((name) => assert.strictEqual(reopened.readFile(name).toString(), "content of " + name));
    });
});
