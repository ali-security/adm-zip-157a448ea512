"use strict";

const { expect } = require("chai");
const pth = require("path");
const fs = require("fs");
const os = require("os");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only proves that the textual extraction path stays under the
// target folder. When a component of that path already exists inside the
// target folder as a symlink (or a Windows junction) pointing elsewhere,
// mkdir()/open() followed it and the archive was written outside the target.
// Every extraction entry point must refuse to write through such a link.

const isWin = process.platform === "win32";

// Creates a link at `linkPath` pointing at `targetPath`. Directory links use a
// junction on Windows, which does not need the symlink privilege. Returns false
// when the platform/user cannot create links at all so the test can be skipped.
function makeLink(targetPath, linkPath, isDir) {
    const type = isDir ? (isWin ? "junction" : "dir") : "file";
    try {
        fs.symlinkSync(targetPath, linkPath, type);
        return true;
    } catch (e) {
        if (e && (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS" || e.code === "ENOTSUP")) return false;
        throw e;
    }
}

function zipWith(entries) {
    const zip = new Zip();
    entries.forEach(function (e) {
        if (e.endsWith("/")) {
            zip.addFile(e, null);
        } else {
            zip.addFile(e, Buffer.from("pwned"));
        }
    });
    return new Zip(zip.toBuffer());
}

function expectRejected(promise) {
    return promise.then(
        function () {
            throw new Error("extractAllToAsync should have rejected");
        },
        function (err) {
            return err;
        }
    );
}

describe("symlink extraction (CVE-2026-76845)", function () {
    let base, target, outside;

    beforeEach(function () {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
    });

    afterEach(function () {
        // lstat-based removal: links are unlinked, never followed
        rimraf.sync(base, { disableGlob: true });
    });

    // target/evil -> outside
    function linkDirIntoTarget(ctx) {
        if (!makeLink(outside, pth.join(target, "evil"), true)) ctx.skip();
    }

    describe("extractAllTo", function () {
        it("does not write a file through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/pwned.txt"]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });

        it("does not create directories through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/", "evil/sub/", "evil/sub/pwned.txt"]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
        });

        it("does not overwrite a file through a symlinked file", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!makeLink(secret, pth.join(target, "link.txt"), false)) this.skip();
            const zip = zipWith(["link.txt"]);

            expect(() => zip.extractAllTo(target, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(secret, "utf8")).to.equal("original");
        });

        it("does not create a file through a dangling symlink", function () {
            const victim = pth.join(outside, "created.txt");
            if (!makeLink(victim, pth.join(target, "dangling.txt"), false)) this.skip();
            const zip = zipWith(["dangling.txt"]);

            expect(() => zip.extractAllTo(target, false)).to.throw(/file in the way/);
            expect(fs.existsSync(victim)).to.equal(false);
        });
    });

    describe("extractEntryTo", function () {
        it("does not write a single file through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/pwned.txt"]);

            expect(() => zip.extractEntryTo("evil/pwned.txt", target, true, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });

        it("does not write directory children through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/", "evil/pwned.txt"]);

            expect(() => zip.extractEntryTo("evil/", target, true, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });

        it("does not write through a symlink named by outFileName", function () {
            const secret = pth.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!makeLink(secret, pth.join(target, "renamed.txt"), false)) this.skip();
            const zip = zipWith(["a.txt"]);

            expect(() => zip.extractEntryTo("a.txt", target, false, true, false, "renamed.txt")).to.throw(/file in the way/);
            expect(fs.readFileSync(secret, "utf8")).to.equal("original");
        });
    });

    describe("extractAllToAsync", function () {
        it("does not write a file through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/pwned.txt"]);

            return expectRejected(zip.extractAllToAsync(target, true)).then(function (err) {
                expect(String(err && err.message)).to.match(/file in the way/);
                expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
            });
        });

        it("does not create directories through a symlinked directory", function () {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/", "evil/sub/", "evil/sub/pwned.txt"]);

            return expectRejected(zip.extractAllToAsync(target, true)).then(function () {
                expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
            });
        });

        it("reports the error through the callback", function (done) {
            linkDirIntoTarget(this);
            const zip = zipWith(["evil/pwned.txt"]);
            let called = false;

            zip.extractAllToAsync(target, true, false, function (err) {
                if (called) return;
                called = true;
                try {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/file in the way/);
                    expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });

    describe("legitimate extraction", function () {
        it("still extracts nested entries into real directories", function () {
            const zip = zipWith(["dir/", "dir/sub/", "dir/sub/file.txt", "top.txt"]);
            zip.extractAllTo(target, true);

            expect(fs.readFileSync(pth.join(target, "dir", "sub", "file.txt"), "utf8")).to.equal("pwned");
            expect(fs.readFileSync(pth.join(target, "top.txt"), "utf8")).to.equal("pwned");
        });

        it("still extracts when the target folder itself is reached through a symlink", function () {
            const realRoot = pth.join(base, "real");
            const linkedRoot = pth.join(base, "linked");
            fs.mkdirSync(realRoot);
            if (!makeLink(realRoot, linkedRoot, true)) this.skip();
            const zip = zipWith(["dir/file.txt"]);

            zip.extractAllTo(linkedRoot, true);
            expect(fs.readFileSync(pth.join(realRoot, "dir", "file.txt"), "utf8")).to.equal("pwned");
        });

        it("still extracts asynchronously into real directories", function () {
            const zip = zipWith(["dir/", "dir/file.txt"]);

            return zip.extractAllToAsync(target, true).then(function () {
                expect(fs.readFileSync(pth.join(target, "dir", "file.txt"), "utf8")).to.equal("pwned");
            });
        });
    });

    describe("Utils.assertPathSafe", function () {
        it("rejects a symlinked component below the root", function () {
            linkDirIntoTarget(this);
            const utils = new Utils();

            expect(() => utils.assertPathSafe(target, pth.join(target, "evil", "x.txt"))).to.throw(/file in the way/);
            expect(() => utils.assertPathSafe(target, pth.join(target, "evil"))).to.throw(/file in the way/);
        });

        it("accepts the root, missing paths and real directories", function () {
            const utils = new Utils();
            fs.mkdirSync(pth.join(target, "real"));

            expect(() => utils.assertPathSafe(target, target)).to.not.throw();
            expect(() => utils.assertPathSafe(target, pth.join(target, "missing", "x.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(target, pth.join(target, "real", "x.txt"))).to.not.throw();
        });
    });
});
