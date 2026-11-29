"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const pth = require("path");
const fs = require("fs");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for GHSA-c6fg-446q-cg94:
// getDataAsync() inflated DEFLATED entries through a zlib stream, and the
// streaming API ignores maxOutputLength. The synchronous getData() path is
// capped at the entry's declared uncompressed size, but the asynchronous path
// (getDataAsync / readFileAsync / readAsTextAsync / extractAllToAsync)
// decompressed without any limit, so a small archive could expand to an
// arbitrary amount of memory. A declared size of 0 must not disable the cap
// either (GHSA-rcw4-f5rp-g42v).

const nodeMajor = +process.versions.node.split(".")[0];

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single DEFLATED-entry zip whose headers carry a valid crc for
// `payload` but declare `declaredSize` uncompressed bytes.
function craftDeflated(payload, declaredSize) {
    const name = Buffer.from("bomb.bin");
    const content = zlib.deflateRawSync(payload);
    const crc = Utils.crc32(payload);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

// Call getDataAsync and collect every callback invocation, so a test can also
// assert the callback fires exactly once.
function getDataAsyncCalls(entry) {
    return new Promise((resolve) => {
        const calls = [];
        entry.getDataAsync(function (data, err) {
            calls.push({ data, err });
            // give a late second invocation the chance to show up
            setTimeout(() => resolve(calls), 50);
        });
    });
}

describe("decompression bomb (async size cap) - GHSA-c6fg-446q-cg94", () => {
    // 4 MB of a single byte deflates to a few KB but inflates in many chunks
    const BOMB = Buffer.alloc(4 * 1024 * 1024, 0x41);
    const DECLARED = 1024;
    const destination = pth.join(".", "test", "xxx_async_bomb");

    afterEach((done) => rimraf(destination, done));

    it("getDataAsync rejects output larger than the declared size", async () => {
        const zip = new Zip(craftDeflated(BOMB, DECLARED));
        const calls = await getDataAsyncCalls(zip.getEntries()[0]);
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].err).to.be.an("error");
        expect(calls[0].err.message).to.match(/exceeds the declared uncompressed size/);
        expect(calls[0].data.length).to.be.at.most(DECLARED);
    });

    it("getDataAsync does not treat a declared size of 0 as unlimited", async () => {
        const zip = new Zip(craftDeflated(BOMB, 0));
        const calls = await getDataAsyncCalls(zip.getEntries()[0]);
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].err).to.be.an("error");
        expect(calls[0].err.message).to.match(/exceeds the declared uncompressed size/);
        expect(calls[0].data.length).to.equal(0);
    });

    it("getData and getDataAsync agree on a bomb declaring size 0", async () => {
        const zip = new Zip(craftDeflated(BOMB, 0));
        const entry = zip.getEntries()[0];
        if (nodeMajor >= 15) {
            // zlib's sync API honours maxOutputLength from Node 15 on
            expect(() => entry.getData()).to.throw();
        }
        const calls = await getDataAsyncCalls(entry);
        expect(calls[0].err).to.be.an("error");
    });

    it("readFileAsync surfaces the size-cap error", async () => {
        const zip = new Zip(craftDeflated(BOMB, DECLARED));
        const result = await new Promise((resolve) => {
            zip.readFileAsync("bomb.bin", (data, err) => resolve({ data, err }));
        });
        expect(result.err).to.be.an("error");
        expect(result.data.length).to.be.at.most(DECLARED);
    });

    it("readAsTextAsync surfaces the size-cap error", async () => {
        const zip = new Zip(craftDeflated(BOMB, DECLARED));
        const result = await new Promise((resolve) => {
            zip.readAsTextAsync("bomb.bin", (data, err) => resolve({ data, err }));
        });
        expect(result.err).to.be.an("error");
        expect(result.data.length).to.be.at.most(DECLARED);
    });

    it("extractAllToAsync fails instead of writing the inflated bomb", async () => {
        const zip = new Zip(craftDeflated(BOMB, DECLARED));
        let error;
        try {
            await zip.extractAllToAsync(destination, true);
        } catch (e) {
            error = e;
        }
        expect(error).to.be.an("error");
        expect(error.message).to.match(/exceeds the declared uncompressed size/);
        const target = pth.join(destination, "bomb.bin");
        if (fs.existsSync(target)) {
            expect(fs.statSync(target).size).to.be.at.most(DECLARED);
        }
    });

    it("getDataAsync still reads an entry whose output matches its declared size", async () => {
        const payload = Buffer.alloc(256 * 1024);
        for (let i = 0; i < payload.length; i++) payload[i] = (i * 31 + (i >> 7)) & 0xff;
        const zip = new Zip(craftDeflated(payload, payload.length));
        const calls = await getDataAsyncCalls(zip.getEntries()[0]);
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].err).to.equal(undefined);
        expect(calls[0].data.equals(payload)).to.equal(true);
    });

    it("getDataAsync still reads a legitimate DEFLATED entry written by adm-zip", async () => {
        const writer = new Zip();
        const payload = Buffer.from("hello world ".repeat(20000));
        writer.addFile("d.txt", payload);
        const zip = new Zip(writer.toBuffer());
        const calls = await getDataAsyncCalls(zip.getEntry("d.txt"));
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].err).to.equal(undefined);
        expect(calls[0].data.equals(payload)).to.equal(true);
    });

    it("getData and getDataAsync still read a genuinely empty DEFLATED entry", async () => {
        const zip = new Zip(craftDeflated(Buffer.alloc(0), 0));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        const calls = await getDataAsyncCalls(entry);
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].err).to.equal(undefined);
        expect(calls[0].data.length).to.equal(0);
    });
});
