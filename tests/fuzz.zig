// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! What the ciphers and modes must do with keys and data nobody chose.
//!
//! A block cipher is an odd thing to fuzz: it takes fixed-size input and has
//! no parser to confuse, so there is no malformed input to find. What these
//! properties are actually for is the *modes*, where there is real room to be
//! wrong -- an off-by-one on the last partial block, a chaining value read
//! after it has been overwritten by an in-place operation, a length that is
//! not a whole number of blocks reaching a mode that cannot take one.
//!
//! So the properties are round trips, and the thing they are looking for is
//! any (key, iv, length) where encrypting and decrypting do not compose to
//! the identity. That is the bug a fixed test vector cannot find, because a
//! vector only ever exercises the one length it was written for.
//!
//! Each target is an ordinary test as well as a fuzz target, so `zig build
//! test` runs the same properties on the seeds checked in beside them.

const builtin = @import("builtin");
const std = @import("std");
const Allocator = std.mem.Allocator;
const testing = std.testing;
const Smith = std.testing.Smith;

const des = @import("std_crypto_ext");
const Des = des.Des;
const Des3 = des.Des3;
const modes = des.modes;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes192 = des.Aes192;
const AesEncryptCtx = std.crypto.core.aes.AesEncryptCtx;
const rsa = des.rsa;
const der = @import("der");
const pem = @import("pem");
const hash_mldsa = des.hash_mldsa;
const pq_keys = des.pq_keys;
const slh_dsa = des.slh_dsa;
const lms = des.lms;
const x509 = des.x509;
const P521Ecdsa = des.ecdsa.EcdsaP521Sha512;
const Sha256 = std.crypto.hash.sha2.Sha256;
const SecretBox = des.XChaCha20SecretBox;
const hChaCha20 = des.hChaCha20;
const merkle = des.merkle;
const merkle_reference = @import("merkle_reference.zig");
const trust_anchor_id = des.trust_anchor_id;

/// Unused here -- nothing in this library allocates -- but the standalone
/// driver sets it, so it has to exist.
pub var backing: Allocator = if (builtin.is_test) testing.allocator else undefined;

/// The lengths most likely to be where a mode goes wrong: nothing, one byte,
/// either side of a block for both block sizes, and a couple of whole blocks.
const interesting_lengths = [_]usize{ 0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 64, 65 };

// -- CBC --------------------------------------------------------------------

/// CBC over DES: encrypt then decrypt is the identity, for every whole number
/// of blocks. Also that it works in place, which is how a datagram is
/// decrypted where it landed.
fn cbcProperty(input: []const u8) !void {
    if (input.len < Des.key_length + Des.block_length) return;
    const key = input[0..Des.key_length].*;
    const iv = input[Des.key_length..][0..Des.block_length].*;
    const body = input[Des.key_length + Des.block_length ..];

    // CBC cannot encrypt a partial block, so round down. A caller who passes
    // one trips an assertion in a safe build and undefined behaviour in a
    // fast one, which is why the contract is theirs to check first.
    const len = body.len - body.len % Des.block_length;
    if (len == 0) return;
    const plaintext = body[0..len];

    var buffer: [4096]u8 = undefined;
    if (len > buffer.len) return;

    modes.cbcEncrypt(Des.EncryptCtx, Des.initEnc(key), buffer[0..len], plaintext, iv);
    var back: [4096]u8 = undefined;
    modes.cbcDecrypt(Des.DecryptCtx, Des.initDec(key), back[0..len], buffer[0..len], iv);
    try testing.expectEqualSlices(u8, plaintext, back[0..len]);

    // And in place, both ways.
    var scratch: [4096]u8 = undefined;
    @memcpy(scratch[0..len], plaintext);
    modes.cbcEncrypt(Des.EncryptCtx, Des.initEnc(key), scratch[0..len], scratch[0..len], iv);
    try testing.expectEqualSlices(u8, buffer[0..len], scratch[0..len]);
    modes.cbcDecrypt(Des.DecryptCtx, Des.initDec(key), scratch[0..len], scratch[0..len], iv);
    try testing.expectEqualSlices(u8, plaintext, scratch[0..len]);
}

test "fuzz cbc" {
    for (cipher_seeds) |seed| try cbcProperty(seed);
    try testing.fuzz({}, fuzzCbc, .{});
}

fn fuzzCbc(_: void, smith: *Smith) !void {
    var buffer: [2048]u8 = undefined;
    const len = smith.slice(&buffer);
    try cbcProperty(buffer[0..len]);
}

// -- CFB --------------------------------------------------------------------

/// CFB over AES-128, which is what SNMPv3 privacy actually uses. Being a
/// stream mode it takes any length, so every length is fair game -- and the
/// partial final block is exactly where a mode like this goes wrong.
fn cfbProperty(input: []const u8) !void {
    const key_length = 16;
    const block_length = 16;
    if (input.len < key_length + block_length) return;
    const key = input[0..key_length].*;
    const iv = input[key_length..][0..block_length].*;
    const plaintext = input[key_length + block_length ..];

    var buffer: [4096]u8 = undefined;
    if (plaintext.len > buffer.len) return;
    const len = plaintext.len;

    modes.cfbEncrypt(AesEncryptCtx(Aes128), Aes128.initEnc(key), buffer[0..len], plaintext, iv);
    var back: [4096]u8 = undefined;
    // Decrypting takes an *encryption* context: CFB only runs the cipher
    // forwards. Handing it a decryption context is the mistake this asserts
    // against by simply not having one to hand.
    modes.cfbDecrypt(AesEncryptCtx(Aes128), Aes128.initEnc(key), back[0..len], buffer[0..len], iv);
    try testing.expectEqualSlices(u8, plaintext, back[0..len]);

    // In place.
    var scratch: [4096]u8 = undefined;
    @memcpy(scratch[0..len], plaintext);
    modes.cfbEncrypt(AesEncryptCtx(Aes128), Aes128.initEnc(key), scratch[0..len], scratch[0..len], iv);
    try testing.expectEqualSlices(u8, buffer[0..len], scratch[0..len]);
    modes.cfbDecrypt(AesEncryptCtx(Aes128), Aes128.initEnc(key), scratch[0..len], scratch[0..len], iv);
    try testing.expectEqualSlices(u8, plaintext, scratch[0..len]);

    // AES-192 through the same mode, because it is this library's own cipher
    // rather than std's and so has nobody else's test suite behind it.
    if (input.len >= 24 + block_length) {
        const key192 = input[0..24].*;
        const iv192 = input[24..][0..block_length].*;
        const body = input[24 + block_length ..];
        if (body.len <= buffer.len) {
            var enc: [4096]u8 = undefined;
            modes.cfbEncrypt(Aes192.EncryptCtx, Aes192.initEnc(key192), enc[0..body.len], body, iv192);
            var dec: [4096]u8 = undefined;
            modes.cfbDecrypt(Aes192.EncryptCtx, Aes192.initEnc(key192), dec[0..body.len], enc[0..body.len], iv192);
            try testing.expectEqualSlices(u8, body, dec[0..body.len]);
        }
    }

    // A prefix of the plaintext must encrypt to a prefix of the ciphertext:
    // CFB is a stream mode, so the keystream cannot depend on how much comes
    // after. This is what catches a final-block special case that fires when
    // it should not.
    if (len > 1) {
        const shorter = len - 1;
        var partial: [4096]u8 = undefined;
        modes.cfbEncrypt(AesEncryptCtx(Aes128), Aes128.initEnc(key), partial[0..shorter], plaintext[0..shorter], iv);
        try testing.expectEqualSlices(u8, buffer[0..shorter], partial[0..shorter]);
    }
}

test "fuzz cfb" {
    for (cipher_seeds) |seed| try cfbProperty(seed);
    try testing.fuzz({}, fuzzCfb, .{});
}

fn fuzzCfb(_: void, smith: *Smith) !void {
    var buffer: [2048]u8 = undefined;
    const len = smith.slice(&buffer);
    try cfbProperty(buffer[0..len]);
}

// -- the ciphers themselves -------------------------------------------------

/// DES and 3DES: a single block through encrypt and back through decrypt is
/// the identity, for any key. And the parity bits really are ignored, which
/// is a property of the key schedule rather than of any one vector.
fn cipherProperty(input: []const u8) !void {
    if (input.len < 24 + 8) return;
    const key1 = input[0..8].*;
    const key3 = input[0..24].*;
    const block = input[24..32].*;

    var c: [8]u8 = undefined;
    var back: [8]u8 = undefined;

    Des.initEnc(key1).encrypt(&c, &block);
    Des.initDec(key1).decrypt(&back, &c);
    try testing.expectEqualSlices(u8, &block, &back);

    // Flipping the parity bits cannot change the ciphertext: PC-1 discards
    // them. This holds for every key, which is why it belongs here rather
    // than in a single test.
    var flipped = key1;
    for (&flipped) |*byte| byte.* ^= 1;
    var c2: [8]u8 = undefined;
    Des.initEnc(flipped).encrypt(&c2, &block);
    try testing.expectEqualSlices(u8, &c, &c2);

    Des3.initEnc(key3).encrypt(&c, &block);
    Des3.initDec(key3).decrypt(&back, &c);
    try testing.expectEqualSlices(u8, &block, &back);

    // Three equal keys make 3DES into single DES, for every key and block.
    var same: [24]u8 = undefined;
    @memcpy(same[0..8], &key1);
    @memcpy(same[8..16], &key1);
    @memcpy(same[16..24], &key1);
    var triple: [8]u8 = undefined;
    var single: [8]u8 = undefined;
    Des3.initEnc(same).encrypt(&triple, &block);
    Des.initEnc(key1).encrypt(&single, &block);
    try testing.expectEqualSlices(u8, &single, &triple);

    // A weak key is an involution, and that is a claim about the cipher on
    // any block.
    for (des.weak_keys) |weak| {
        var once: [8]u8 = undefined;
        var twice: [8]u8 = undefined;
        const enc = Des.initEnc(weak);
        enc.encrypt(&once, &block);
        enc.encrypt(&twice, &once);
        try testing.expectEqualSlices(u8, &block, &twice);
    }
}

test "fuzz cipher" {
    for (cipher_seeds) |seed| try cipherProperty(seed);
    try testing.fuzz({}, fuzzCipher, .{});
}

fn fuzzCipher(_: void, smith: *Smith) !void {
    var buffer: [64]u8 = undefined;
    const len = smith.slice(&buffer);
    try cipherProperty(buffer[0..len]);
}

// -- the XChaCha20 box ------------------------------------------------------

/// Three properties over a key, a nonce and a message the fuzzer chose.
///
/// The published vectors beside `xchacha20_secretbox.zig` pin three lengths
/// against libsodium, which is the only thing that can say this construction is
/// the right one. What they cannot do is cover every length, and this is a
/// construction with a seam in the middle of it: the first 32 bytes of the
/// message ride in the block that also carries the Poly1305 key, and everything
/// after them comes from block 1. So the lengths either side of 32 are where an
/// off-by-one lives, and a fuzzer walks all of them.
///
/// The third property is the one worth the most, and it is a differential test
/// against `std`'s own copy of a function it will not export: `XChaCha20Poly1305`
/// derives its subkey with the private `hchacha20` inside `ChaChaImpl`, so if
/// this library's `hChaCha20` and that one ever disagree by a byte order or an
/// index, the two ciphertexts below stop matching. No vector is needed for it,
/// which is what lets it run on arbitrary input.
fn xboxProperty(input: []const u8) !void {
    const overhead = SecretBox.key_length + SecretBox.nonce_length;
    if (input.len < overhead) return;
    const key = input[0..SecretBox.key_length].*;
    const nonce = input[SecretBox.key_length..][0..SecretBox.nonce_length].*;
    const message = input[overhead..];

    var box: [2048 + SecretBox.tag_length]u8 = undefined;
    if (message.len > 2048) return;
    const sealed = box[0 .. message.len + SecretBox.tag_length];

    SecretBox.seal(sealed, message, nonce, key);

    var back: [2048]u8 = undefined;
    try SecretBox.open(back[0..message.len], sealed, nonce, key);
    try testing.expectEqualSlices(u8, message, back[0..message.len]);

    // The detached form writes the same bytes in two pieces, which is what a
    // caller with a tag of its own gets.
    var detached: [2048]u8 = undefined;
    var tag: [SecretBox.tag_length]u8 = undefined;
    SecretBox.sealDetached(detached[0..message.len], &tag, message, nonce, key);
    try testing.expectEqualSlices(u8, sealed[0..SecretBox.tag_length], &tag);
    try testing.expectEqualSlices(u8, sealed[SecretBox.tag_length..], detached[0..message.len]);

    // Authentication, at the places a break would show: the first and last
    // bytes of the tag, the two either side of the tag-ciphertext boundary, the
    // last byte of the ciphertext, and one byte chosen by the input itself so
    // that the middle is covered over many runs.
    const positions = [_]usize{
        0,
        SecretBox.tag_length - 1,
        SecretBox.tag_length,
        sealed.len - 1,
        SecretBox.tag_length + message.len / 2,
        SecretBox.tag_length + (@as(usize, key[0]) *% 31) % @max(1, message.len),
    };
    for (positions) |i| {
        if (i >= sealed.len) continue;
        var altered: [2048 + SecretBox.tag_length]u8 = undefined;
        @memcpy(altered[0..sealed.len], sealed);
        altered[i] ^= 0x01;
        try testing.expectError(
            error.AuthenticationFailed,
            SecretBox.open(back[0..message.len], altered[0..sealed.len], nonce, key),
        );
    }

    // And the differential test against `std`'s private HChaCha20: our subkey,
    // handed to the 12-byte-nonce AEAD, must produce exactly what the 24-byte
    // one produces from the whole nonce.
    const XChaCha = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
    const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

    var long: [2048]u8 = undefined;
    var long_tag: [XChaCha.tag_length]u8 = undefined;
    XChaCha.encrypt(long[0..message.len], &long_tag, message, "", nonce, key);

    var short_nonce: [ChaCha.nonce_length]u8 = @splat(0);
    short_nonce[4..].* = nonce[16..24].*;
    var short: [2048]u8 = undefined;
    var short_tag: [ChaCha.tag_length]u8 = undefined;
    ChaCha.encrypt(
        short[0..message.len],
        &short_tag,
        message,
        "",
        short_nonce,
        hChaCha20(nonce[0..16].*, key),
    );
    try testing.expectEqualSlices(u8, long[0..message.len], short[0..message.len]);
    try testing.expectEqualSlices(u8, &long_tag, &short_tag);

    // The trap the file exists to name: that AEAD is *not* this box, and the two
    // never agree on the bytes they produce.
    //
    // The claim is about the whole box rather than about the ciphertext alone,
    // and the difference matters. The two ciphertexts come from different parts
    // of the keystream, so for a short message they coincide by chance -- one
    // time in 256 for a single byte, which this fuzzer duly found within four
    // minutes on a one-byte message whose two ciphertexts were both `06`.
    // Comparing tag and ciphertext together makes it a claim about 128 bits of
    // Poly1305 output, which holds at every length including the empty one.
    var long_box: [2048 + XChaCha.tag_length]u8 = undefined;
    long_box[0..XChaCha.tag_length].* = long_tag;
    @memcpy(long_box[XChaCha.tag_length..][0..message.len], long[0..message.len]);
    try testing.expect(!std.mem.eql(u8, sealed, long_box[0..sealed.len]));
}

test "fuzz the XChaCha20 box" {
    for (xbox_seeds) |seed| try xboxProperty(seed);
    try testing.fuzz({}, fuzzXbox, .{});
}

fn fuzzXbox(_: void, smith: *Smith) !void {
    var buffer: [512]u8 = undefined;
    const len = smith.slice(&buffer);
    try xboxProperty(buffer[0..len]);
}

/// A key and a nonce, and then the lengths that matter: nothing, one byte,
/// either side of the 32 bytes that ride in the first block, and either side of
/// a whole further block.
const xbox_seeds = blk: {
    const head = "\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f" ++
        "\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f" ++
        "\x40\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b" ++
        "\x4c\x4d\x4e\x4f\x50\x51\x52\x53\x54\x55\x56\x57";
    break :blk [_][]const u8{
        // Too short to be a key and a nonce at all, which the property must
        // survive rather than index past.
        "",
        &@as([55]u8, @splat('\x00')),
        head,
        head ++ "q",
        head ++ @as([31]u8, @splat('q')),
        head ++ @as([32]u8, @splat('q')),
        head ++ @as([33]u8, @splat('q')),
        head ++ @as([63]u8, @splat('q')),
        head ++ @as([64]u8, @splat('q')),
        head ++ @as([65]u8, @splat('q')),
        // A padded DNSCrypt query, which is what this is for.
        head ++ "a DNSCrypt query, padded to sixty-four bytes\x80" ++ @as([19]u8, @splat('\x00')),
        // All zeroes and all ones, both of which are real keys and nonces.
        &@as([128]u8, @splat('\x00')),
        &@as([128]u8, @splat('\xff')),
    };
};

// -- seeds ------------------------------------------------------------------

const cipher_seeds = [_][]const u8{
    // Too short to do anything with, which every property must survive.
    "",
    "\x00",
    "short",
    // The FIPS key and block, then enough tail for the modes to chew on.
    "\x13\x34\x57\x79\x9b\xbc\xdf\xf1" ++ "\x01\x23\x45\x67\x89\xab\xcd\xef" ++
        "Now is the time for all ",
    // The weak keys, which are the ones a password-derived key might hit.
    "\x01\x01\x01\x01\x01\x01\x01\x01" ++ @as([16]u8, @splat('\x00')) ++ @as([16]u8, @splat('\xff')),
    "\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe" ++ @as([16]u8, @splat('\x00')) ++ @as([16]u8, @splat('\x00')),
    // All zeroes and all ones, both of which are real keys.
    &@as([64]u8, @splat('\x00')),
    &@as([64]u8, @splat('\xff')),
    // A length that is one short of a block, for both block sizes.
    "\x2b\x7e\x15\x16\x28\xae\xd2\xa6" ++ "\xab\xf7\x15\x88\x09\xcf\x4f\x3c" ++ @as([15]u8, @splat('\xa5')),
    "\x2b\x7e\x15\x16\x28\xae\xd2\xa6" ++ "\xab\xf7\x15\x88\x09\xcf\x4f\x3c" ++ @as([17]u8, @splat('\xa5')),
};

// Every interesting length, at one fixed key, so `zig build test` covers the
// boundaries deterministically rather than waiting for the fuzzer to find
// them.
test "the mode boundaries, at every interesting length" {
    const prefix = "\x2b\x7e\x15\x16\x28\xae\xd2\xa6" ++ "\xab\xf7\x15\x88\x09\xcf\x4f\x3c";
    var input: [prefix.len + 128]u8 = undefined;
    @memcpy(input[0..prefix.len], prefix);
    for (input[prefix.len..], 0..) |*byte, i| byte.* = @truncate(i *% 7 +% 1);
    for (interesting_lengths) |len| {
        try cbcProperty(input[0 .. prefix.len + len]);
        try cfbProperty(input[0 .. prefix.len + len]);
    }
}

// -- RSA key parsing ---------------------------------------------------------

/// A real 1024-bit PKCS#8 private key, as DER. The seed that matters: a
/// mutation of something structurally valid reaches far deeper into the
/// parser than any amount of random noise ever will.
const key_1024_der_hex = "30820276020100300d06092a864886f70d0101010500048202603082025c0201" ++
    "0002818100cb5c30a3ab5fa4d04eeef43f18e45324be186bfe2368e03d8a80f9" ++
    "c4620ccefb193425710b394f2b5c748c90921ba046d37f966cc242f08b77aa09" ++
    "8f1a7e6333e33da553f288471904064f13c97d7898a81ee32e45aa3e8ce3b3ae" ++
    "c115a51d38808f130c4cd1c85d19d45a675b07df8fb3006b4cbdf8587bdabea0" ++
    "a1621b037902030100010281804b846ba78bcf53b3eb6bff15a357beac694f46" ++
    "6334a1108ca9ef6551111c328cba7a4be123cadf6479cbea1b11b6e2990a9759" ++
    "b3ff9bbe19fc910f45ae0ffb24331f6b4f3cd228c7d7a0b1ac358fff6097f950" ++
    "724cd675e62bd570a4b5812910d5688febd650af29c39f1eb80512d9a5764fc1" ++
    "908fe3cdba981571bd1d771451024100e9aaee3bade98320d69d8f28d21fad67" ++
    "fc9d058f6586bef7be0962774fc9c3276f0475781a20c3b8cabccb8a63f0bd67" ++
    "5491bb22fe84515ae3c836fdf4ecd02d024100decbbbe5224d9afa1e7cd67603" ++
    "93a4130b7bb7dc90f706e704df06486cc5eb2fb48cb74312c2ccf883f8d98115" ++
    "90aed874ee1dbc5b3c37de94dcbf8d27dbc3fd024100a2fc9079de4000301aa3" ++
    "02257613946ff11b51b2891da8fcc378664f54bf2639ce4d2ce6de4ab65aa247" ++
    "782e0ab1f45b2bf90eb04519e4696272d830e1f380ed02407cf799f4f440c364" ++
    "f824ddc6644b3404dab412754d7ac20c62d7161719ac0a373ff68df4b9593acf" ++
    "4a7712c92ce772ab472b28d2b5fa18fc685349be4b5521a102403a584eb1e387" ++
    "b09fc70935011e28b0e25d7f9f5e7276b61627a0b27eb350ba5d31504277925d" ++
    "8e5c25a3192ccbfd67094bd02c4f8e6cc62e8b41a5b6c7c2d187";

/// Its public half, as a SubjectPublicKeyInfo.
const pub_1024_der_hex = "30819f300d06092a864886f70d010101050003818d0030818902818100cb5c30" ++
    "a3ab5fa4d04eeef43f18e45324be186bfe2368e03d8a80f9c4620ccefb193425" ++
    "710b394f2b5c748c90921ba046d37f966cc242f08b77aa098f1a7e6333e33da5" ++
    "53f288471904064f13c97d7898a81ee32e45aa3e8ce3b3aec115a51d38808f13" ++
    "0c4cd1c85d19d45a675b07df8fb3006b4cbdf8587bdabea0a1621b0379020301" ++
    "0001";

/// Decodes one of the hex constants above at run time.
fn unhexAlloc(out: []u8, hex: []const u8) []const u8 {
    return std.fmt.hexToBytes(out, hex) catch unreachable;
}

/// The key parsers, which are the only part of this library that reads
/// anything an attacker wrote.
///
/// A cipher has no parser to confuse; a DER reader is nothing but. The
/// property is the weak one on purpose -- return a key or return an error,
/// but do not read outside the buffer, do not recurse without bound, and do
/// not spin. Anything stronger would be asserting what *should* come back
/// from bytes that are not a key, and for almost all of them nothing should.
///
/// The one real assertion is at the end: whatever a parsed key claims about
/// its own size has to be a size this library can actually work with, because
/// everything downstream indexes buffers by it.
fn keyParseProperty(input: []const u8) !void {
    var der_buf: [rsa.max_secret_key_der]u8 = undefined;

    if (rsa.SecretKey.fromDer(input)) |sk| {
        try checkSize(sk.n.bits(), sk.modulusLength());
        try checkSize(sk.publicKey().n.bits(), sk.publicKey().modulusLength());
    } else |_| {}

    if (rsa.PublicKey.fromDer(input)) |pk| {
        try checkSize(pk.n.bits(), pk.modulusLength());
    } else |_| {}

    // The PEM readers get the same bytes as text. Mostly they will not find a
    // marker at all, which is the point: the search for one runs over
    // arbitrary input.
    if (rsa.SecretKey.fromPem(&der_buf, input)) |sk| {
        try checkSize(sk.n.bits(), sk.modulusLength());
    } else |_| {}
    if (rsa.PublicKey.fromPem(&der_buf, input)) |pk| {
        try checkSize(pk.n.bits(), pk.modulusLength());
    } else |_| {}

    // And into a buffer far too small for any key, since  is
    // a path of its own and one a caller can easily reach.
    var tiny: [16]u8 = undefined;
    if (rsa.SecretKey.fromPem(&tiny, input)) |_| {} else |_| {}
}

fn checkSize(bits: usize, len: usize) !void {
    try testing.expect(bits >= 512 and bits <= rsa.max_modulus_bits);
    try testing.expect(len <= rsa.max_modulus_len);
    try testing.expectEqual((bits + 7) / 8, len);
}

test "fuzz rsa key parsing" {
    var scratch: [1024]u8 = undefined;
    try keyParseProperty(unhexAlloc(&scratch, key_1024_der_hex));
    try keyParseProperty(unhexAlloc(&scratch, pub_1024_der_hex));
    for (key_seeds) |seed| try keyParseProperty(seed);
    try testing.fuzz({}, fuzzKeyParse, .{});
}

fn fuzzKeyParse(_: void, smith: *Smith) !void {
    var buffer: [2048]u8 = undefined;
    const len = smith.slice(&buffer);
    try keyParseProperty(buffer[0..len]);
}

/// Verification against bytes nobody signed, which must always be refused.
///
/// This is the property worth having: a verifier that accepts something is a
/// catastrophe, where a verifier that rejects something is at worst a bug
/// report. The chance of the fuzzer stumbling on a valid signature is nil, so
/// every input here is a forgery attempt and every one of them has to fail.
fn verifyForgeryProperty(input: []const u8) !void {
    var scratch: [1024]u8 = undefined;
    const pk = rsa.PublicKey.fromDer(unhexAlloc(&scratch, pub_1024_der_hex)) catch unreachable;

    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(input, &digest, .{});

    // A signature of the right length is the interesting case -- the wrong
    // length is refused before any arithmetic happens -- so pad or truncate
    // the input to the modulus rather than testing the easy rejection.
    var sig: [rsa.max_modulus_len]u8 = @splat(0);
    const k = pk.modulusLength();
    const n = @min(input.len, k);
    @memcpy(sig[k - n ..][0..n], input[0..n]);

    try testing.expectError(
        error.InvalidSignature,
        rsa.pkcs1v1_5.Signer(Sha256).verifyDigest(sig[0..k], digest, pk),
    );
    // ...and the lengths that are not the modulus, which must also fail and
    // must not index off the end of anything while doing it.
    for ([_]usize{ 0, 1, k - 1, k + 1, rsa.max_modulus_len }) |len| {
        try testing.expectError(
            error.InvalidSignature,
            rsa.pkcs1v1_5.Signer(Sha256).verifyDigest(sig[0..len], digest, pk),
        );
    }
}

test "fuzz rsa verify" {
    for (key_seeds) |seed| try verifyForgeryProperty(seed);
    try testing.fuzz({}, fuzzVerify, .{});
}

fn fuzzVerify(_: void, smith: *Smith) !void {
    var buffer: [256]u8 = undefined;
    const len = smith.slice(&buffer);
    try verifyForgeryProperty(buffer[0..len]);
}

/// A well-formed PKCS#1 `RSAPublicKey` whose modulus is `modulus_len` bytes
/// with the top bit set, built at compile time.
///
/// It exists for the seed below. The upper bound on the modulus is the
/// check `checkSize` exists to enforce, and a fuzzer mutating 1024-bit keys
/// never produces a 4104-bit one on its own -- which is how a missing upper
/// bound stayed missing through half a million iterations. A seed sitting
/// just past the ceiling, and its mutations sitting either side of it, is
/// what makes that property reachable.
fn publicKeyDerOfSize(comptime modulus_len: usize) [4 + 4 + 1 + modulus_len + 5]u8 {
    @setEvalBranchQuota(10_000);
    const n_len = modulus_len + 1; // a sign byte, since the top bit is set
    const e = [_]u8{ 0x02, 0x03, 0x01, 0x00, 0x01 };
    const body_len = 4 + n_len + e.len;
    var out: [4 + body_len]u8 = undefined;
    out[0..4].* = .{ 0x30, 0x82, body_len >> 8, body_len & 0xff };
    out[4..9].* = .{ 0x02, 0x82, n_len >> 8, n_len & 0xff, 0x00 };
    out[9] = 0xc0;
    @memset(out[10 .. 9 + modulus_len - 1], 0x11);
    out[9 + modulus_len - 1] = 0x01;
    out[9 + modulus_len ..][0..e.len].* = e;
    return out;
}

/// Eight bits past `max_modulus_bits`: accepted by `std.crypto.ff`'s field,
/// which is sized in 63-bit limbs and so reaches 4158 bits, and exactly what
/// the parser has to refuse.
const oversized_public_key_der = publicKeyDerOfSize(513);

/// Seeds for both: the shapes a parser gets wrong before it gets anything
/// else wrong -- empty, a bare tag, a length with no content, a length that
/// claims more than there is, and the two PEM markers with nothing between.
/// And one key that is too large by a byte, for the reason given on it.
const key_seeds = [_][]const u8{
    "",
    "\x30",
    "\x30\x00",
    "\x30\x82\xff\xff",
    "\x30\x80\x02\x01\x00",
    "\x02\x01\x00",
    "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
    "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n",
    "-----BEGIN PRIVATE KEY-----",
    &oversized_public_key_der,
};

// -- DER and PEM ----------------------------------------------------------------
//
// Every key format this library reads or writes goes through `der.zig` and
// `pem.zig`, so they get targets of their own rather than only being reached
// through RSA's parsers, which stop at the first element that is not an RSA
// key.

/// The reader on arbitrary bytes. Beyond not crashing, the property is that
/// strict DER is canonical: every element the reader accepts, the writer
/// writes back byte for byte. A reader that accepted a non-minimal length or
/// integer would fail it.
fn derReadProperty(input: []const u8) !void {
    try derWalk(input, 0);

    // The typed readers, each on the start of the input, with what they
    // accept written back the same way.
    var buf: [2048 + 16]u8 = undefined;
    var r: der.Reader = .init(input);
    if (r.takeUnsignedInteger()) |v| {
        var w: std.Io.Writer = .fixed(&buf);
        try der.writeUnsignedInteger(&w, v);
        try testing.expectEqualSlices(u8, input[0..r.i], w.buffered());
    } else |_| {}
    r = .init(input);
    if (r.takeBitString()) |v| {
        var w: std.Io.Writer = .fixed(&buf);
        try der.writeBitString(&w, v);
        try testing.expectEqualSlices(u8, input[0..r.i], w.buffered());
    } else |_| {}
    r = .init(input);
    if (r.takeOid()) |_| {} else |_| {}
    r = .init(input);
    if (r.takeNull()) |_| {} else |_| {}
}

fn derWalk(input: []const u8, depth: usize) !void {
    var r: der.Reader = .init(input);
    while (!r.atEnd()) {
        const start = r.i;
        const element = r.takeAny() catch return;
        const consumed = input[start..r.i];
        try testing.expectEqual(der.elementLength(element.contents.len), consumed.len);

        var header: [16]u8 = undefined;
        var w: std.Io.Writer = .fixed(&header);
        try der.writeHeader(&w, element.tag, element.contents.len);
        try testing.expectEqualSlices(u8, consumed[0 .. consumed.len - element.contents.len], w.buffered());

        // Into anything constructed, which is where a reader recurses. The
        // bound is the caller's to set; this one is deeper than any key.
        if (element.tag & 0x20 != 0 and depth < 32) try derWalk(element.contents, depth + 1);
    }
}

test "fuzz der reading" {
    var scratch: [1024]u8 = undefined;
    try derReadProperty(unhexAlloc(&scratch, key_1024_der_hex));
    try derReadProperty(unhexAlloc(&scratch, pub_1024_der_hex));
    for (key_seeds) |seed| try derReadProperty(seed);
    try testing.fuzz({}, fuzzDerRead, .{});
}

fn fuzzDerRead(_: void, smith: *Smith) !void {
    var buffer: [2048]u8 = undefined;
    const len = smith.slice(&buffer);
    try derReadProperty(buffer[0..len]);
}

/// The writer on values it is handed: what it writes the reader reads back
/// as what was written, for an element of any tag and length and for an
/// integer of any value.
fn fuzzDerWrite(_: void, smith: *Smith) !void {
    var contents: [512]u8 = undefined;
    var out: [512 + 16]u8 = undefined;

    const t = smith.value(u8);
    const len = smith.slice(&contents);
    if (t & 0x1f != 0x1f) {
        var w: std.Io.Writer = .fixed(&out);
        try der.writeElement(&w, t, contents[0..len]);
        try testing.expectEqual(der.elementLength(len), w.buffered().len);
        var r: der.Reader = .init(w.buffered());
        try testing.expectEqualSlices(u8, contents[0..len], try r.take(t));
        try r.finish();
    }

    var w: std.Io.Writer = .fixed(&out);
    try der.writeUnsignedInteger(&w, contents[0..len]);
    try testing.expectEqual(der.elementLength(der.unsignedIntegerContentLength(contents[0..len])), w.buffered().len);
    var r: der.Reader = .init(w.buffered());
    const got = try r.takeUnsignedInteger();
    try r.finish();
    var lead: usize = 0;
    while (lead < len and contents[lead] == 0) lead += 1;
    const want: []const u8 = if (lead == len) "\x00" else contents[lead..len];
    try testing.expectEqualSlices(u8, want, got);
}

test "fuzz der writing" {
    for (der_write_seeds) |seed| try Driven(fuzzDerWrite).run(seed);
    try testing.fuzz({}, fuzzDerWrite, .{});
}

/// PEM in both directions: the decoder on arbitrary text, and an encoding of
/// arbitrary bytes decoding back to them.
fn pemProperty(input: []const u8) !void {
    var out: [2048]u8 = undefined;
    if (pem.decode(&out, input, &.{ "PRIVATE KEY", "PUBLIC KEY" })) |d| {
        try testing.expect(d.len <= input.len);
    } else |_| {}

    var text: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text);
    try pem.encode(&w, "PRIVATE KEY", input);
    try testing.expectEqual(pem.encodedLength("PRIVATE KEY", input.len), w.buffered().len);
    const back = try pem.decode(&out, w.buffered(), &.{"PRIVATE KEY"});
    try testing.expectEqualSlices(u8, input, back);
}

test "fuzz pem" {
    for (key_seeds) |seed| try pemProperty(seed);
    try testing.fuzz({}, fuzzPem, .{});
}

fn fuzzPem(_: void, smith: *Smith) !void {
    var buffer: [2048]u8 = undefined;
    const len = smith.slice(&buffer);
    try pemProperty(buffer[0..len]);
}

/// Laid out the way `fuzzDerWrite` reads them: eight bytes of tag, then a
/// four-byte length and that many bytes of contents.
const der_write_seeds = [_][]const u8{
    "\x04\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00abc",
    "\x30\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    "\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x80",
};

// -- HashML-DSA -------------------------------------------------------------------
//
// The lattice arithmetic is `std`'s; what is this library's is the prefix
// that turns `std`'s pure signer into a pre-hash one, and that is what these
// can get wrong for a message or a context no vector has.

const FuzzHashMLDSA = hash_mldsa.HashMLDSA44(Sha256);

/// The key every HashML-DSA target uses, made once: key generation costs
/// more than the signing being fuzzed.
var hash_mldsa_kp: ?FuzzHashMLDSA.KeyPair = null;

fn hashMldsaKeyPair() FuzzHashMLDSA.KeyPair {
    if (hash_mldsa_kp == null) {
        hash_mldsa_kp = FuzzHashMLDSA.KeyPair.generateDeterministic(@splat(0x5a)) catch unreachable;
    }
    return hash_mldsa_kp.?;
}

/// Sign and verify any message under any context: the signature verifies,
/// verifies the same way from the digest, and does not verify as a pure
/// ML-DSA signature or under a different context.
fn fuzzHashMldsaSign(_: void, smith: *Smith) !void {
    const kp = hashMldsaKeyPair();
    var msg_buf: [1024]u8 = undefined;
    var ctx_buf: [255]u8 = undefined;
    const msg = msg_buf[0..smith.slice(&msg_buf)];
    const ctx = ctx_buf[0..smith.slice(&ctx_buf)];
    const noise: ?[32]u8 = if (smith.value(bool)) @splat(smith.value(u8)) else null;

    const sig = try FuzzHashMLDSA.signWithContext(msg, &kp.secret_key, noise, ctx);
    try FuzzHashMLDSA.verifyWithContext(sig, msg, kp.public_key, ctx);

    var d: [FuzzHashMLDSA.digest_length]u8 = undefined;
    Sha256.hash(msg, &d, .{});
    try FuzzHashMLDSA.verifyDigest(sig, &d, kp.public_key, ctx);

    try testing.expectError(error.SignatureVerificationFailed, sig.verifyWithContext(msg, kp.public_key, ctx));
    var other_ctx: [256]u8 = undefined;
    @memcpy(other_ctx[0..ctx.len], ctx);
    other_ctx[ctx.len] = 0;
    try testing.expectError(
        error.SignatureVerificationFailed,
        FuzzHashMLDSA.verifyWithContext(sig, msg, kp.public_key, other_ctx[0 .. ctx.len + 1]),
    );
}

test "fuzz hash-mldsa signing" {
    for (hash_mldsa_seeds) |seed| try Driven(fuzzHashMldsaSign).run(seed);
    try testing.fuzz({}, fuzzHashMldsaSign, .{});
}

var hash_mldsa_valid: ?[FuzzHashMLDSA.Signature.encoded_length]u8 = null;

/// A real signature with bytes changed is a forgery and has to be refused,
/// whether or not `std` will even decode it. Random bytes almost never decode
/// as a signature at all, so this starts from a valid one and flips bytes in
/// it, which reaches the verifier's arithmetic rather than only its decoder.
fn fuzzHashMldsaForge(_: void, smith: *Smith) !void {
    const kp = hashMldsaKeyPair();
    const msg = "the message that was signed";
    if (hash_mldsa_valid == null) {
        hash_mldsa_valid = FuzzHashMLDSA.sign(msg, &kp.secret_key, null).toBytes();
    }
    const valid = hash_mldsa_valid.?;

    var forged = valid;
    var flips: usize = 0;
    while (flips < 4) : (flips += 1) {
        const at = smith.valueRangeAtMost(u16, 0, forged.len - 1);
        forged[at] ^= smith.valueRangeAtMost(u8, 1, 255);
    }
    // Flips that cancel would leave a valid signature; one more makes every
    // input a forgery.
    if (std.mem.eql(u8, &forged, &valid)) forged[forged.len - 1] ^= 1;

    const sig = FuzzHashMLDSA.Signature.fromBytes(forged) catch return;
    try testing.expectError(error.SignatureVerificationFailed, FuzzHashMLDSA.verify(sig, msg, kp.public_key));
}

test "fuzz hash-mldsa forgery" {
    for (hash_mldsa_seeds) |seed| try Driven(fuzzHashMldsaForge).run(seed);
    try testing.fuzz({}, fuzzHashMldsaForge, .{});
}

/// Laid out as `fuzzHashMldsaSign` reads them: a four-byte length and a
/// message, the same for a context, then eight bytes for whether to hedge.
const hash_mldsa_seeds = [_][]const u8{
    "",
    "\x07\x00\x00\x00message\x03\x00\x00\x00ctx\x00\x00\x00\x00\x00\x00\x00\x00",
    "\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x2a\x00\x00\x00\x00\x00\x00\x00",
};

// -- SLH-DSA ----------------------------------------------------------------------
//
// SHA2-128f: the cheapest set to sign with, and the SHA2 instantiation, with
// its compressed addresses and its MGF1, is the one with more to get wrong.

const FuzzSlh = slh_dsa.SLHDSA_SHA2_128f;
const FuzzHashSlh = slh_dsa.HashSLHDSA(FuzzSlh, Sha256);

var slh_kp: ?FuzzSlh.KeyPair = null;

fn slhKeyPair() FuzzSlh.KeyPair {
    if (slh_kp == null) slh_kp = FuzzSlh.KeyPair.generateDeterministic(@splat(0x5b));
    return slh_kp.?;
}

/// Any message under any context, pure and pre-hash: each signature
/// verifies, streamed in two parts, and neither verifies as the other.
fn fuzzSlhSign(_: void, smith: *Smith) !void {
    const kp = slhKeyPair();
    var msg_buf: [512]u8 = undefined;
    var ctx_buf: [255]u8 = undefined;
    const msg = msg_buf[0..smith.slice(&msg_buf)];
    const ctx = ctx_buf[0..smith.slice(&ctx_buf)];
    const split = smith.valueRangeAtMost(u16, 0, @intCast(msg.len));
    const noise: ?[FuzzSlh.noise_length]u8 = if (smith.value(bool)) @splat(smith.value(u8)) else null;

    const pure = try kp.signWithContext(msg, noise, ctx);
    var v = try pure.verifierWithContext(kp.public_key, ctx);
    v.update(msg[0..split]);
    v.update(msg[split..]);
    try v.verify();

    const pre = try FuzzHashSlh.signWithContext(msg, &kp.secret_key, noise, ctx);
    try FuzzHashSlh.verifyWithContext(&pre, msg, kp.public_key, ctx);
    try testing.expectError(error.SignatureVerificationFailed, pre.verifyWithContext(msg, kp.public_key, ctx));
    try testing.expectError(error.SignatureVerificationFailed, FuzzHashSlh.verifyWithContext(&pure, msg, kp.public_key, ctx));
}

test "fuzz slh-dsa signing" {
    for (slh_seeds) |seed| try Driven(fuzzSlhSign).run(seed);
    try testing.fuzz({}, fuzzSlhSign, .{});
}

var slh_valid: ?FuzzSlh.Signature = null;

/// A real signature with bytes changed must be refused. Every byte of an
/// SLH-DSA signature feeds the root that is compared, so there is no
/// encoding to reject first: every flip reaches the hashing.
fn fuzzSlhForge(_: void, smith: *Smith) !void {
    const kp = slhKeyPair();
    const msg = "the message that was signed";
    if (slh_valid == null) slh_valid = kp.sign(msg, null);
    var forged = slh_valid.?;
    var flips: usize = 0;
    while (flips < 4) : (flips += 1) {
        const at = smith.valueRangeAtMost(u16, 0, forged.bytes.len - 1);
        forged.bytes[at] ^= smith.valueRangeAtMost(u8, 1, 255);
    }
    // Flips that cancel -- which is what an input too short to say anything
    // gives, the same flip four times -- would leave a valid signature;
    // one more flip makes every input a forgery that reaches the hashing.
    if (std.mem.eql(u8, &forged.bytes, &slh_valid.?.bytes)) forged.bytes[0] ^= 1;
    try testing.expectError(error.SignatureVerificationFailed, forged.verify(msg, kp.public_key));
}

test "fuzz slh-dsa forgery" {
    for (slh_seeds) |seed| try Driven(fuzzSlhForge).run(seed);
    try testing.fuzz({}, fuzzSlhForge, .{});
}

/// Laid out as `fuzzSlhSign` reads them.
const slh_seeds = [_][]const u8{
    "",
    "\x07\x00\x00\x00message\x03\x00\x00\x00ctx\x03\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00",
};

// -- LMS and HSS --------------------------------------------------------------------
//
// A verifier and nothing else, so the properties are the verifier's: any
// bytes as a key and a signature are taken apart without reading past them
// and are refused, and a real two-level HSS signature with bytes changed
// anywhere -- counts, type codes, the inner tree's public key -- is refused.

/// RFC 8554 Appendix F test case 1: two levels, SHA-256, H5 and W8.
const Hss = struct { pk: lms.PublicKey, msg: []const u8, sig: []const u8 };
var hss_storage: [8192]u8 = undefined;
var hss_case: ?Hss = null;

fn hssCase() Hss {
    if (hss_case) |c| return c;
    var fba: std.heap.FixedBufferAllocator = .init(&hss_storage);
    const Case = struct { name: []const u8, public_key: []const u8, message: []const u8, signature: []const u8 };
    const parsed = std.json.parseFromSliceLeaky([]Case, fba.allocator(), @embedFile("vectors/lms/rfc-test-cases.json"), .{}) catch unreachable;
    const c = parsed[0];
    var bytes = fba.allocator().alloc(u8, (c.public_key.len + c.message.len + c.signature.len) / 2) catch unreachable;
    const pk = std.fmt.hexToBytes(bytes, c.public_key) catch unreachable;
    const msg = std.fmt.hexToBytes(bytes[pk.len..], c.message) catch unreachable;
    const sig = std.fmt.hexToBytes(bytes[pk.len + msg.len ..], c.signature) catch unreachable;
    hss_case = .{ .pk = lms.PublicKey.fromBytes(pk) catch unreachable, .msg = msg, .sig = sig };
    return hss_case.?;
}

/// Any bytes as a public key, and any bytes as a signature against a real
/// key: parsed without fault, and never accepted.
fn fuzzLmsParse(_: void, smith: *Smith) !void {
    var key_buf: [128]u8 = undefined;
    var sig_buf: [4096]u8 = undefined;
    const key = key_buf[0..smith.slice(&key_buf)];
    const sig = sig_buf[0..smith.slice(&sig_buf)];
    if (lms.PublicKey.fromBytes(key)) |pk| {
        try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, "m", pk));
    } else |_| {}
    if (lms.LmsPublicKey.fromBytes(key)) |pk| {
        try testing.expectError(error.SignatureVerificationFailed, lms.verifyLms(sig, "m", pk));
    } else |_| {}
    const c = hssCase();
    try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, c.msg, c.pk));
}

test "fuzz lms parsing" {
    for (lms_seeds) |seed| try Driven(fuzzLmsParse).run(seed);
    try testing.fuzz({}, fuzzLmsParse, .{});
}

/// RFC 8554's two-level signature with bytes changed must be refused.
fn fuzzLmsForge(_: void, smith: *Smith) !void {
    const c = hssCase();
    var forged: [4096]u8 = undefined;
    const sig = forged[0..c.sig.len];
    @memcpy(sig, c.sig);
    for (0..4) |_| {
        const at = smith.valueRangeAtMost(u16, 0, @intCast(sig.len - 1));
        sig[at] ^= smith.valueRangeAtMost(u8, 1, 255);
    }
    if (std.mem.eql(u8, sig, c.sig)) sig[sig.len - 1] ^= 1;
    try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, c.msg, c.pk));
}

test "fuzz lms forgery" {
    // The unaltered signature verifies, or the forgeries prove nothing.
    const c = hssCase();
    try lms.verify(c.sig, c.msg, c.pk);
    for (lms_seeds) |seed| try Driven(fuzzLmsForge).run(seed);
    try testing.fuzz({}, fuzzLmsForge, .{});
}

/// A length and an HSS public key of one SHA-256 level, then a length and a
/// signature header claiming one level.
const lms_seeds = [_][]const u8{
    "",
    "\x3c\x00\x00\x00" ++ "\x00\x00\x00\x01\x00\x00\x00\x05\x00\x00\x00\x04" ++ "I" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x0c\x00\x00\x00" ++ "\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x04",
};

// -- X.509 ---------------------------------------------------------------------------
//
// The parser reads certificates a TLS peer sends, so it is the most exposed
// thing here: any bytes are parsed without reading past them, and whatever
// parses can be checked against a host name and against itself without
// fault. The PEM bundle loader, on any text, leaves a bundle whose every
// entry is found by its subject and parses again.

fn x509Property(input: []const u8) !void {
    if (x509.parse(input)) |cert| {
        try testing.expect(cert.raw.len == input.len);
        x509.verifyHostName(cert, "example.com") catch {};
        x509.verify(cert, cert, 0) catch {};
        // The certificate as its own issuer, and below itself, so that its
        // name constraints, if any, are applied to its own names.
        x509.checkPath(&.{ cert, cert }) catch {};
        x509.checkPath(&.{ cert, cert, cert }) catch {};
        var names = cert.dnsNames();
        while (names.next()) |_| {}
    } else |_| {}

    var bundle: x509.Bundle = .empty;
    defer bundle.deinit(backing);
    x509.addCertsFromPem(&bundle, backing, input, 0) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
    var it = bundle.map.iterator();
    while (it.next()) |entry| {
        const cert = try x509.parseAt(bundle.bytes.items, entry.value_ptr.*);
        try testing.expectEqual(entry.value_ptr.*, bundle.find(cert.subject).?);
    }
}

test "fuzz x509" {
    for (x509_seeds) |seed| try x509Property(seed);
    var buf: [16384]u8 = undefined;
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    for (x509_seeds) |seed| {
        const begin = "-----BEGIN CERTIFICATE-----";
        const b = (std.mem.find(u8, seed, begin) orelse continue) + begin.len;
        const e = std.mem.findPos(u8, seed, b, "-----END") orelse continue;
        const len = decoder.decode(&buf, seed[b..e]) catch continue;
        try x509Property(buf[0..len]);
    }
    try testing.fuzz({}, fuzzX509, .{});
}

fn fuzzX509(_: void, smith: *Smith) !void {
    var buffer: [8192]u8 = undefined;
    try x509Property(buffer[0..smith.slice(&buffer)]);
}

const x509_seeds = [_][]const u8{
    "",
    @embedFile("vectors/x509/p256-ca.pem"),
    @embedFile("vectors/x509/mldsa-by-mldsa.pem"),
    @embedFile("vectors/x509/rsa-by-rsa.pem"),
    @embedFile("vectors/x509/ed25519-root.pem"),
};

// -- P-521 ---------------------------------------------------------------------------
//
// A point and a DER signature from bytes nobody chose, which must be read
// without fault and never verify; and a real signature with bytes changed,
// which must be refused.

var p521_kp: ?P521Ecdsa.KeyPair = null;
var p521_sig: ?P521Ecdsa.Signature = null;

fn p521KeyPair() P521Ecdsa.KeyPair {
    if (p521_kp == null) p521_kp = P521Ecdsa.KeyPair.generateDeterministic(@splat(0x52)) catch unreachable;
    return p521_kp.?;
}

fn fuzzP521Parse(_: void, smith: *Smith) !void {
    var point_buf: [133]u8 = undefined;
    var sig_buf: [160]u8 = undefined;
    const point = point_buf[0..smith.slice(&point_buf)];
    const sig_der = sig_buf[0..smith.slice(&sig_buf)];
    if (P521Ecdsa.PublicKey.fromSec1(point)) |pk| {
        // SEC1's single zero byte is the identity, which reads as std's P-384
        // reads it and has no uncompressed form to write back.
        if (point.len == 1) return;
        // A point that parses is on the curve, and writes back as itself.
        const back = try P521Ecdsa.PublicKey.fromSec1(&pk.toUncompressedSec1());
        try testing.expectEqualSlices(u8, &pk.toUncompressedSec1(), &back.toUncompressedSec1());
    } else |_| {}
    if (P521Ecdsa.Signature.fromDer(sig_der)) |sig| {
        // Strict DER is canonical: what parses writes back as itself.
        var out: [P521Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        try testing.expectEqualSlices(u8, sig_der, sig.toDer(&out));
        // Refused, whether as a bad signature or as a non-canonical scalar.
        if (sig.verify("m", p521KeyPair().public_key)) |_| return error.TestUnexpectedResult else |_| {}
    } else |_| {}
}

test "fuzz p521 parsing" {
    for (p521_seeds) |seed| try Driven(fuzzP521Parse).run(seed);
    try testing.fuzz({}, fuzzP521Parse, .{});
}

fn fuzzP521Forge(_: void, smith: *Smith) !void {
    const kp = p521KeyPair();
    const msg = "the message that was signed";
    if (p521_sig == null) p521_sig = kp.sign(msg, null) catch unreachable;
    var forged = p521_sig.?.toBytes();
    const valid = forged;
    for (0..4) |_| {
        const at = smith.valueRangeAtMost(u16, 0, forged.len - 1);
        forged[at] ^= smith.valueRangeAtMost(u8, 1, 255);
    }
    if (std.mem.eql(u8, &forged, &valid)) forged[forged.len - 1] ^= 1;
    const sig = P521Ecdsa.Signature.fromBytes(forged);
    if (sig.verify(msg, kp.public_key)) |_| return error.TestUnexpectedResult else |_| {}
}

test "fuzz p521 forgery" {
    for (p521_seeds) |seed| try Driven(fuzzP521Forge).run(seed);
    try testing.fuzz({}, fuzzP521Forge, .{});
}

const p521_seeds = [_][]const u8{
    "",
    "\x85\x00\x00\x00" ++ @embedFile("vectors/openssl/p521-public.bin") ++
        "\x8b\x00\x00\x00" ++ @embedFile("vectors/openssl/p521-sha512.sig"),
};

// -- post-quantum key encodings --------------------------------------------------
//
// One ML-DSA and one ML-KEM parameter set: the encodings are generic over
// the set, and these are the cheapest of each to generate keys for.

/// Private keys from bytes nobody chose, as DER and as PEM. A key that is
/// read and has a seed is written back and read again as the same key.
fn pqPrivateProperty(input: []const u8) !void {
    try pqPrivateOne(pq_keys.mldsa44, input);
    try pqPrivateOne(pq_keys.mlkem512, input);
    try slhPrivateOne(pq_keys.slhdsa_sha2_128s, input);
}

/// SLH-DSA's private key has no seed form; one that is read is written back
/// and must read again as the same key.
fn slhPrivateOne(comptime keys: type, input: []const u8) !void {
    var buf: [keys.max_private_key_der_length]u8 = undefined;
    const results = [_]pq_keys.PemError!keys.SecretKey{
        keys.privateKeyFromDer(input),
        keys.privateKeyFromPem(&buf, input),
    };
    for (results) |result| {
        const sk = result catch continue;
        var out: [keys.private_key_der_length]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try keys.writePrivateKeyDer(&w, sk);
        const again = try keys.privateKeyFromDer(&out);
        try testing.expectEqualSlices(u8, &sk.toBytes(), &again.toBytes());
    }
}

fn pqPrivateOne(comptime keys: type, input: []const u8) !void {
    var buf: [keys.max_private_key_der_length]u8 = undefined;
    const results = [_]pq_keys.PemError!keys.PrivateKey{
        keys.privateKeyFromDer(input),
        keys.privateKeyFromPem(&buf, input),
    };
    for (results) |result| {
        const key = result catch continue;
        const seed = key.seed orelse continue;
        var out: [keys.private_key_der_length]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try keys.writePrivateKeyDer(&w, seed);
        const again = try keys.privateKeyFromDer(&out);
        try testing.expectEqualSlices(
            u8,
            &key.key_pair.secret_key.toBytes(),
            &again.key_pair.secret_key.toBytes(),
        );
    }
}

/// Public keys from bytes nobody chose. Strict DER and a fixed shape make
/// the encoding canonical, so any SubjectPublicKeyInfo that is read is
/// written back as exactly the bytes it was read from.
fn pqPublicProperty(input: []const u8) !void {
    try pqPublicOne(pq_keys.mldsa44, input);
    try pqPublicOne(pq_keys.mlkem512, input);
    try pqPublicOne(pq_keys.slhdsa_sha2_128s, input);
    // HSS keys vary in length with their hash, so the canonical check is
    // written out rather than going through `pqPublicOne`.
    if (pq_keys.hss.publicKeyFromDer(input)) |pk| {
        var out: [pq_keys.hss.max_public_key_der_length]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try pq_keys.hss.writePublicKeyDer(&w, pk);
        try testing.expectEqualSlices(u8, input, w.buffered());
    } else |_| {}
}

fn pqPublicOne(comptime keys: type, input: []const u8) !void {
    if (keys.publicKeyFromDer(input)) |pk| {
        var out: [keys.public_key_der_length]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try keys.writePublicKeyDer(&w, pk);
        try testing.expectEqualSlices(u8, input, w.buffered());
    } else |_| {}
    var buf: [keys.max_public_key_der_length]u8 = undefined;
    if (keys.publicKeyFromPem(&buf, input)) |_| {} else |_| {}
}

/// Each seed as it is, and each PEM seed as the DER inside it, so that the
/// DER readers start from whole keys too.
fn forPqSeeds(comptime property: fn ([]const u8) anyerror!void) !void {
    var buf: [8192]u8 = undefined;
    for (pq_key_seeds) |seed| {
        try property(seed);
        if (pem.decode(&buf, seed, &.{ "PRIVATE KEY", "PUBLIC KEY" })) |d| try property(d) else |_| {}
    }
}

test "fuzz pq private keys" {
    try forPqSeeds(pqPrivateProperty);
    try testing.fuzz({}, fuzzPqPrivate, .{});
}

fn fuzzPqPrivate(_: void, smith: *Smith) !void {
    var buffer: [4096]u8 = undefined;
    try pqPrivateProperty(buffer[0..smith.slice(&buffer)]);
}

test "fuzz pq public keys" {
    try forPqSeeds(pqPublicProperty);
    try testing.fuzz({}, fuzzPqPublic, .{});
}

fn fuzzPqPublic(_: void, smith: *Smith) !void {
    var buffer: [4096]u8 = undefined;
    try pqPublicProperty(buffer[0..smith.slice(&buffer)]);
}

/// The RFCs' example keys, as DER for the two small seed keys and as PEM
/// for the rest, so that mutations start from something that parses.
const pq_key_seeds = [_][]const u8{
    "",
    "\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x04\x22\x80\x20" ++
        "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f" ++
        "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
    "\x30\x54\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01\x04\x42\x80\x40" ++
        "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f" ++
        "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f" ++
        "\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f" ++
        "\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f",
    @embedFile("vectors/rfc9881/ml-dsa-44-seed.pem"),
    @embedFile("vectors/rfc9881/ml-dsa-44-both.pem"),
    @embedFile("vectors/rfc9881/ml-dsa-44-public.pem"),
    @embedFile("vectors/rfc9935/ml-kem-512-expanded.pem"),
    @embedFile("vectors/rfc9935/ml-kem-512-public.pem"),
    @embedFile("vectors/rfc9909/slh-dsa-sha2-128s-private.pem"),
    @embedFile("vectors/rfc9909/slh-dsa-sha2-128s-public.pem"),
};

// -- the password primitives ---------------------------------------------------
//
// MD4, crypt(3) DES and versioned Argon2 exist for password hashing, and each
// has a property that a test vector only samples: MD4 has to give the same
// answer however its input is split across `update` calls, crypt3 has to
// compose (n passes then m passes is n + m passes) and be DES when unsalted,
// and Argon2 at version 1.3 has to be `std`'s Argon2.

fn md4Property(input: []const u8) !void {
    var whole: [des.Md4.digest_length]u8 = undefined;
    des.Md4.hash(input, &whole, .{});
    // Three pieces, cut where the first two bytes say, so the cuts fall on
    // and off the block boundaries as the input pleases.
    const a = if (input.len == 0) 0 else input[0] % (input.len + 1);
    const b = if (input.len < 2) a else a + input[1] % (input.len - a + 1);
    var h = des.Md4.init(.{});
    h.update(input[0..a]);
    h.update(input[a..b]);
    h.update(input[b..]);
    var pieces: [des.Md4.digest_length]u8 = undefined;
    h.final(&pieces);
    try testing.expectEqualSlices(u8, &whole, &pieces);
}

test "fuzz md4" {
    for (cipher_seeds) |seed| try md4Property(seed);
    try testing.fuzz({}, fuzzMd4, .{});
}

fn fuzzMd4(_: void, smith: *Smith) !void {
    var buffer: [1024]u8 = undefined;
    const len = smith.slice(&buffer);
    try md4Property(buffer[0..len]);
}

fn crypt3Property(input: []const u8) !void {
    if (input.len < 8 + 8 + 3 + 2) return;
    const key = input[0..8].*;
    const block = std.mem.readInt(u64, input[8..16], .big);
    const salt = std.mem.readInt(u24, input[16..19], .little);
    // Small counts: the property is about composition, not about stamina.
    const n: u32 = input[19] % 8;
    const m: u32 = input[20] % 8;

    const split = des.crypt3(key, salt, m, des.crypt3(key, salt, n, block));
    try testing.expectEqual(des.crypt3(key, salt, n + m, block), split);

    // Unsalted, one pass is DES itself.
    var in: [8]u8 = undefined;
    std.mem.writeInt(u64, &in, block, .big);
    var out: [8]u8 = undefined;
    Des.initEnc(key).encrypt(&out, &in);
    try testing.expectEqual(std.mem.readInt(u64, &out, .big), des.crypt3(key, 0, 1, block));
}

test "fuzz crypt3" {
    for (cipher_seeds) |seed| try crypt3Property(seed);
    try testing.fuzz({}, fuzzCrypt3, .{});
}

fn fuzzCrypt3(_: void, smith: *Smith) !void {
    var buffer: [64]u8 = undefined;
    const len = smith.slice(&buffer);
    try crypt3Property(buffer[0..len]);
}

fn argon2Property(input: []const u8) !void {
    if (input.len < 3 + 8) return;
    const argon2 = des.argon2;
    const mode: argon2.Mode = switch (input[0] % 3) {
        0 => .argon2d,
        1 => .argon2i,
        else => .argon2id,
    };
    // One lane keeps it off the `Io`, which the standalone driver has none
    // of; the lanes are the reference vectors' business.
    const params: argon2.Params = .{ .t = 1 + input[1] % 3, .m = 8 + input[2] % 32, .p = 1 };
    const rest = input[3..];
    const salt_len = 8 + rest[0] % @min(rest.len - 7, 24);
    const salt = rest[0..salt_len];
    const password = rest[salt_len..];

    var ours: [32]u8 = undefined;
    var theirs: [32]u8 = undefined;
    try argon2.kdf(backing, &ours, password, salt, params, mode, .v0x13, std.Io.failing);
    try std.crypto.pwhash.argon2.kdf(backing, &theirs, password, salt, params, mode, std.Io.failing);
    try testing.expectEqualSlices(u8, &theirs, &ours);
}

test "fuzz argon2" {
    for (cipher_seeds) |seed| try argon2Property(seed);
    try testing.fuzz({}, fuzzArgon2, .{});
}

fn fuzzArgon2(_: void, smith: *Smith) !void {
    var buffer: [128]u8 = undefined;
    const len = smith.slice(&buffer);
    try argon2Property(buffer[0..len]);
}

// -- the table the standalone driver reads ----------------------------------

// -- CPace -----------------------------------------------------------------------

/// Two runs from one input. The first byte splits the rest into a password,
/// a session id and each side's associated data; the next 32 bytes are a
/// share an attacker sends in place of the responder's.
///
/// An honest pair with the same password always agrees -- the same ISK, and
/// each accepts the other's tag -- and with a password one bit different
/// never does. And whatever share arrives, the initiator either refuses it as
/// a point of low order or derives from it without crashing, and does not
/// accept a tag it did not get from someone who knew the password: here, one
/// the attacker could compute, its own run's.
fn cpaceProperty(input: []const u8) !void {
    if (input.len < 1 + 32) return;
    const cut = input[0];
    const forged: [32]u8 = input[1..33].*;
    const rest = input[33..];
    const a = @min(rest.len, cut & 0x1f);
    const b = @min(rest.len - a, (cut >> 5) * 4);
    const prs = rest[0..a];
    const sid = rest[a..][0..b];
    const ad = rest[a + b ..];

    var prng: std.Random.DefaultPrng = .init(std.hash.Wyhash.hash(0, input));
    const random = prng.random();

    var init = try des.CPace.start(.initiator, prs, "", sid, ad, random);
    var r = try des.CPace.start(.responder, prs, "", sid, "responder", random);
    try init.derive(r.share, "responder");
    try r.derive(init.share, ad);
    try testing.expectEqualSlices(u8, &init.isk, &r.isk);
    try testing.expect(init.verify(&r.tag()));
    try testing.expect(r.verify(&init.tag()));

    // One bit of the password different.
    var wrong_buf: [32]u8 = @splat(0);
    const wrong = wrong_buf[0..@max(prs.len, 1)];
    if (prs.len > 0) @memcpy(wrong, prs);
    wrong[0] ^= 1;
    var w = try des.CPace.start(.responder, wrong, "", sid, "responder", random);
    var init2 = try des.CPace.start(.initiator, prs, "", sid, ad, random);
    try init2.derive(w.share, "responder");
    try w.derive(init2.share, ad);
    try testing.expect(!init2.verify(&w.tag()));
    try testing.expect(!w.verify(&init2.tag()));

    // An attacker's share, and the tag it could make: the one from a run of
    // its own with a password it guessed.
    var init3 = try des.CPace.start(.initiator, prs, "", sid, ad, random);
    init3.derive(forged, "responder") catch |err| switch (err) {
        error.IdentityElement => return,
        error.AlreadyDerived, error.InputTooLong => unreachable,
    };
    var guess = try des.CPace.start(.responder, wrong, "", sid, "responder", random);
    try guess.derive(init3.share, ad);
    try testing.expect(!init3.verify(&guess.tag()));
}

const cpace_seeds = [_][]const u8{
    // Six-digit PINs with a session id and associated data, as a pairing
    // would have them; the 32 bytes after the first are a forged share.
    "\x46" ++ @as([32]u8, @splat('\x09')) ++ "123456" ++ "sid-sid-sid-sid-sid-sid-" ++ "server",
    "\x08" ++ @as([32]u8, @splat('\x00')) ++ "12345678",
    // The low-order points the draft lists, as the forged share.
    "\x44" ++ "\x01" ++ @as([31]u8, @splat('\x00')) ++ "0000" ++ "s",
    "\x44" ++ "\xec" ++ @as([30]u8, @splat('\xff')) ++ "\x7f" ++ "0000" ++ "s",
};

test "fuzz cpace" {
    for (cpace_seeds) |seed| try cpaceProperty(seed);
    try testing.fuzz({}, fuzzCpace, .{});
}

fn fuzzCpace(_: void, smith: *Smith) !void {
    var buffer: [256]u8 = undefined;
    try cpaceProperty(buffer[0..smith.slice(&buffer)]);
}

// -- Merkle tree proofs -------------------------------------------------------
//
// A proof, the subtree it is for, the entry's index and the tree's size all
// arrive in a certificate from whoever sent it, so all of them are chosen by
// an attacker. Any u64 at all must be refused or accepted without a panic,
// an overflow or a loop that does not end; and a real proof, altered, must
// not verify.

/// The arbitrary case: four u64s -- start, end, index, tree size -- then a
/// proof. Nothing these can be is allowed to crash, and whatever an inclusion
/// proof evaluates to is what it then verifies against.
fn fuzzMerkle(_: void, smith: *Smith) !void {
    const T = merkle.Sha256;
    const s: merkle.Subtree = .{ .start = smith.value(u64), .end = smith.value(u64) };
    const index = smith.value(u64);
    const tree_size = smith.value(u64);
    var buf: [64 * T.digest_length]u8 = undefined;
    const proof = buf[0..smith.slice(&buf)];
    const entry = T.leafHash("entry");
    if (T.evaluateInclusion(s, index, &entry, proof)) |got| {
        try T.verifyInclusion(s, index, &entry, proof, &got);
    } else |_| {}
    T.verifyConsistency(s, tree_size, &entry, &entry, proof) catch {};
    if (s.start <= s.end) {
        const pair = merkle.coveringSubtrees(s.start, s.end);
        try testing.expect(pair[0].isValid() and pair[1].isValid());
        try testing.expect(pair[0].start <= s.start and pair[0].end == pair[1].start and pair[1].end == s.end);
    }
}

test "fuzz merkle proofs" {
    for (merkle_seeds) |seed| try Driven(fuzzMerkle).run(seed);
    try testing.fuzz({}, fuzzMerkle, .{});
}

var merkle_ref: merkle_reference.Reference = .{};

/// The forgery case: a real inclusion and consistency proof from a tree of up
/// to 130 entries, with bytes altered, against the true hashes. The proofs
/// come from `merkle_reference.zig`, which `tests/merkle.zig` checks against
/// the draft's own vectors.
fn fuzzMerkleForge(_: void, smith: *Smith) !void {
    const T = merkle.Sha256;
    const n = smith.valueRangeAtMost(u64, 1, merkle_reference.max_size - 1);
    // A valid subtree of that tree, holding at least one entry.
    var s: merkle.Subtree = undefined;
    while (true) {
        const end = smith.valueRangeAtMost(u64, 1, n);
        s = .{ .start = smith.valueRangeAtMost(u64, 0, end - 1), .end = end };
        if (s.isValid()) break;
        if (smith.eos()) {
            s = .{ .start = 0, .end = n };
            break;
        }
    }
    const index = smith.valueRangeAtMost(u64, s.start, s.end - 1);
    const entry = merkle_ref.mth(index, index + 1);
    const node = merkle_ref.mth(s.start, s.end);
    const root = merkle_ref.mth(0, n);

    var inclusion = merkle_ref.inclusion(s.start, s.end, index);
    var consistency = merkle_ref.consistency(s.start, s.end, n);
    try T.verifyInclusion(s, index, &entry, inclusion.bytes(), &node);
    try T.verifyConsistency(s, n, &node, &root, consistency.bytes());

    const in_bytes = std.mem.sliceAsBytes(inclusion.hashes[0..inclusion.len]);
    const co_bytes = std.mem.sliceAsBytes(consistency.hashes[0..consistency.len]);
    if (in_bytes.len > 0) {
        const at = smith.valueRangeAtMost(u32, 0, @intCast(in_bytes.len - 1));
        in_bytes[at] ^= smith.valueRangeAtMost(u8, 1, 255);
        if (T.verifyInclusion(s, index, &entry, inclusion.bytes(), &node)) |_| return error.TestUnexpectedResult else |_| {}
    }
    if (co_bytes.len > 0) {
        const at = smith.valueRangeAtMost(u32, 0, @intCast(co_bytes.len - 1));
        co_bytes[at] ^= smith.valueRangeAtMost(u8, 1, 255);
        if (T.verifyConsistency(s, n, &node, &root, consistency.bytes())) |_| return error.TestUnexpectedResult else |_| {}
    }
}

test "fuzz merkle forgery" {
    for (merkle_seeds) |seed| try Driven(fuzzMerkleForge).run(seed);
    try testing.fuzz({}, fuzzMerkleForge, .{});
}

/// Laid out for `fuzzMerkle`: start, end, index and tree size as
/// little-endian u64s, then a four-byte length and that many bytes of proof.
const merkle_seeds = [_][]const u8{
    "",
    // Entry 10 of [8, 13) in a tree of 14, with a proof one hash long.
    "\x08" ++ @as([7]u8, @splat(0)) ++ "\x0d" ++ @as([7]u8, @splat(0)) ++
        "\x0a" ++ @as([7]u8, @splat(0)) ++ "\x0e" ++ @as([7]u8, @splat(0)) ++
        "\x20\x00\x00\x00" ++ @as([32]u8, @splat(0x11)),
    // The whole of u64, which a careless BIT_CEIL overflows.
    @as([8]u8, @splat(0)) ++ @as([8]u8, @splat(0xff)) ++
        @as([8]u8, @splat(0xfe)) ++ @as([8]u8, @splat(0xff)) ++ "\x00\x00\x00\x00",
};

// -- Trust anchor IDs --------------------------------------------------------
//
// IDs and patterns arrive from the peer in a ClientHello or a server's
// EncryptedExtensions, and patterns from a PEM file. Any bytes at all must be
// refused or accepted without a panic; what is accepted must print as text
// that parses back to the same bytes; and an ID's text, read as a pattern of
// single values, is a pattern that holds it.

/// Two byte strings, each tried as an ID and as a pattern, and the first
/// matched against the second.
fn fuzzTrustAnchorId(_: void, smith: *Smith) !void {
    var a_buf: [trust_anchor_id.max_pattern_length + 1]u8 = undefined;
    var b_buf: [trust_anchor_id.max_pattern_length + 1]u8 = undefined;
    const a = a_buf[0..smith.slice(&a_buf)];
    const b = b_buf[0..smith.slice(&b_buf)];
    _ = trust_anchor_id.patternContains(a, b);
    for ([_][]const u8{ a, b }) |bytes| {
        var text: [2048]u8 = undefined;
        if (trust_anchor_id.TrustAnchorId.fromBytes(bytes)) |id| {
            const printed = try std.fmt.bufPrint(&text, "{f}", .{id});
            const back: trust_anchor_id.TrustAnchorId = try .parse(printed);
            try testing.expectEqualSlices(u8, bytes, back.bytes());
            const exact: trust_anchor_id.Pattern = try .parse(printed);
            try testing.expect(exact.contains(&id));
        } else |_| {}
        if (trust_anchor_id.Pattern.fromBytes(bytes)) |pattern| {
            // Text holds bounds of 224 bits, 32 base-128 digits, and no more;
            // past that the binary form is the only one, and the text has to
            // be refused rather than read as something else.
            const printed = try std.fmt.bufPrint(&text, "{f}", .{pattern});
            if (trust_anchor_id.Pattern.parse(printed)) |back| {
                try testing.expectEqualSlices(u8, bytes, back.bytes());
            } else |err| {
                try testing.expectEqual(error.InvalidPattern, err);
                try testing.expect(hasComponentLongerThan(bytes, 32));
            }
        } else |_| {}
    }
}

/// Whether any base-128 integer in `bytes` -- a well-formed pattern -- takes
/// more than `n` digits.
fn hasComponentLongerThan(bytes: []const u8, n: usize) bool {
    var run: usize = 0;
    for (bytes) |b| {
        if (b == 0x80 and run == 0) continue; // infinity
        run += 1;
        if (run > n) return true;
        if (b & 0x80 == 0) run = 0;
    }
    return false;
}

test "fuzz trust anchor ids" {
    for (trust_anchor_id_seeds) |seed| try Driven(fuzzTrustAnchorId).run(seed);
    try testing.fuzz({}, fuzzTrustAnchorId, .{});
}

/// Laid out for `fuzzTrustAnchorId`: two four-byte lengths, each followed by
/// that many bytes.
const trust_anchor_id_seeds = [_][]const u8{
    "",
    // The pattern 32473.{100-}.{100-200} and the ID 32473.150.150.
    "\x0b\x00\x00\x00" ++ "\x81\xfd\x59\x81\xfd\x59\x64\x80\x64\x81\x48" ++
        "\x07\x00\x00\x00" ++ "\x81\xfd\x59\x81\x16\x81\x16",
    // §7.3's 2187.2.{100-200} and the ID 2187.2.150.
    "\x09\x00\x00\x00" ++ "\x91\x0b\x91\x0b\x02\x02\x64\x81\x48" ++
        "\x05\x00\x00\x00" ++ "\x91\x0b\x02\x81\x16",
};

pub const Target = struct {
    name: []const u8,
    run: *const fn (input: []const u8) anyerror!void,
    corpus: []const []const u8,
    /// The buffer this target reads its input into.
    ///
    /// `Smith.slice` yields an *empty* slice for a length larger than the
    /// buffer rather than a truncated one, so a generator that does not know
    /// this number hands the target nothing at all most of the time.
    content_max: usize,
    /// About how many of the cheapest targets' inputs one of this target's
    /// costs to run. `--iterations` gives each target that count divided by
    /// this; it is measured, not exact, and only has to keep a CI run's
    /// fuzzing within minutes.
    cost: u32 = 1,
};

// -- Merkle tree certificates ------------------------------------------------
//
// An MTCProof from bytes nobody chose, which must be read without fault; and
// a real certificate with bytes changed, which must never verify. Every byte
// of a Merkle tree certificate is hashed into the log or checked against the
// trust store, so a change that still verifies is a forgery.

const mtc = x509.mtc;

/// `vectors/mtc/ca-only.pem` as DER, decoded once.
var mtc_cert_buf: [4096]u8 = undefined;
var mtc_cert: ?[]const u8 = null;
var mtc_ca_buf: [4096]u8 = undefined;
var mtc_authority: ?mtc.Authority = null;
var mtc_cosigners: [1]mtc.Cosigner = undefined;

fn mtcFixture() struct { []const u8, mtc.Authority } {
    if (mtc_cert == null) {
        mtc_cert = pemCertificate(&mtc_cert_buf, @embedFile("vectors/mtc/ca-only.pem"));
        const ca = mtc.parseAuthorityCertificate(pemCertificate(&mtc_ca_buf, @embedFile("vectors/mtc/ca.pem"))) catch unreachable;
        mtc_cosigners = .{ca.cosigner};
        mtc_authority = .{
            .id = ca.id,
            .cosigners = &mtc_cosigners,
            .min_serial = ca.min_serial,
            .max_serial = ca.max_serial,
        };
    }
    return .{ mtc_cert.?, mtc_authority.? };
}

fn pemCertificate(buf: []u8, text: []const u8) []const u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const b = std.mem.find(u8, text, begin).? + begin.len;
    const e = std.mem.findPos(u8, text, b, "-----END").?;
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    return buf[0 .. decoder.decode(buf, text[b..e]) catch unreachable];
}

/// 2027-01-01, inside the fixture's validity.
const mtc_now: i64 = 1798761600;

fn fuzzMtcProof(_: void, smith: *Smith) !void {
    var buf: [4096]u8 = undefined;
    const bytes = buf[0..smith.slice(&buf)];
    const proof = mtc.Proof.parse(bytes) catch return;
    // What parses has its cosigners in order: shorter IDs first, then by
    // their bytes, and none twice.
    var it = proof.cosignatures();
    var previous: ?[]const u8 = null;
    while (it.next()) |c| {
        try testing.expect(c.cosigner_id.len > 0);
        if (previous) |p| try testing.expect(p.len < c.cosigner_id.len or
            (p.len == c.cosigner_id.len and std.mem.order(u8, p, c.cosigner_id) == .lt));
        previous = c.cosigner_id;
    }
}

test "fuzz mtc proofs" {
    for (mtc_proof_seeds) |seed| try Driven(fuzzMtcProof).run(seed);
    try testing.fuzz({}, fuzzMtcProof, .{});
}

fn fuzzMtcForge(_: void, smith: *Smith) !void {
    const cert, const authority = mtcFixture();
    var forged: [4096]u8 = undefined;
    @memcpy(forged[0..cert.len], cert);
    const f = forged[0..cert.len];
    for (0..4) |_| {
        const at = smith.valueRangeAtMost(u16, 0, @intCast(f.len - 1));
        f[at] ^= smith.valueRangeAtMost(u8, 1, 255);
    }
    if (std.mem.eql(u8, f, cert)) f[f.len - 1] ^= 1;
    if (mtc.verify(f, .{ .authorities = &.{authority} }, mtc_now)) |_| return error.TestUnexpectedResult else |_| {}
}

test "fuzz mtc forgery" {
    // The certificate as it is verifies, so the forgeries start from a real
    // one.
    const cert, const authority = mtcFixture();
    _ = try mtc.verify(cert, .{ .authorities = &.{authority} }, mtc_now);
    for (mtc_forge_seeds) |seed| try Driven(fuzzMtcForge).run(seed);
    try testing.fuzz({}, fuzzMtcForge, .{});
}

/// Laid out for `fuzzMtcProof`: a four-byte length and a proof.
const mtc_proof_seeds = [_][]const u8{
    "",
    // No extensions, [8, 13), one hash of proof, one cosignature from 1.
    "\x40\x00\x00\x00" ++ "\x00\x00" ++ "\x00\x00\x00\x00\x00\x08" ++ "\x00\x00\x00\x00\x00\x0d" ++
        "\x00\x20" ++ @as([32]u8, @splat(0x11)) ++ "\x00\x00\x06" ++ "\x01\x01" ++ "\x00\x02\xab\xcd",
};

/// Empty, which changes the certificate's last byte: the fuzzer picks the
/// rest.
const mtc_forge_seeds = [_][]const u8{""};

test "the MTC proof seed holds a proof" {
    var smith: Smith = .{ .in = mtc_proof_seeds[1] };
    var buf: [4096]u8 = undefined;
    const proof = try mtc.Proof.parse(buf[0..smith.slice(&buf)]);
    try testing.expectEqual(8, proof.subtree.start);
    try testing.expectEqual(13, proof.subtree.end);
    var it = proof.cosignatures();
    try testing.expectEqualSlices(u8, "\x01", it.next().?.cosigner_id);
    try testing.expectEqual(null, it.next());
}

fn Driven(comptime one: fn (void, *Smith) anyerror!void) type {
    return struct {
        fn run(input: []const u8) anyerror!void {
            var smith: Smith = .{ .in = input };
            return one({}, &smith);
        }
    };
}

pub const all = [_]Target{
    .{
        .name = "cbc",
        .run = Driven(fuzzCbc).run,
        .corpus = &cipher_seeds,
        .content_max = 2048,
    },
    .{
        .name = "cfb",
        .run = Driven(fuzzCfb).run,
        .corpus = &cipher_seeds,
        .content_max = 2048,
    },
    .{
        .name = "cipher",
        .run = Driven(fuzzCipher).run,
        .corpus = &cipher_seeds,
        .content_max = 64,
    },
    .{
        .name = "key-parse",
        .run = Driven(fuzzKeyParse).run,
        .corpus = &key_seeds,
        .content_max = 2048,
    },
    .{
        .name = "der-read",
        .run = Driven(fuzzDerRead).run,
        .corpus = &key_seeds,
        .content_max = 2048,
    },
    .{
        .name = "der-write",
        .run = Driven(fuzzDerWrite).run,
        .corpus = &der_write_seeds,
        .content_max = 512,
    },
    .{
        .name = "pem",
        .run = Driven(fuzzPem).run,
        .corpus = &key_seeds,
        .content_max = 2048,
    },
    .{
        .name = "hash-mldsa-sign",
        .run = Driven(fuzzHashMldsaSign).run,
        .corpus = &hash_mldsa_seeds,
        .content_max = 1024,
        .cost = 20,
    },
    .{
        .name = "hash-mldsa-forge",
        .run = Driven(fuzzHashMldsaForge).run,
        .corpus = &hash_mldsa_seeds,
        .content_max = 64,
    },
    .{
        .name = "pq-private",
        .run = Driven(fuzzPqPrivate).run,
        .corpus = &pq_key_seeds,
        .content_max = 4096,
    },
    .{
        .name = "pq-public",
        .run = Driven(fuzzPqPublic).run,
        .corpus = &pq_key_seeds,
        .content_max = 4096,
    },
    .{
        .name = "slh-sign",
        .run = Driven(fuzzSlhSign).run,
        .corpus = &slh_seeds,
        .content_max = 512,
        .cost = 100,
    },
    .{
        .name = "slh-forge",
        .run = Driven(fuzzSlhForge).run,
        .corpus = &slh_seeds,
        .content_max = 64,
        .cost = 20,
    },
    .{
        .name = "lms-parse",
        .run = Driven(fuzzLmsParse).run,
        .corpus = &lms_seeds,
        .content_max = 4096,
    },
    .{
        .name = "lms-forge",
        .run = Driven(fuzzLmsForge).run,
        .corpus = &lms_seeds,
        .content_max = 64,
        .cost = 20,
    },
    .{
        .name = "x509",
        .run = Driven(fuzzX509).run,
        .corpus = &x509_seeds,
        .content_max = 8192,
    },
    .{
        .name = "p521-parse",
        .run = Driven(fuzzP521Parse).run,
        .corpus = &p521_seeds,
        .content_max = 160,
    },
    .{
        .name = "p521-forge",
        .run = Driven(fuzzP521Forge).run,
        .corpus = &p521_seeds,
        .content_max = 64,
        .cost = 50,
    },
    .{
        .name = "verify",
        .run = Driven(fuzzVerify).run,
        .corpus = &key_seeds,
        .content_max = 256,
    },
    .{
        .name = "xbox",
        .run = Driven(fuzzXbox).run,
        .corpus = &xbox_seeds,
        .content_max = 512,
    },
    .{
        .name = "md4",
        .run = Driven(fuzzMd4).run,
        .corpus = &cipher_seeds,
        .content_max = 1024,
    },
    .{
        .name = "crypt3",
        .run = Driven(fuzzCrypt3).run,
        .corpus = &cipher_seeds,
        .content_max = 64,
    },
    .{
        .name = "argon2",
        .run = Driven(fuzzArgon2).run,
        .corpus = &cipher_seeds,
        .content_max = 128,
    },
    .{
        .name = "merkle",
        .run = Driven(fuzzMerkle).run,
        .corpus = &merkle_seeds,
        .content_max = 64 * 32,
    },
    .{
        .name = "merkle-forge",
        .run = Driven(fuzzMerkleForge).run,
        .corpus = &merkle_seeds,
        .content_max = 64,
    },
    .{
        .name = "trust-anchor-id",
        .run = Driven(fuzzTrustAnchorId).run,
        .corpus = &trust_anchor_id_seeds,
        .content_max = trust_anchor_id.max_pattern_length + 1,
    },
    .{
        .name = "mtc-proof",
        .run = Driven(fuzzMtcProof).run,
        .corpus = &mtc_proof_seeds,
        .content_max = 4096,
    },
    .{
        .name = "mtc-forge",
        .run = Driven(fuzzMtcForge).run,
        .corpus = &mtc_forge_seeds,
        .content_max = 64,
    },
    .{
        .name = "cpace",
        .run = Driven(fuzzCpace).run,
        .corpus = &cpace_seeds,
        .content_max = 256,
    },
};

test "the trust anchor ID seeds hold what they say" {
    var smith: Smith = .{ .in = trust_anchor_id_seeds[1] };
    var a_buf: [256]u8 = undefined;
    var b_buf: [256]u8 = undefined;
    const pattern: trust_anchor_id.Pattern = try .fromBytes(a_buf[0..smith.slice(&a_buf)]);
    const id: trust_anchor_id.TrustAnchorId = try .fromBytes(b_buf[0..smith.slice(&b_buf)]);
    try testing.expect(pattern.contains(&id));
    try testing.expect(pattern.contains(&try .parse("32473.150.150")));
}
