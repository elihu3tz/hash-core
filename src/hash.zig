const std = @import("std");
pub fn sha256(data: []const u8) u256 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return std.mem.readInt(u256, &out, .big);
}
pub fn sha255(data: []const u8) u255 {
    return @truncate(sha256(data) >> 1);
}
pub fn sha1(data: []const u8) u160 {
    var out: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(data, &out, .{});
    return std.mem.readInt(u160, &out, .big);
}
fn block(h: *[5]u32, bytes: *const [64]u8) void {
    var w: [80]u32 = undefined;
    for (0..16) |i| w[i] = std.mem.readInt(u32, bytes[i * 4 ..][0..4], .big);
    for (16..80) |i| w[i] = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
    var a = h[0];
    var b = h[1];
    var c = h[2];
    var d = h[3];
    var e = h[4];
    for (0..80) |i| {
        const f = if (i < 20) (b & c) | (~b & d) else if (i < 40) b ^ c ^ d else if (i < 60) (b & c) | (b & d) | (c & d) else b ^ c ^ d;
        const k: u32 = if (i < 20) 0x5a827999 else if (i < 40) 0x6ed9eba1 else if (i < 60) 0x8f1bbcdc else 0xca62c1d6;
        const t = std.math.rotl(u32, a, 5) +% f +% e +% k +% w[i];
        e = d;
        d = c;
        c = std.math.rotl(u32, b, 30);
        b = a;
        a = t;
    }
    h[0] +%= a;
    h[1] +%= b;
    h[2] +%= c;
    h[3] +%= d;
    h[4] +%= e;
}
pub fn sha0(data: []const u8) u160 {
    var h = [5]u32{ 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    var i: usize = 0;
    while (data.len - i >= 64) : (i += 64) block(&h, data[i..][0..64]);
    const remaining = data[i..];
    var tail = [_]u8{0} ** 128;
    @memcpy(tail[0..remaining.len], remaining);
    tail[remaining.len] = 0x80;
    const size: usize = if (remaining.len < 56) 64 else 128;
    std.mem.writeInt(u64, tail[size - 8 ..][0..8], @as(u64, @intCast(data.len)) *% 8, .big);
    block(&h, tail[0..64]);
    if (size == 128) block(&h, tail[64..128]);
    var result: u160 = 0;
    for (h) |word| result = (result << 32) | word;
    return result;
}
test "known vectors" {
    try std.testing.expectEqual(@as(u256, 0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad), sha256("abc"));
    try std.testing.expectEqual(@as(u160, 0xa9993e364706816aba3e25717850c26c9cd0d89d), sha1("abc"));
    try std.testing.expectEqual(@as(u160, 0x0164b8a914cd2a5e74c4f7ff082c4d97f1edf880), sha0("abc"));
    try std.testing.expectEqual(@as(u160, 0xf96cea198ad1dd5617ac084a3d92c6107708c0ef), sha0(""));
    try std.testing.expectEqual(@as(u255, @truncate(sha256("abc") >> 1)), sha255("abc"));
}
