// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose internal byte, UTF-8, SWAR, saturating math, and bounded buffer helpers.
// Zero C shims, zero external dependencies, zero global UFCS extensions.
namespace url_internal;

import std;

// ---- Integer bounds and saturating arithmetic ------------------------------

const U64_MAX: u64 = 0xFFFFFFFFFFFFFFFF;
const I64_MIN: i64 = -9223372036854775807 - 1;
const I64_MAX: i64 = 9223372036854775807;

checkfree inline fn sat_mask_u64(bit: u64) -> u64 {
    return 0 - (bit & 1);
}

checkfree inline fn ct_lt_u64(a: u64, b: u64) -> u64 {
    let diff = a - b;
    let bit = ((~a & b) | ((~a ^ b) & diff)) >> 63;
    return bit & 1;
}

checkfree inline fn ct_select_u64(mask: u64, if_true: u64, if_false: u64) -> u64 {
    return (if_false & (~mask)) | (if_true & mask);
}

checkfree inline fn add_sat_u64(a: u64, b: u64) -> u64 {
    let sum = a + b;
    let overflow_mask = sat_mask_u64(ct_lt_u64(sum, a));
    return sum | overflow_mask;
}

checkfree inline fn mul_sat_u64(a: u64, b: u64) -> u64 {
    if b == 0 { return 0; }
    if a > U64_MAX / b { return U64_MAX; }
    return a * b;
}

checkfree inline fn add_sat_i64(a: i64, b: i64) -> i64 {
    let ua = a as! u64;
    let ub = b as! u64;
    let usum = ua + ub;
    let ovf_bit = (((ua ^ usum) & (ub ^ usum)) >> 63) & 1;
    let ovf_mask = sat_mask_u64(ovf_bit);
    let sat_val = ct_select_u64(sat_mask_u64((ua >> 63) & 1), I64_MIN as! u64, I64_MAX as! u64);
    return ct_select_u64(ovf_mask, sat_val, usum) as! i64;
}

checkfree inline fn sub_sat_i64(a: i64, b: i64) -> i64 {
    let ua = a as! u64;
    let ub = b as! u64;
    let udiff = ua - ub;
    let ovf_bit = (((ua ^ ub) & (ua ^ udiff)) >> 63) & 1;
    let ovf_mask = sat_mask_u64(ovf_bit);
    let sat_val = ct_select_u64(sat_mask_u64((ua >> 63) & 1), I64_MIN as! u64, I64_MAX as! u64);
    return ct_select_u64(ovf_mask, sat_val, udiff) as! i64;
}

// ---- Endianness and 64-bit SWAR primitives ---------------------------------

checkfree inline fn read_le_u16(data: const u8[:], offset: i64) -> u16 {
    guard offset >= 0 && offset <= data.len - 2 else { return 0; }
    let s = data[offset..offset + 2];
    return (s[0]) | ((s[1] as u16) << 8);
}

checkfree inline fn read_le_u32(data: const u8[:], offset: i64) -> u32 {
    guard offset >= 0 && offset <= data.len - 4 else { return 0; }
    let s = data[offset..offset + 4];
    return (s[0]) |
           ((s[1] as u32) << 8) |
           ((s[2] as u32) << 16) |
           ((s[3] as u32) << 24);
}

checkfree inline fn read_le_u64(data: const u8[:], offset: i64) -> u64 {
    guard offset >= 0 && offset <= data.len - 8 else { return 0; }
    let s = data[offset..offset + 8];
    return (s[0]) |
           ((s[1] as u64) << 8) |
           ((s[2] as u64) << 16) |
           ((s[3] as u64) << 24) |
           ((s[4] as u64) << 32) |
           ((s[5] as u64) << 40) |
           ((s[6] as u64) << 48) |
           ((s[7] as u64) << 56);
}

checkfree inline fn read_be_u16(data: const u8[:], offset: i64) -> u16 {
    guard offset >= 0 && offset <= data.len - 2 else { return 0; }
    let s = data[offset..offset + 2];
    return ((s[0] as u16) << 8) | (s[1]);
}

checkfree inline fn read_be_u32(data: const u8[:], offset: i64) -> u32 {
    guard offset >= 0 && offset <= data.len - 4 else { return 0; }
    let s = data[offset..offset + 4];
    return ((s[0] as u32) << 24) |
           ((s[1] as u32) << 16) |
           ((s[2] as u32) << 8) |
           (s[3]);
}

checkfree inline fn swar_eq_mask(w: u64, b: u8) -> u64 {
    let x = w ^ (0x0101010101010101 * (b as u64));
    return (~(((x & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x)) & 0x8080808080808080;
}

checkfree inline fn swar_has_zero_byte(w: u64) -> bool {
    return ((w - 0x0101010101010101) & (~w) & 0x8080808080808080) != 0;
}

checkfree inline fn swar_has_byte(w: u64, b: u8) -> bool {
    let mask = 0x0101010101010101 * (b as u64);
    return swar_has_zero_byte(w ^ mask);
}

checkfree inline fn swar_has_ctl_or_del(w: u64) -> bool {
    let sub = w - 0x2020202020202020;
    let has_under_20 = (sub & (~w) & 0x8080808080808080) != 0;
    let has_del = swar_has_byte(w, 0x7F);
    return has_under_20 || has_del;
}

// ---- ASCII character predicates and case folding ---------------------------

checkfree inline fn is_ascii_alpha(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
}

checkfree inline fn is_ascii_digit(b: u8) -> bool {
    return b >= '0' && b <= '9';
}

checkfree inline fn is_ascii_alphanumeric(b: u8) -> bool {
    return is_ascii_alpha(b) || is_ascii_digit(b);
}

checkfree inline fn is_ascii_hexdigit(b: u8) -> bool {
    return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
}

checkfree inline fn is_ascii_vchar(b: u8) -> bool {
    return b >= 0x21 && b <= 0x7E;
}

const URI_UNRESERVED_LUT: const bool[256] = [
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false,
    true, true, true, true, true, true, true, true, true, true, false, false, false, false, false, false,
    false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, false, false, false, false, true,
    false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, false, false, false, true, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
];

checkfree inline fn is_uri_unreserved(b: u8) -> bool {
    return URI_UNRESERVED_LUT[b];
}

checkfree inline fn to_lower_ascii_byte(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

checkfree inline fn swar_to_lower_64(v: u64) -> u64 {
    let ascii = v & 0x7F7F7F7F7F7F7F7F;
    let not_high = (~v) & 0x8080808080808080;
    let is_upper = (ascii + 0x3F3F3F3F3F3F3F3F) & (~(ascii + 0x2525252525252525)) & not_high;
    return v | (is_upper >> 2);
}

checkfree fn make_ascii_lowercase(buf: u8[:]) {
    for &b in buf {
        let mask: u8 = if b >= 'A' && b <= 'Z' { 32 } else { 0 };
        b |= mask;
    }
}

checkfree inline fn eq_ascii_fold(str_a: const u8[:], str_b: const u8[:]) -> bool {
    guard str_a.len == str_b.len else { return false; }
    if str_a.len == 0 || str_a == str_b { return true; }
    var i: i64 = 0;
    while i >= 0 && i + 8 <= str_a.len {
        let wa = swar_to_lower_64(read_le_u64(str_a, i));
        let wb = swar_to_lower_64(read_le_u64(str_b, i));
        if wa != wb { return false; }
        i += 8;
    }
    guard i >= 0 && i <= str_a.len else { return false; }
    let ra = str_a[i..];
    let rb = str_b[i..];
    guard ra.len == rb.len else { return false; }
    for b, k in ra {
        if to_lower_ascii_byte(b) != to_lower_ascii_byte(rb[k]) {
            return false;
        }
    }
    return true;
}

checkfree inline fn starts_with_fold(s: const u8[:], prefix: const u8[:]) -> bool {
    guard s.len >= prefix.len else { return false; }
    return eq_ascii_fold(s[..prefix.len], prefix);
}

checkfree inline fn ends_with_fold(s: const u8[:], suffix: const u8[:]) -> bool {
    guard s.len >= suffix.len else { return false; }
    let start = s.len - suffix.len;
    guard start >= 0 && start <= s.len else { return false; }
    return eq_ascii_fold(s[start..], suffix);
}

fn to_lower_ascii<B>(src: const u8[:], out: B&) {
    for b in src {
        let _ = try_push(out, to_lower_ascii_byte(b));
    }
}

// ---- Pure-Goose SWAR byte search, trim, split, and tokenizer ---------------

checkfree inline fn equal_short(s: const u8[:], needle: const u8[:]) -> bool {
    guard s.len == needle.len else { return false; }
    let n = needle.len;
    guard n >= 1 else { return true; }
    if n > 32 {
        return s == needle;
    }
    if n >= 16 {
        return ((read_le_u64(s, 0) ^ read_le_u64(needle, 0)) |
            (read_le_u64(s, 8) ^ read_le_u64(needle, 8)) |
            (read_le_u64(s, n - 16) ^ read_le_u64(needle, n - 16)) |
            (read_le_u64(s, n - 8) ^ read_le_u64(needle, n - 8))) == 0;
    }
    if n >= 8 {
        return ((read_le_u64(s, 0) ^ read_le_u64(needle, 0)) |
            (read_le_u64(s, n - 8) ^ read_le_u64(needle, n - 8))) == 0;
    }
    if n >= 4 {
        return ((read_le_u32(s, 0) ^ read_le_u32(needle, 0)) |
            (read_le_u32(s, n - 4) ^ read_le_u32(needle, n - 4))) == 0;
    }
    if n >= 2 {
        return ((read_le_u16(s, 0) ^ read_le_u16(needle, 0)) |
            (read_le_u16(s, n - 2) ^ read_le_u16(needle, n - 2))) == 0;
    }
    return s[0] == needle[0];
}

checkfree inline fn starts_with(s: const u8[:], prefix: const u8[:]) -> bool {
    guard s.len >= prefix.len else { return false; }
    if prefix.len <= 32 {
        return equal_short(s[..prefix.len], prefix);
    }
    return s[..prefix.len] == prefix;
}

checkfree inline fn ends_with(s: const u8[:], suffix: const u8[:]) -> bool {
    guard s.len >= suffix.len else { return false; }
    let start = s.len - suffix.len;
    guard start >= 0 && start <= s.len else { return false; }
    if suffix.len <= 32 {
        return equal_short(s[start..], suffix);
    }
    return s[start..] == suffix;
}

// Pure-Goose 64-bit SWAR single-byte search with zero C shims.
checkfree inline fn index_of_byte(s: const u8[:], b: u8) -> i64 {
    let n = s.len;
    guard n > 0 else { return -1; }
    var i: i64 = 0;
    while i >= 0 && i + 8 <= n {
        let hit = swar_eq_mask(read_le_u64(s, i), b);
        if hit != 0 {
            return i + (ctz(hit) >> 3);
        }
        i += 8;
    }
    guard i >= 0 && i <= n else { return -1; }
    for c, k in s[i..] {
        if c == b { return i + k; }
    }
    return -1;
}

checkfree inline fn contains_byte(s: const u8[:], b: u8) -> bool {
    return index_of_byte(s, b) >= 0;
}

checkfree fn last_index_of_byte(s: const u8[:], b: u8) -> i64 {
    guard s.len > 0 else { return -1; }
    var i = s.len;
    while i >= 8 {
        let chunk_start = i - 8;
        let hit = swar_eq_mask(read_le_u64(s, chunk_start), b);
        if hit != 0 {
            return chunk_start + (7 - (clz(hit) >> 3));
        }
        i = chunk_start;
    }
    while i > 0 {
        i -= 1;
        if s[i] == b { return i; }
    }
    return -1;
}

checkfree fn count_byte(s: const u8[:], b: u8) -> i64 {
    let n = s.len;
    guard n > 0 else { return 0; }
    var cnt: i64 = 0;
    var i:   i64 = 0;
    while i >= 0 && i + 8 <= n {
        cnt += popcount(swar_eq_mask(read_le_u64(s, i), b));
        i += 8;
    }
    guard i >= 0 && i <= n else { return cnt; }
    for c in s[i..] {
        if c == b { cnt += 1; }
    }
    return cnt;
}

checkfree fn find_subslice(haystack: const u8[:], needle: const u8[:]) -> i64 {
    let nlen = needle.len;
    let hlen = haystack.len;
    guard nlen <= hlen else { return -1; }
    guard nlen > 0 else { return 0; }
    let first = needle[0];
    if nlen == 1 {
        return index_of_byte(haystack, first);
    }
    let last_start = hlen - nlen;
    var pos: i64 = 0;
    while pos >= 0 && pos <= last_start {
        let limit = last_start + 1;
        guard limit >= pos && limit <= hlen else { return -1; }
        let rel = index_of_byte(haystack[pos..limit], first);
        if rel < 0 { return -1; }
        let cand = pos + rel;
        let end = cand + nlen;
        guard cand >= 0 && end >= cand && end <= hlen else { return -1; }
        if equal_short(haystack[cand..end], needle) {
            return cand;
        }
        pos = cand + 1;
    }
    return -1;
}

checkfree inline fn contains(haystack: const u8[:], needle: const u8[:]) -> bool {
    return find_subslice(haystack, needle) >= 0;
}

checkfree fn trim_start_byte(val: const u8[:], b: u8) -> const u8[:] {
    for c, i in val {
        if c != b { return val[i..]; }
    }
    return "";
}

checkfree fn trim_end_byte(val: const u8[:], b: u8) -> const u8[:] {
    var end_pos: i64 = val.len;
    while end_pos > 0 && val[end_pos - 1] == b {
        end_pos--;
    }
    return val[..end_pos];
}

checkfree fn trim_byte(val: const u8[:], b: u8) -> const u8[:] {
    return trim_end_byte(trim_start_byte(val, b), b);
}

checkfree fn partition_byte(s: const u8[:], sep: u8) -> const u8[:], const u8[:], const u8[:] {
    let idx = index_of_byte(s, sep);
    guard idx >= 0 && idx < s.len else { return s, "", ""; }
    return s[..idx], s[idx..idx + 1], s[idx + 1..];
}

checkfree fn split_once_byte(s: const u8[:], delim: u8) -> const u8[:], const u8[:], bool {
    let head, sep, tail = partition_byte(s, delim);
    return head, tail, sep.len > 0;
}

checkfree fn split_once(s: const u8[:], delim: const u8[:]) -> const u8[:], const u8[:], bool {
    guard delim.len > 0 && delim.len <= s.len else { return s, "", false; }
    let idx = find_subslice(s, delim);
    let end = idx + delim.len;
    guard idx >= 0 && end >= idx && end <= s.len else { return s, "", false; }
    return s[..idx], s[end..], true;
}

checkfree fn strip_prefix(s: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    guard starts_with(s, prefix) else { return s, false; }
    let plen = prefix.len;
    guard plen >= 0 && plen <= s.len else { return s, false; }
    return s[plen..], true;
}

checkfree fn strip_suffix(s: const u8[:], suffix: const u8[:]) -> const u8[:], bool {
    guard ends_with(s, suffix) else { return s, false; }
    let cut = s.len - suffix.len;
    guard cut >= 0 && cut <= s.len else { return s, false; }
    return s[..cut], true;
}

checkfree fn strip_prefix_fold(s: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    guard starts_with_fold(s, prefix) else { return s, false; }
    let plen = prefix.len;
    guard plen >= 0 && plen <= s.len else { return s, false; }
    return s[plen..], true;
}

checkfree fn collapse_repeats_in_place(buf: u8[:], target: u8) -> i64 {
    guard buf.len > 1 else { return buf.len; }
    var prev = buf[0];
    var write_idx: i64 = 1;
    for i in 1..buf.len {
        let curr = buf[i];
        if prev != target || curr != target {
            guard write_idx < buf.len else { break; }
            buf[write_idx] = curr;
            write_idx += 1;
        }
        prev = curr;
    }
    return write_idx;
}

struct ByteTokenizer {
    src:       const u8[:],
    cursor:    i64  = 0,
    delim:     u8   = 0,
    exhausted: bool = false,
}

fn make_byte_tokenizer(src: const u8[:], delim: u8) -> ByteTokenizer {
    return ByteTokenizer {
        src:       src,
        cursor:    0,
        delim:     delim,
        exhausted: false,
    };
}

checkfree fn token_rest(tok: const ByteTokenizer&) -> const u8[:] {
    let c = tok.cursor;
    guard !tok.exhausted && c >= 0 && c < tok.src.len else {
        return "";
    }
    return tok.src[c..];
}

checkfree fn token_peek(tok: const ByteTokenizer&) -> const u8[:], bool {
    guard !tok.exhausted else { return "", false; }
    if tok.cursor == tok.src.len {
        return "", tok.cursor > 0;
    }
    let rem = token_rest(tok);
    guard rem.len > 0 else { return "", false; }
    let rel_idx = index_of_byte(rem, tok.delim);
    if rel_idx >= 0 && rel_idx <= rem.len {
        return rem[..rel_idx], true;
    }
    return rem, true;
}

checkfree fn token_next(tok: ByteTokenizer&) -> const u8[:], bool {
    let part, ok = token_peek(tok);
    guard ok else {
        tok.exhausted = true;
        return "", false;
    }
    let rem = tok.src.len - tok.cursor;
    if part.len < rem {
        tok.cursor += part.len + 1;
    } else {
        tok.cursor = tok.src.len;
        tok.exhausted = true;
    }
    return part, true;
}

// ---- Integer parsing and formatting ----------------------------------------

const HEX_VAL_LUT: const i8[256] = [
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, -1, -1, -1, -1, -1, -1,
    -1, 10, 11, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 10, 11, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
];

checkfree inline fn hex_digit_to_val(b: u8) -> i32 {
    return HEX_VAL_LUT[b];
}

checkfree fn parse_dec_bounded(
    s:          const u8[:],
    max_digits: i64,
    max_div10:  u64,
    max_last:   u64,
) -> u64, bool {
    guard s.len > 0 else { return 0, false; }
    var num = 0 as u64;
    var digits: i64 = 0;
    for b in s {
        guard b >= '0' && b <= '9' else { return 0, false; }
        let d = (b - '0') as! u64;
        if digits == 0 && d == 0 { continue; }
        digits += 1;
        guard digits <= max_digits else { return 0, false; }
        if digits == max_digits && (num > max_div10 || (num == max_div10 && d > max_last)) {
            return 0, false;
        }
        num = num * 10 + d;
    }
    return num, true;
}

checkfree fn parse_u64_dec(s: const u8[:]) -> u64, bool {
    return parse_dec_bounded(s, 20, 1844674407370955161, 5);
}

checkfree fn parse_u32_dec(s: const u8[:]) -> u32, bool {
    let val, ok = parse_u64_dec(s);
    guard ok && val <= 4294967295 else { return 0, false; }
    return val as! u32, true;
}

const DIGITS_LUT: const u8[200] = [
    '0', '0', '0', '1', '0', '2', '0', '3', '0', '4', '0', '5', '0', '6', '0', '7', '0', '8', '0', '9',
    '1', '0', '1', '1', '1', '2', '1', '3', '1', '4', '1', '5', '1', '6', '1', '7', '1', '8', '1', '9',
    '2', '0', '2', '1', '2', '2', '2', '3', '2', '4', '2', '5', '2', '6', '2', '7', '2', '8', '2', '9',
    '3', '0', '3', '1', '3', '2', '3', '3', '3', '4', '3', '5', '3', '6', '3', '7', '3', '8', '3', '9',
    '4', '0', '4', '1', '4', '2', '4', '3', '4', '4', '4', '5', '4', '6', '4', '7', '4', '8', '4', '9',
    '5', '0', '5', '1', '5', '2', '5', '3', '5', '4', '5', '5', '5', '6', '5', '7', '5', '8', '5', '9',
    '6', '0', '6', '1', '6', '2', '6', '3', '6', '4', '6', '5', '6', '6', '6', '7', '6', '8', '6', '9',
    '7', '0', '7', '1', '7', '2', '7', '3', '7', '4', '7', '5', '7', '6', '7', '7', '7', '8', '7', '9',
    '8', '0', '8', '1', '8', '2', '8', '3', '8', '4', '8', '5', '8', '6', '8', '7', '8', '8', '8', '9',
    '9', '0', '9', '1', '9', '2', '9', '3', '9', '4', '9', '5', '9', '6', '9', '7', '9', '8', '9', '9',
];

const HEX_DIGITS_CASE: const u8[16][2] = [
    ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'],
    ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'],
];

checkfree inline fn write_digit_pair_back(digits: u8[24]&, pos: i64&, r: i64) -> bool {
    let p = pos - 2;
    let p1 = p + 1;
    let l0 = r * 2;
    let l1 = l0 + 1;
    guard p >= 0 && p < 23 && p1 > 0 && p1 < 24 && r >= 0 && r < 100 &&
          l0 >= 0 && l0 < 199 && l1 > 0 && l1 < 200 else {
        return false;
    }
    digits[p] = DIGITS_LUT[l0];
    digits[p1] = DIGITS_LUT[l1];
    pos = p;
    return true;
}

checkfree inline fn u64_dec_digits_back(val: u64, digits: u8[24]&) -> i64 {
    var pos: i64 = 24;
    var v = val;
    while v >= 100 && pos >= 2 {
        let q = v / 100;
        let r = (v - q * 100) as i64;
        v = q;
        guard write_digit_pair_back(digits, pos, r) else { break; }
    }
    if v < 10 {
        guard pos >= 1 && pos <= 24 else { return 24; }
        pos -= 1;
        digits[pos] = '0' + (v as u8);
        return pos;
    }
    guard write_digit_pair_back(digits, pos, v as i64) else { return 24; }
    return pos;
}

fn format_u64_dec<B>(val: u64, out: B&) {
    guard val > 0 else {
        let _ = try_push(out, '0' as u8);
        return;
    }
    var digits: u8[24] = [0; 24];
    let start = u64_dec_digits_back(val, digits);
    guard start >= 0 && start < 24 else { return; }
    let _ = try_append(out, digits[start..24]);
}

fn format_i64_dec<B>(val: i64, out: B&) {
    if val < 0 {
        let _ = try_push(out, '-' as u8);
        if val == I64_MIN {
            let _ = try_append(out, "9223372036854775808");
            return;
        }
        format_u64_dec((-val) as! u64, out);
        return;
    }
    format_u64_dec(val as! u64, out);
}

fn format_u32_dec<B>(val: u32, out: B&) {
    format_u64_dec(val as! u64, out);
}

fn format_u8_hex<B>(val: u8, out: B&, uppercase: bool = false) {
    let hex_chars = HEX_DIGITS_CASE[if uppercase { 1 } else { 0 }];
    let hi = ((val >> 4) & 0x0F) as! i64;
    let lo = (val & 0x0F) as! i64;
    guard hi >= 0 && hi < 16 && lo >= 0 && lo < 16 else { return; }
    let pair: u8[2] = [hex_chars[hi], hex_chars[lo]];
    let _ = try_append(out, pair[..]);
}

// ---- UTF-8 validation and scalar decoding (RFC 3629) -----------------------

checkfree fn is_pure_ascii(data: const u8[:]) -> bool {
    let n = data.len;
    guard n > 0 else { return true; }
    var i: i64 = 0;
    while i >= 0 && i + 16 <= n {
        let w1 = read_le_u64(data, i);
        let w2 = read_le_u64(data, i + 8);
        if ((w1 | w2) & 0x8080808080808080) != 0 {
            return false;
        }
        i += 16;
    }
    if i >= 0 && i + 8 <= n {
        if (read_le_u64(data, i) & 0x8080808080808080) != 0 {
            return false;
        }
        i += 8;
    }
    guard i >= 0 && i <= n else { return true; }
    for b in data[i..] {
        if b >= 0x80 {
            return false;
        }
    }
    return true;
}

checkfree inline fn skip_utf8_ascii_run(data: const u8[:], n: i64, start_i: i64) -> i64 {
    var i = start_i;
    while i >= 0 && i <= n - 16 {
        let w1 = read_le_u64(data, i);
        let w2 = read_le_u64(data, i + 8);
        if ((w1 | w2) & 0x8080808080808080) != 0 {
            break;
        }
        i += 16;
    }
    if i >= 0 && i <= n - 8 {
        if (read_le_u64(data, i) & 0x8080808080808080) == 0 {
            i += 8;
        }
    }
    return i;
}

checkfree inline fn is_utf8_cont(b: u8) -> bool {
    return (b & 0xC0) == 0x80;
}

checkfree inline fn validate_utf8_2(data: const u8[:], n: i64, i: i64, b0: u8) -> bool {
    guard i + 1 < n else { return false; }
    return b0 >= 0xC2 && is_utf8_cont(data[i + 1]);
}

checkfree inline fn validate_utf8_3(data: const u8[:], n: i64, i: i64, b0: u8) -> bool {
    guard i + 2 < n else { return false; }
    let b1 = data[i + 1];
    let b2 = data[i + 2];
    guard is_utf8_cont(b1) && is_utf8_cont(b2) else { return false; }
    if b0 == 0xE0 && b1 < 0xA0 { return false; }
    return !(b0 == 0xED && b1 >= 0xA0);
}

checkfree inline fn validate_utf8_4(data: const u8[:], n: i64, i: i64, b0: u8) -> bool {
    guard i + 3 < n && b0 <= 0xF4 else { return false; }
    let b1 = data[i + 1];
    let b2 = data[i + 2];
    let b3 = data[i + 3];
    guard is_utf8_cont(b1) && is_utf8_cont(b2) && is_utf8_cont(b3) else { return false; }
    if b0 == 0xF0 && b1 < 0x90 { return false; }
    return !(b0 == 0xF4 && b1 > 0x8F);
}

checkfree fn validate_utf8(data: const u8[:]) -> bool {
    let n = data.len;
    guard n > 0 else { return true; }

    var i: i64 = 0;
    while i >= 0 && i < n {
        i = skip_utf8_ascii_run(data, n, i);
        guard i >= 0 && i < n else { break; }

        let b0 = data[i];
        if b0 <= 0x7F {
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 {
            guard validate_utf8_2(data, n, i, b0) else { return false; }
            i += 2;
        } else if (b0 & 0xF0) == 0xE0 {
            guard validate_utf8_3(data, n, i, b0) else { return false; }
            i += 3;
        } else if (b0 & 0xF8) == 0xF0 {
            guard validate_utf8_4(data, n, i, b0) else { return false; }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

checkfree inline fn is_valid_utf8_second_byte(lead: i64, b: i64) -> bool {
    if lead == 0xE0 && b < 0xA0 { return false; }
    if lead == 0xED && b > 0x9F { return false; }
    if lead == 0xF0 && b < 0x90 { return false; }
    return !(lead == 0xF4 && b > 0x8F);
}

checkfree inline fn utf8_lead_width(lead: i64) -> i64 {
    if lead < 0xE0 { return 2; }
    if lead < 0xF0 { return 3; }
    return 4;
}

checkfree fn decode_utf8(s: const u8[:]) -> i64, i64, bool {
    guard s.len > 0 else { return 0xFFFD, 0, false; }
    let lead = s[0] as i64;
    if lead < 0x80 { return lead, 1, true; }
    if lead < 0xC2 || lead > 0xF4 { return 0xFFFD, 1, false; }
    let width = utf8_lead_width(lead);
    var cp = lead & (0x7F >> width);
    for i in 1..width {
        if i >= s.len { return 0xFFFD, i, false; }
        let b = s[i] as i64;
        if b < 0x80 || b > 0xBF { return 0xFFFD, i, false; }
        if i == 1 && !is_valid_utf8_second_byte(lead, b) {
            return 0xFFFD, 1, false;
        }
        cp = (cp << 6) | (b & 0x3F);
    }
    return cp, width, true;
}

// ---- Bounded and growable buffer operations --------------------------------

checkfree fn try_push<A, T>(arr: A&, item: T) -> bool {
    guard arr.len >= 0 && arr.len < arr.cap else { return false; }
    arr.push(item);
    return true;
}

fn try_push(arr: u8[>..]&, item: u8) -> bool {
    arr.push(item);
    return true;
}

checkfree fn try_append<A, S>(arr: A&, slice: S) -> bool {
    guard arr.len >= 0 && arr.len <= arr.cap && slice.len >= 0 && slice.len <= arr.cap - arr.len else {
        return false;
    }
    arr.append(slice);
    return true;
}

fn try_append(arr: u8[>..]&, slice: const u8[:]) -> bool {
    arr.append(slice);
    return true;
}

checkfree fn try_set<A, S>(arr: A&, slice: S) -> bool {
    guard slice.len >= 0 && slice.len <= arr.cap else { return false; }
    arr.clear();
    arr.append(slice);
    return true;
}

fn try_set(arr: u8[>..]&, slice: const u8[:]) -> bool {
    arr.clear();
    arr.append(slice);
    return true;
}

checkfree inline fn zeroize_bytes(buf: u8[:]) {
    for &b in buf {
        b = 0;
    }
}
