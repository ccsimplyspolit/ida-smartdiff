#include <smartdiff/core/fingerprint.hpp>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <format>
#include <fstream>
#include <numeric>

namespace smartdiff {

namespace {

constexpr std::uint64_t kPrime1 = 0x9E3779B185EBCA87ULL;
constexpr std::uint64_t kPrime2 = 0xC2B2AE3D27D4EB4FULL;
constexpr std::uint64_t kPrime3 = 0x165667B19E3779F9ULL;
constexpr std::uint64_t kPrime4 = 0x85EBCA77C2B2AE63ULL;

[[nodiscard]] constexpr std::uint64_t avalanche64(std::uint64_t x) noexcept {
    x ^= x >> 33;
    x *= kPrime2;
    x ^= x >> 29;
    x *= kPrime3;
    x ^= x >> 32;
    return x;
}

[[nodiscard]] std::uint64_t read_u64_le(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

[[nodiscard]] std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

[[nodiscard]] std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
    std::uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void set_sdr_bit(std::array<std::uint64_t, 32>& sdr, std::uint64_t hash_val) noexcept {
    const std::size_t bit1 = static_cast<std::size_t>(hash_val & 2047ULL);
    const std::size_t bit2 = static_cast<std::size_t>((hash_val >> 16) & 2047ULL);
    sdr[bit1 >> 6] |= (1ULL << (bit1 & 63U));
    sdr[bit2 >> 6] |= (1ULL << (bit2 & 63U));
}

[[nodiscard]] std::uint64_t hash_str64(std::string_view s) noexcept {
    std::uint64_t h = 0xCBF29CE484222325ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 0x100000001B3ULL;
    }
    return avalanche64(h);
}

std::string to_hex_lower(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        out[i * 2]     = kHex[(bytes[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    return out;
}

} // namespace

// ── Model helpers & fast binary snapshot codec ──────────────────────────────

std::string SchemaClass::render_c_struct() const {
    std::string out;
    out += std::format("// Source: {} (size: 0x{:X})\n", module_scope.empty() ? "SmartDiff" : module_scope, size_bytes);
    out += std::format("struct {} {{\n", class_name);
    std::uint32_t cursor = 0;
    auto sorted_fields = fields;
    std::ranges::sort(sorted_fields, {}, &SchemaField::byte_offset);
    int pad_idx = 0;
    for (const auto& f : sorted_fields) {
        if (f.byte_offset > cursor) {
            out += std::format("    uint8_t _pad_{}[0x{:X}]; // +0x{:X}\n",
                               pad_idx++, f.byte_offset - cursor, cursor);
            cursor = f.byte_offset;
        }
        const std::string tname = f.type_name.empty() ? "uint64_t" : f.type_name;
        out += std::format("    {} {}; // +0x{:X}\n", tname, f.name, f.byte_offset);
        const std::uint32_t fsz = f.byte_size > 0 ? f.byte_size : 4U;
        if (f.byte_offset + fsz > cursor) {
            cursor = f.byte_offset + fsz;
        }
    }
    if (size_bytes > cursor) {
        out += std::format("    uint8_t _tail_pad[0x{:X}];\n", size_bytes - cursor);
    }
    out += "};\n";
    return out;
}

const FunctionRecord* BinarySnapshot::find_by_id(std::uint32_t id) const noexcept {
    for (const auto& fn : functions) {
        if (fn.id == id) return &fn;
    }
    return nullptr;
}

const FunctionRecord* BinarySnapshot::find_by_rva(std::uint64_t rva) const noexcept {
    for (const auto& fn : functions) {
        if (fn.rva == rva) return &fn;
    }
    return nullptr;
}

bool is_meaningful_function_name(std::string_view name) noexcept {
    if (name.empty() || name == "?") return false;
    static constexpr std::array<std::string_view, 10> kDummyPrefixes = {
        "sub_", "nullsub_", "j_sub_", "def_", "loc_", "locret_", "unk_", "unknown_libname_", "SEH_", " __imp_"
    };
    for (auto p : kDummyPrefixes) {
        if (name.starts_with(p)) return false;
    }
    return true;
}

namespace {

struct BinWriter {
    std::vector<std::uint8_t> buf;

    template <typename T>
    void pod(const T& v) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
        buf.insert(buf.end(), p, p + sizeof(T));
    }

    void str(std::string_view s) {
        const auto len = static_cast<std::uint32_t>(s.size());
        pod(len);
        buf.insert(buf.end(), reinterpret_cast<const std::uint8_t*>(s.data()),
                   reinterpret_cast<const std::uint8_t*>(s.data()) + len);
    }

    void str_vec(const std::vector<std::string>& v) {
        pod(static_cast<std::uint32_t>(v.size()));
        for (const auto& s : v) str(s);
    }
};

struct BinReader {
    std::span<const std::uint8_t> data;
    std::size_t pos{0};

    template <typename T>
    bool pod(T& out) {
        if (pos + sizeof(T) > data.size()) return false;
        std::memcpy(&out, data.data() + pos, sizeof(T));
        pos += sizeof(T);
        return true;
    }

    bool str(std::string& out) {
        std::uint32_t len = 0;
        if (!pod(len) || pos + len > data.size()) return false;
        out.assign(reinterpret_cast<const char*>(data.data() + pos), len);
        pos += len;
        return true;
    }

    bool str_vec(std::vector<std::string>& out) {
        std::uint32_t n = 0;
        if (!pod(n) || n > 10'000'000U) return false;
        out.resize(n);
        for (std::uint32_t i = 0; i < n; ++i) {
            if (!str(out[i])) return false;
        }
        return true;
    }
};

} // namespace

std::vector<std::uint8_t> serialize_snapshot(const BinarySnapshot& snap) {
    BinWriter w;
    w.buf.reserve(4096 + snap.functions.size() * 384);
    const std::uint32_t magic = 0x53444631U; // 'SDF1'
    const std::uint32_t out_ver = std::max(snap.schema_version, 2U);
    w.pod(magic);
    w.pod(out_ver);
    w.str(snap.module_name);
    w.str(snap.input_path);
    w.str(snap.arch_name);
    w.pod(snap.bitness);
    w.pod(snap.pe_digest.valid);
    w.pod(snap.pe_digest.is_pe);
    w.pod(snap.pe_digest.is_64bit);
    w.pod(snap.pe_digest.pe_timestamp);
    w.pod(snap.pe_digest.size_of_image);
    w.pod(snap.pe_digest.image_base);
    w.pod(snap.pe_digest.file_size);
    w.str(snap.pe_digest.md5_hex);
    w.str(snap.pe_digest.sha256_hex);
    w.str(snap.created_iso8601);

    // Types
    w.pod(static_cast<std::uint32_t>(snap.types.size()));
    for (const auto& t : snap.types) {
        w.pod(t.ordinal);
        w.str(t.name);
        w.str(t.c_declaration);
        w.str_vec(t.dependencies);
    }

    // Schemas
    w.pod(static_cast<std::uint32_t>(snap.schemas.size()));
    for (const auto& sc : snap.schemas) {
        w.pod(sc.kind);
        w.str(sc.module_scope);
        w.str(sc.class_name);
        w.str_vec(sc.base_classes);
        w.pod(sc.vtable_rva);
        w.pod(sc.size_bytes);
        w.pod(static_cast<std::uint32_t>(sc.vtable_method_rvas.size()));
        for (auto rva : sc.vtable_method_rvas) w.pod(rva);
        w.pod(static_cast<std::uint32_t>(sc.fields.size()));
        for (const auto& f : sc.fields) {
            w.str(f.name);
            w.str(f.type_name);
            w.pod(f.byte_offset);
            w.pod(f.byte_size);
        }
    }

    // Globals & Bookmarks
    w.pod(static_cast<std::uint32_t>(snap.globals.size()));
    for (const auto& g : snap.globals) {
        w.pod(g.rva);
        w.str(g.name);
        w.str(g.type_decl);
        w.str(g.comment);
        w.pod(g.is_vtable);
    }
    w.pod(static_cast<std::uint32_t>(snap.bookmarks.size()));
    for (const auto& b : snap.bookmarks) {
        w.pod(b.rva);
        w.str(b.description);
    }

    // Functions
    w.pod(static_cast<std::uint32_t>(snap.functions.size()));
    for (const auto& fn : snap.functions) {
        w.pod(fn.id);
        w.pod(fn.rva);
        w.pod(fn.size_bytes);
        w.pod(fn.insn_count);
        w.pod(fn.bb_count);
        w.pod(fn.edge_count);
        w.pod(fn.is_user_named);
        w.pod(fn.is_exported);
        w.pod(fn.is_library_or_thunk);
        w.pod(fn.reloc_masked_hash);
        w.pod(fn.shape_hash);
        w.pod(fn.cfg_wl2_hash);
        w.pod(fn.normalized_body_hash);
        w.pod(fn.md_index);
        w.pod(fn.sdr_bits);

        const bool has_vt = fn.vtable_anchor.has_value();
        w.pod(has_vt);
        if (has_vt) {
            w.str(fn.vtable_anchor->class_name);
            w.pod(fn.vtable_anchor->vtable_index);
            w.pod(fn.vtable_anchor->slot_index);
        }

        w.str_vec(fn.string_refs);
        w.str_vec(fn.import_calls);
        w.str_vec(fn.idiom_tags);

        w.pod(static_cast<std::uint32_t>(fn.rare_constants.size()));
        for (auto c : fn.rare_constants) w.pod(c);

        w.pod(static_cast<std::uint32_t>(fn.field_accesses.size()));
        for (const auto& fa : fn.field_accesses) {
            w.pod(fa.byte_offset);
            w.pod(fa.access_size);
            w.pod(fa.is_write);
            w.pod(fa.is_vcall);
        }

        w.pod(static_cast<std::uint32_t>(fn.callees.size()));
        for (const auto& ce : fn.callees) {
            w.pod(ce.call_func_offset);
            w.pod(ce.callee_id);
        }

        w.str(fn.name);
        w.str(fn.demangled_name);
        w.str(fn.prototype_decl);
        w.str(fn.comment_regular);
        w.str(fn.comment_repeatable);
        w.str(fn.ptn_summary);
        w.str(fn.pseudocode_text);

        w.pod(static_cast<std::uint32_t>(fn.line_comments.size()));
        for (const auto& lc : fn.line_comments) {
            w.pod(lc.func_offset);
            w.pod(lc.repeatable);
            w.str(lc.text);
        }

        w.pod(static_cast<std::uint32_t>(fn.lvars.size()));
        for (const auto& lv : fn.lvars) {
            w.pod(lv.kind);
            w.pod(lv.reg_id);
            w.pod(lv.stack_offset);
            w.pod(lv.def_func_offset);
            w.str(lv.name);
            w.str(lv.type_decl);
        }
    }

    return w.buf;
}

bool deserialize_snapshot(std::span<const std::uint8_t> data, BinarySnapshot* out) {
    if (!out) return false;
    BinReader r{data, 0};
    std::uint32_t magic = 0;
    if (!r.pod(magic) || magic != 0x53444631U) return false;

    BinarySnapshot snap;
    if (!r.pod(snap.schema_version) ||
        !r.str(snap.module_name) ||
        !r.str(snap.input_path) ||
        !r.str(snap.arch_name) ||
        !r.pod(snap.bitness) ||
        !r.pod(snap.pe_digest.valid) ||
        !r.pod(snap.pe_digest.is_pe) ||
        !r.pod(snap.pe_digest.is_64bit) ||
        !r.pod(snap.pe_digest.pe_timestamp) ||
        !r.pod(snap.pe_digest.size_of_image) ||
        !r.pod(snap.pe_digest.image_base) ||
        !r.pod(snap.pe_digest.file_size) ||
        !r.str(snap.pe_digest.md5_hex) ||
        !r.str(snap.pe_digest.sha256_hex) ||
        !r.str(snap.created_iso8601)) {
        return false;
    }

    std::uint32_t n_types = 0;
    if (!r.pod(n_types) || n_types > 2'000'000U) return false;
    snap.types.resize(n_types);
    for (auto& t : snap.types) {
        if (!r.pod(t.ordinal) || !r.str(t.name) || !r.str(t.c_declaration) || !r.str_vec(t.dependencies))
            return false;
    }

    std::uint32_t n_schemas = 0;
    if (!r.pod(n_schemas) || n_schemas > 2'000'000U) return false;
    snap.schemas.resize(n_schemas);
    for (auto& sc : snap.schemas) {
        std::uint32_t n_vt = 0, n_f = 0;
        if (!r.pod(sc.kind) || !r.str(sc.module_scope) || !r.str(sc.class_name) ||
            !r.str_vec(sc.base_classes) || !r.pod(sc.vtable_rva) || !r.pod(sc.size_bytes) ||
            !r.pod(n_vt) || n_vt > 500'000U) return false;
        sc.vtable_method_rvas.resize(n_vt);
        for (auto& v : sc.vtable_method_rvas) if (!r.pod(v)) return false;
        if (!r.pod(n_f) || n_f > 500'000U) return false;
        sc.fields.resize(n_f);
        for (auto& f : sc.fields) {
            if (!r.str(f.name) || !r.str(f.type_name) || !r.pod(f.byte_offset) || !r.pod(f.byte_size))
                return false;
        }
    }

    std::uint32_t n_glob = 0;
    if (!r.pod(n_glob) || n_glob > 5'000'000U) return false;
    snap.globals.resize(n_glob);
    for (auto& g : snap.globals) {
        if (!r.pod(g.rva) || !r.str(g.name) || !r.str(g.type_decl) || !r.str(g.comment) || !r.pod(g.is_vtable))
            return false;
    }

    std::uint32_t n_bm = 0;
    if (!r.pod(n_bm) || n_bm > 100'000U) return false;
    snap.bookmarks.resize(n_bm);
    for (auto& b : snap.bookmarks) {
        if (!r.pod(b.rva) || !r.str(b.description)) return false;
    }

    std::uint32_t n_fn = 0;
    if (!r.pod(n_fn) || n_fn > 5'000'000U) return false;
    snap.functions.resize(n_fn);
    for (auto& fn : snap.functions) {
        bool has_vt = false;
        if (!r.pod(fn.id) || !r.pod(fn.rva) || !r.pod(fn.size_bytes) ||
            !r.pod(fn.insn_count) || !r.pod(fn.bb_count) || !r.pod(fn.edge_count) ||
            !r.pod(fn.is_user_named) || !r.pod(fn.is_exported) || !r.pod(fn.is_library_or_thunk) ||
            !r.pod(fn.reloc_masked_hash) || !r.pod(fn.shape_hash) || !r.pod(fn.cfg_wl2_hash)) {
            return false;
        }
        if (snap.schema_version >= 2) {
            if (!r.pod(fn.normalized_body_hash)) return false;
        }
        if (!r.pod(fn.md_index) || !r.pod(fn.sdr_bits) || !r.pod(has_vt)) {
            return false;
        }
        if (has_vt) {
            VtableSlotAnchor vt;
            if (!r.str(vt.class_name) || !r.pod(vt.vtable_index) || !r.pod(vt.slot_index)) return false;
            fn.vtable_anchor = std::move(vt);
        }
        if (!r.str_vec(fn.string_refs) || !r.str_vec(fn.import_calls) || !r.str_vec(fn.idiom_tags))
            return false;

        std::uint32_t n_rc = 0, n_fa = 0, n_ce = 0, n_lc = 0, n_lv = 0;
        if (!r.pod(n_rc) || n_rc > 1'000'000U) return false;
        fn.rare_constants.resize(n_rc);
        for (auto& c : fn.rare_constants) if (!r.pod(c)) return false;

        if (!r.pod(n_fa) || n_fa > 1'000'000U) return false;
        fn.field_accesses.resize(n_fa);
        for (auto& fa : fn.field_accesses) {
            if (!r.pod(fa.byte_offset) || !r.pod(fa.access_size) || !r.pod(fa.is_write) || !r.pod(fa.is_vcall))
                return false;
        }

        if (!r.pod(n_ce) || n_ce > 1'000'000U) return false;
        fn.callees.resize(n_ce);
        for (auto& ce : fn.callees) {
            if (!r.pod(ce.call_func_offset) || !r.pod(ce.callee_id)) return false;
        }

        if (!r.str(fn.name) || !r.str(fn.demangled_name) || !r.str(fn.prototype_decl) ||
            !r.str(fn.comment_regular) || !r.str(fn.comment_repeatable) ||
            !r.str(fn.ptn_summary) || !r.str(fn.pseudocode_text)) {
            return false;
        }

        if (!r.pod(n_lc) || n_lc > 500'000U) return false;
        fn.line_comments.resize(n_lc);
        for (auto& lc : fn.line_comments) {
            if (!r.pod(lc.func_offset) || !r.pod(lc.repeatable) || !r.str(lc.text)) return false;
        }

        if (!r.pod(n_lv) || n_lv > 100'000U) return false;
        fn.lvars.resize(n_lv);
        for (auto& lv : fn.lvars) {
            if (!r.pod(lv.kind) || !r.pod(lv.reg_id) || !r.pod(lv.stack_offset) ||
                !r.pod(lv.def_func_offset) || !r.str(lv.name) || !r.str(lv.type_decl)) {
                return false;
            }
        }
    }

    *out = std::move(snap);
    return true;
}

// ── MD5 & SHA-256 & PE Header Digest ────────────────────────────────────────

std::string compute_md5_hex(std::span<const std::uint8_t> data) {
    static constexpr std::array<std::uint32_t, 64> kS = {
        7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
        5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
        4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
        6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
    };
    static constexpr std::array<std::uint32_t, 64> kK = {
        0xd76aa478U,0xe8c7b756U,0x242070dbU,0xc1bdceeeU,0xf57c0fafU,0x4787c62aU,0xa8304613U,0xfd469501U,
        0x698098d8U,0x8b44f7afU,0xffff5bb1U,0x895cd7beU,0x6b901122U,0xfd987193U,0xa679438eU,0x49b40821U,
        0xf61e2562U,0xc040b340U,0x265e5a51U,0xe9b6c7aaU,0xd62f105dU,0x02441453U,0xd8a1e681U,0xe7d3fbc8U,
        0x21e1cde6U,0xc33707d6U,0xf4d50d87U,0x455a14edU,0xa9e3e905U,0xfcefa3f8U,0x676f02d9U,0x8d2a4c8aU,
        0xfffa3942U,0x8771f681U,0x6d9d6122U,0xfde5380cU,0xa4beea44U,0x4bdecfa9U,0xf6bb4b60U,0xbebfbc70U,
        0x289b7ec6U,0xeaa127faU,0xd4ef3085U,0x04881d05U,0xd9d4d039U,0xe6db99e5U,0x1fa27cf8U,0xc4ac5665U,
        0xf4292244U,0x432aff97U,0xab9423a7U,0xfc93a039U,0x655b59c3U,0x8f0ccc92U,0xffeff47dU,0x85845dd1U,
        0x6fa87e4fU,0xfe2ce6e0U,0xa3014314U,0x4e0811a1U,0xf7537e82U,0xbd3af235U,0x2ad7d2bbU,0xeb86d391U
    };

    std::uint32_t a0 = 0x67452301U;
    std::uint32_t b0 = 0xefcdab89U;
    std::uint32_t c0 = 0x98badcfeU;
    std::uint32_t d0 = 0x10325476U;

    const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8ULL;
    std::size_t padded_len = data.size() + 1;
    while ((padded_len % 64) != 56) ++padded_len;
    padded_len += 8;

    auto process_block = [&](const std::uint8_t* blk) noexcept {
        std::uint32_t M[16];
        for (int i = 0; i < 16; ++i) M[i] = read_u32_le(blk + i * 4);
        std::uint32_t A = a0, B = b0, C = c0, D = d0;
        for (std::uint32_t i = 0; i < 64; ++i) {
            std::uint32_t F = 0, g = 0;
            if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
            else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | (~D)); g = (7 * i) % 16; }
            F = F + A + kK[i] + M[g];
            A = D; D = C; C = B;
            B = B + std::rotl(F, static_cast<int>(kS[i]));
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    };

    const std::size_t full_blocks = data.size() / 64;
    for (std::size_t b = 0; b < full_blocks; ++b) {
        process_block(data.data() + b * 64);
    }

    std::array<std::uint8_t, 128> tail{};
    const std::size_t rem = data.size() - full_blocks * 64;
    if (rem > 0) std::memcpy(tail.data(), data.data() + full_blocks * 64, rem);
    tail[rem] = 0x80U;
    const std::size_t tail_blocks = (rem >= 56) ? 2 : 1;
    std::memcpy(tail.data() + tail_blocks * 64 - 8, &bit_len, 8);
    for (std::size_t b = 0; b < tail_blocks; ++b) {
        process_block(tail.data() + b * 64);
    }

    std::array<std::uint8_t, 16> out{};
    std::memcpy(out.data() + 0,  &a0, 4);
    std::memcpy(out.data() + 4,  &b0, 4);
    std::memcpy(out.data() + 8,  &c0, 4);
    std::memcpy(out.data() + 12, &d0, 4);
    return to_hex_lower(out);
}

std::string compute_sha256_hex(std::span<const std::uint8_t> data) {
    static constexpr std::array<std::uint32_t, 64> kK = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };

    std::array<std::uint32_t, 8> H = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    auto process_block = [&](const std::uint8_t* blk) noexcept {
        std::uint32_t W[64];
        for (int i = 0; i < 16; ++i) {
            W[i] = (static_cast<std::uint32_t>(blk[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(blk[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(blk[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = std::rotr(W[i - 15], 7) ^ std::rotr(W[i - 15], 18) ^ (W[i - 15] >> 3);
            const std::uint32_t s1 = std::rotr(W[i - 2], 17) ^ std::rotr(W[i - 2], 19) ^ (W[i - 2] >> 10);
            W[i] = W[i - 16] + s0 + W[i - 7] + s1;
        }
        auto [a, b, c, d, e, f, g, h] = H;
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + kK[i] + W[i];
            const std::uint32_t S0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    };

    const std::size_t full_blocks = data.size() / 64;
    for (std::size_t b = 0; b < full_blocks; ++b) {
        process_block(data.data() + b * 64);
    }

    std::array<std::uint8_t, 128> tail{};
    const std::size_t rem = data.size() - full_blocks * 64;
    if (rem > 0) std::memcpy(tail.data(), data.data() + full_blocks * 64, rem);
    tail[rem] = 0x80U;
    const std::size_t tail_blocks = (rem >= 56) ? 2 : 1;
    const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8ULL;
    const std::size_t len_off = tail_blocks * 64 - 8;
    for (int i = 0; i < 8; ++i) {
        tail[len_off + i] = static_cast<std::uint8_t>((bit_len >> ((7 - i) * 8)) & 0xFFU);
    }
    for (std::size_t b = 0; b < tail_blocks; ++b) {
        process_block(tail.data() + b * 64);
    }

    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<std::uint8_t>((H[i] >> 24) & 0xFFU);
        out[i * 4 + 1] = static_cast<std::uint8_t>((H[i] >> 16) & 0xFFU);
        out[i * 4 + 2] = static_cast<std::uint8_t>((H[i] >> 8) & 0xFFU);
        out[i * 4 + 3] = static_cast<std::uint8_t>(H[i] & 0xFFU);
    }
    return to_hex_lower(out);
}

PeHeaderDigest parse_pe_buffer_digest(std::span<const std::uint8_t> file_bytes) {
    PeHeaderDigest d{};
    d.valid = !file_bytes.empty();
    d.file_size = file_bytes.size();
    if (file_bytes.empty()) return d;

    d.md5_hex = compute_md5_hex(file_bytes);
    d.sha256_hex = compute_sha256_hex(file_bytes);

    if (file_bytes.size() >= 0x40 && file_bytes[0] == 'M' && file_bytes[1] == 'Z') {
        const std::uint32_t e_lfanew = read_u32_le(file_bytes.data() + 0x3C);
        if (static_cast<std::size_t>(e_lfanew) + 0x58 <= file_bytes.size()) {
            const std::uint8_t* nt = file_bytes.data() + e_lfanew;
            if (nt[0] == 'P' && nt[1] == 'E' && nt[2] == 0 && nt[3] == 0) {
                d.is_pe = true;
                d.pe_timestamp = read_u32_le(nt + 8);
                const std::uint16_t opt_magic = read_u16_le(nt + 24);
                if (opt_magic == 0x20BU && static_cast<std::size_t>(e_lfanew) + 0x58 <= file_bytes.size()) {
                    d.is_64bit = true;
                    d.image_base = read_u64_le(nt + 24 + 24);
                    d.size_of_image = read_u32_le(nt + 24 + 56);
                } else if (opt_magic == 0x10BU) {
                    d.is_64bit = false;
                    d.image_base = read_u32_le(nt + 24 + 28);
                    d.size_of_image = read_u32_le(nt + 24 + 56);
                }
            }
        }
    }
    return d;
}

PeHeaderDigest compute_file_pe_digest(std::string_view file_path) {
    std::ifstream ifs{std::string(file_path), std::ios::binary | std::ios::ate};
    if (!ifs) return {};
    const auto sz = ifs.tellg();
    if (sz <= 0) return {};
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    ifs.seekg(0);
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return {};
    return parse_pe_buffer_digest(buf);
}

// ── 128-bit & Relocation-Masked Hashing ─────────────────────────────────────

std::array<std::uint64_t, 2> hash128_bytes(std::span<const std::uint8_t> data,
                                           std::uint64_t seed) noexcept {
    std::uint64_t h1 = seed ^ kPrime1 ^ static_cast<std::uint64_t>(data.size());
    std::uint64_t h2 = (seed * kPrime2) ^ kPrime4 ^ (static_cast<std::uint64_t>(data.size()) << 1);

    std::size_t i = 0;
    while (i + 16 <= data.size()) {
        const std::uint64_t v1 = read_u64_le(data.data() + i);
        const std::uint64_t v2 = read_u64_le(data.data() + i + 8);
        h1 = std::rotl(h1 + v1 * kPrime2, 31) * kPrime1;
        h2 = std::rotl(h2 + v2 * kPrime3, 27) * kPrime4;
        h1 ^= h2 >> 29;
        h2 ^= h1 >> 31;
        i += 16;
    }
    while (i < data.size()) {
        h1 = (h1 ^ data[i]) * kPrime2;
        h2 = (h2 + data[i] * kPrime3) ^ std::rotl(h1, 13);
        ++i;
    }
    return {avalanche64(h1 ^ data.size()), avalanche64(h2 ^ (data.size() * kPrime1))};
}

std::vector<std::uint8_t> build_x64_reloc_mask(
    std::span<const std::uint8_t> code,
    std::uint64_t image_base,
    std::uint64_t image_size) {
    std::vector<std::uint8_t> mask(code.size(), 0xFFU);
    std::size_t i = 0;
    while (i < code.size()) {
        // Skip optional REX prefix (0x40..0x4F) or operand size prefix (0x66) when spotting patterns
        std::size_t p = i;
        bool rex_w = false;
        while (p < code.size() && (code[p] == 0x66U || code[p] == 0xF2U || code[p] == 0xF3U ||
                                   (code[p] >= 0x40U && code[p] <= 0x4FU))) {
            if (code[p] >= 0x48U && code[p] <= 0x4FU) rex_w = true;
            ++p;
        }
        if (p >= code.size()) break;

        const std::uint8_t op = code[p];
        // Near CALL (E8 rel32) or JMP (E9 rel32)
        if ((op == 0xE8U || op == 0xE9U) && p == i && p + 5 <= code.size()) {
            std::fill_n(mask.begin() + static_cast<std::ptrdiff_t>(p + 1), 4, std::uint8_t{0});
            i = p + 5;
            continue;
        }
        // Conditional near Jcc (0F 80..8F rel32)
        if (op == 0x0FU && p + 6 <= code.size() && (code[p + 1] >= 0x80U && code[p + 1] <= 0x8FU)) {
            std::fill_n(mask.begin() + static_cast<std::ptrdiff_t>(p + 2), 4, std::uint8_t{0});
            i = p + 6;
            continue;
        }
        // Common RIP-relative instructions: LEA / MOV / CMP / CALL [rip+disp32] / JMP [rip+disp32]
        // ModRM byte with mod == 00 (bits 7..6 == 0) and rm == 101 (bits 2..0 == 5) => [rip + disp32]
        const bool common_modrm_op =
            (op == 0x8BU || op == 0x89U || op == 0x8DU || op == 0x8AU || op == 0x88U ||
             op == 0x3BU || op == 0x39U || op == 0xFFU || op == 0x03U || op == 0x2BU ||
             op == 0xC7U || op == 0xC6U);
        if (common_modrm_op && p + 6 <= code.size()) {
            const std::uint8_t modrm = code[p + 1];
            if ((modrm & 0xC7U) == 0x05U) {
                std::fill_n(mask.begin() + static_cast<std::ptrdiff_t>(p + 2), 4, std::uint8_t{0});
                std::size_t next = p + 6;
                if (op == 0xC6U && next + 1 <= code.size()) next += 1;
                if (op == 0xC7U && next + 4 <= code.size()) next += 4;
                i = next;
                continue;
            }
        }
        // MOV reg64, imm64 where imm64 points inside [image_base, image_base + image_size)
        if (rex_w && (op >= 0xB8U && op <= 0xBFU) && p + 9 <= code.size() &&
            image_base != 0 && image_size != 0) {
            const std::uint64_t imm64 = read_u64_le(code.data() + p + 1);
            if (imm64 >= image_base && imm64 < image_base + image_size) {
                std::fill_n(mask.begin() + static_cast<std::ptrdiff_t>(p + 1), 8, std::uint8_t{0});
                i = p + 9;
                continue;
            }
        }
        ++i;
    }
    return mask;
}

std::array<std::uint64_t, 2> compute_reloc_masked_hash(
    std::span<const std::uint8_t> raw_bytes,
    std::span<const std::uint8_t> keep_mask) {
    std::vector<std::uint8_t> combined(raw_bytes.size() * 2);
    for (std::size_t i = 0; i < raw_bytes.size(); ++i) {
        const std::uint8_t m = i < keep_mask.size() ? keep_mask[i] : 0xFFU;
        combined[i] = raw_bytes[i] & m;
        combined[raw_bytes.size() + i] = m;
    }
    return hash128_bytes(combined, 0x534D415254444946ULL);
}

// ── Shape Hash, WL-2 CFG Hash, MD-Index & 2048-bit SDR ──────────────────────

std::uint64_t compute_insn_shape_hash(std::span<const InsnToken> tokens) noexcept {
    std::uint64_t h = 0xCBF29CE484222325ULL;
    for (const auto& t : tokens) {
        auto mix_byte = [&h](std::uint8_t b) noexcept {
            h ^= b;
            h *= 0x100000001B3ULL;
        };
        mix_byte(static_cast<std::uint8_t>(t.opcode_cat & 0xFFU));
        mix_byte(static_cast<std::uint8_t>((t.opcode_cat >> 8) & 0xFFU));
        mix_byte(static_cast<std::uint8_t>(t.mnemonic_id & 0xFFU));
        mix_byte(static_cast<std::uint8_t>((t.mnemonic_id >> 8) & 0xFFU));
        mix_byte(t.op0_kind);
        mix_byte(t.op1_kind);
        mix_byte(t.op2_kind);
    }
    return h;
}

std::uint64_t compute_normalized_mutation_hash(std::span<const InsnToken> tokens) noexcept {
    if (tokens.empty()) return 0;

    // Strip zero-operand flag/nop noise and cancel consecutive self-inverse single-operand pairs
    // (e.g. `not r; not r`, `neg r; neg r`), while ignoring encoding width churn (REX/reg rename).
    struct NormTok {
        std::uint16_t opcode_cat;
        std::uint16_t mnemonic_id;
        std::uint8_t  op0_kind;
        std::uint8_t  op1_kind;
        std::uint8_t  op2_kind;
        bool operator==(const NormTok&) const noexcept = default;
    };

    std::vector<NormTok> stack;
    stack.reserve(tokens.size());
    for (const auto& t : tokens) {
        // Pure zero-operand non-control noise (clc/stc/cmc/nop/wait) typically has all ops == 0
        if (t.op0_kind == 0 && t.op1_kind == 0 && t.op2_kind == 0) {
            continue;
        }
        NormTok nt{t.opcode_cat, t.mnemonic_id, t.op0_kind, t.op1_kind, t.op2_kind};
        // Collapse consecutive identical unary register/mem ops (`not x; not x` / `neg x; neg x`)
        if (!stack.empty() && stack.back() == nt && nt.op1_kind == 0 && nt.op2_kind == 0) {
            stack.pop_back();
            continue;
        }
        stack.push_back(nt);
    }

    if (stack.empty()) return 0;

    std::uint64_t h = 0xCBF29CE484222325ULL;
    auto mix_u64 = [&](std::uint64_t v) noexcept {
        h ^= v;
        h *= 0x100000001B3ULL;
    };
    for (const auto& nt : stack) {
        const std::uint64_t packed =
            (static_cast<std::uint64_t>(nt.opcode_cat) << 40) |
            (static_cast<std::uint64_t>(nt.mnemonic_id) << 24) |
            (static_cast<std::uint64_t>(nt.op0_kind) << 16) |
            (static_cast<std::uint64_t>(nt.op1_kind) << 8) |
            static_cast<std::uint64_t>(nt.op2_kind);
        mix_u64(packed);
    }
    return avalanche64(h ^ static_cast<std::uint64_t>(stack.size()));
}

std::uint64_t compute_cfg_wl2_hash(
    std::span<const BasicBlockSummary> blocks,
    std::span<const std::pair<std::uint32_t, std::uint32_t>> edges) {
    if (blocks.empty()) return 0;
    const std::size_t n = blocks.size();
    std::vector<std::vector<std::uint32_t>> preds(n), succs(n);
    for (const auto& [u, v] : edges) {
        if (u < n && v < n) {
            succs[u].push_back(v);
            preds[v].push_back(u);
        }
    }

    std::vector<std::uint64_t> colors(n);
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint64_t insn_bucket = std::min<std::uint64_t>(blocks[i].insn_count / 2U, 64ULL);
        std::uint64_t c = kPrime1;
        c = avalanche64(c ^ preds[i].size());
        c = avalanche64(c ^ (succs[i].size() * kPrime2));
        c = avalanche64(c ^ (insn_bucket * kPrime3));
        c = avalanche64(c ^ blocks[i].terminator_kind);
        colors[i] = c;
    }

    // Two Weisfeiler-Lehman refinement rounds
    for (int round = 0; round < 2; ++round) {
        std::vector<std::uint64_t> next_colors(n);
        for (std::size_t i = 0; i < n; ++i) {
            std::vector<std::uint64_t> p_cols, s_cols;
            p_cols.reserve(preds[i].size());
            s_cols.reserve(succs[i].size());
            for (auto p : preds[i]) p_cols.push_back(colors[p]);
            for (auto s : succs[i]) s_cols.push_back(colors[s]);
            std::ranges::sort(p_cols);
            std::ranges::sort(s_cols);

            std::uint64_t h = avalanche64(colors[i] ^ (static_cast<std::uint64_t>(round + 1) * kPrime4));
            for (auto pc : p_cols) h = avalanche64(h ^ (pc * kPrime1));
            for (auto sc : s_cols) h = avalanche64(h ^ (sc * kPrime2));
            next_colors[i] = h;
        }
        colors = std::move(next_colors);
    }

    std::ranges::sort(colors);
    std::uint64_t graph_hash = avalanche64(n * kPrime1 ^ edges.size() * kPrime2);
    for (auto c : colors) {
        graph_hash = avalanche64(graph_hash + c * kPrime3);
    }
    return graph_hash;
}

double compute_md_index(
    std::span<const BasicBlockSummary> blocks,
    std::span<const std::pair<std::uint32_t, std::uint32_t>> edges) noexcept {
    if (blocks.empty()) return 0.0;
    if (edges.empty()) return static_cast<double>(blocks.size()) * 0.1;

    const std::size_t n = blocks.size();
    std::vector<std::uint32_t> in_deg(n, 0), out_deg(n, 0);
    for (const auto& [u, v] : edges) {
        if (u < n && v < n) {
            ++out_deg[u];
            ++in_deg[v];
        }
    }

    // Compute topological depth via bounded relaxation
    std::vector<std::uint32_t> depth(n, 0);
    for (std::size_t iter = 0; iter < std::min<std::size_t>(n, 32); ++iter) {
        bool changed = false;
        for (const auto& [u, v] : edges) {
            if (u < v && u < n && v < n && depth[v] < depth[u] + 1) {
                depth[v] = depth[u] + 1;
                changed = true;
            }
        }
        if (!changed) break;
    }

    double sum = 0.0;
    for (const auto& [u, v] : edges) {
        if (u >= n || v >= n) continue;
        const double w =
            std::sqrt(2.0) * static_cast<double>(depth[u] + 1) +
            std::sqrt(3.0) * static_cast<double>(in_deg[u]) +
            std::sqrt(5.0) * static_cast<double>(out_deg[u]) +
            std::sqrt(7.0) * static_cast<double>(in_deg[v]) +
            std::sqrt(11.0) * static_cast<double>(out_deg[v]);
        if (w > 0.0) {
            sum += 1.0 / std::sqrt(w);
        }
    }
    return sum;
}

std::array<std::uint64_t, 32> compute_function_sdr(
    std::span<const InsnToken> tokens,
    std::span<const FieldAccessSig> field_accesses,
    std::span<const std::uint64_t> rare_constants,
    std::span<const std::string> import_calls,
    std::span<const std::string> string_refs) {
    std::array<std::uint64_t, 32> sdr{};

    // Encode instruction 2-grams (captures sequence texture, inspired by 19h/bond)
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        const std::uint64_t u =
            (static_cast<std::uint64_t>(tokens[i].opcode_cat) << 32) |
            (static_cast<std::uint64_t>(tokens[i].mnemonic_id) << 16) |
            (static_cast<std::uint64_t>(tokens[i].op0_kind) << 8) |
            static_cast<std::uint64_t>(tokens[i].op1_kind);
        set_sdr_bit(sdr, avalanche64(u ^ kPrime1));
        if (i + 1 < tokens.size()) {
            const std::uint64_t v =
                (static_cast<std::uint64_t>(tokens[i + 1].mnemonic_id) << 16) |
                (static_cast<std::uint64_t>(tokens[i + 1].op0_kind) << 8) |
                static_cast<std::uint64_t>(tokens[i + 1].op1_kind);
            set_sdr_bit(sdr, avalanche64((u * kPrime2) ^ (v * kPrime3)));
        }
    }

    for (std::size_t i = 0; i < field_accesses.size(); ++i) {
        const auto& fa = field_accesses[i];
        const std::uint64_t role_sig =
            (static_cast<std::uint64_t>(fa.access_size) << 4) |
            (fa.is_write ? 2ULL : 0ULL) |
            (fa.is_vcall ? 1ULL : 0ULL);
        set_sdr_bit(sdr, avalanche64(((static_cast<std::uint64_t>(fa.byte_offset) << 8) | role_sig) ^ kPrime4));

        // Relative consecutive field delta: stays 100% invariant when a base struct inserts fields!
        if (i > 0) {
            const auto delta = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(fa.byte_offset) -
                static_cast<std::int64_t>(field_accesses[i - 1].byte_offset));
            set_sdr_bit(sdr, avalanche64((delta << 16) ^ role_sig ^ kPrime3));
        }
    }

    for (std::uint64_t c : rare_constants) {
        set_sdr_bit(sdr, avalanche64(c ^ 0xA5A5A5A55A5A5A5AULL));
    }
    for (const auto& imp : import_calls) {
        set_sdr_bit(sdr, hash_str64(imp));
    }
    for (const auto& s : string_refs) {
        set_sdr_bit(sdr, hash_str64(s) ^ kPrime2);
    }

    return sdr;
}

double sdr_jaccard_similarity(
    const std::array<std::uint64_t, 32>& a,
    const std::array<std::uint64_t, 32>& b) noexcept {
    int inter = 0;
    int pop_a = 0;
    int pop_b = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        inter += std::popcount(a[i] & b[i]);
        pop_a += std::popcount(a[i]);
        pop_b += std::popcount(b[i]);
    }
    if (pop_a == 0 || pop_b == 0) return 0.0;
    const double denom = std::sqrt(static_cast<double>(pop_a) * static_cast<double>(pop_b));
    return std::clamp(static_cast<double>(inter) / denom, 0.0, 1.0);
}

} // namespace smartdiff
