#include <smartdiff/core/ptn_signature.hpp>

#include <algorithm>
#include <cctype>
#include <format>
#include <set>
#include <sstream>
#include <unordered_set>

namespace smartdiff {

namespace {

bool contains_ci(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || needle.size() > hay.size()) return false;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
        [](unsigned char a, unsigned char b) {
            return std::tolower(a) == std::tolower(b);
        });
    return it != hay.end();
}

void split_identifier_tokens(std::string_view ident, std::vector<std::string>& out) {
    std::string cur;
    for (std::size_t i = 0; i < ident.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(ident[i]);
        if (!std::isalnum(ch)) {
            if (cur.size() >= 2) out.push_back(cur);
            cur.clear();
            continue;
        }
        // Split camelCase boundary: e.g. parseHttpHeader -> parse, http, header
        if (i > 0 && std::isupper(ch) && std::islower(static_cast<unsigned char>(ident[i - 1])) && cur.size() >= 2) {
            out.push_back(cur);
            cur.clear();
        }
        cur.push_back(static_cast<char>(std::tolower(ch)));
    }
    if (cur.size() >= 2) out.push_back(cur);
}

} // namespace

std::vector<std::string> detect_algorithmic_idioms(
    std::span<const std::uint64_t> constants,
    std::span<const std::string> imports,
    std::span<const std::string> strings,
    std::span<const FieldAccessSig> field_accesses) {
    std::set<std::string> tags;

    for (std::uint64_t c : constants) {
        const auto c32 = static_cast<std::uint32_t>(c & 0xFFFFFFFFULL);
        if (c32 == 0xEDB88320U || c32 == 0x04C11DB7U || c32 == 0x82F63B78U) {
            tags.insert("crc32");
            tags.insert("checksum");
        }
        if (c32 == 0x811C9DC5U || c32 == 0x01000193U ||
            c == 0xCBF29CE484222325ULL || c == 0x100000001B3ULL) {
            tags.insert("fnv1a");
            tags.insert("hash");
        }
        if (c32 == 0x9E3779B9U || c == 0x9E3779B97F4A7C15ULL || c == 0x9E3779B185EBCA87ULL) {
            tags.insert("xxhash_or_tea");
            tags.insert("hash");
        }
        if (c32 == 0x6A09E667U || c32 == 0xBB67AE85U || c32 == 0x428A2F98U) {
            tags.insert("sha256");
            tags.insert("crypto");
        }
        if (c32 == 0x67452301U || c32 == 0xEFCDAB89U) {
            tags.insert("md5_or_sha1");
            tags.insert("crypto");
        }
        if (c32 == 0x61707865U || c32 == 0x3320646EU) { // "expa", "nd 3"
            tags.insert("chacha20_salsa20");
            tags.insert("crypto");
        }
        if (c32 == 0x637C777BU || c32 == 0x7B777C63U) {
            tags.insert("aes");
            tags.insert("crypto");
        }
        if (c32 == 0xFD2FB528U || c32 == 0x28B52FFDU) {
            tags.insert("zstd");
            tags.insert("compression");
        }
    }

    for (const auto& imp : imports) {
        if (contains_ci(imp, "Crypt") || contains_ci(imp, "BCrypt") || contains_ci(imp, "EVP_")) {
            tags.insert("crypto");
        }
        if (contains_ci(imp, "Socket") || contains_ci(imp, "send") || contains_ci(imp, "recv") ||
            contains_ci(imp, "WinHttp") || contains_ci(imp, "WSA")) {
            tags.insert("network");
        }
        if (contains_ci(imp, "CreateFile") || contains_ci(imp, "ReadFile") || contains_ci(imp, "WriteFile") ||
            contains_ci(imp, "DeviceIoControl")) {
            tags.insert("file_io");
        }
        if (contains_ci(imp, "VirtualAlloc") || contains_ci(imp, "VirtualProtect") || contains_ci(imp, "NtMap")) {
            tags.insert("memory_mgmt");
        }
        if (contains_ci(imp, "SRWLock") || contains_ci(imp, "CriticalSection") || contains_ci(imp, "Mutex")) {
            tags.insert("synchronization");
        }
    }

    for (const auto& s : strings) {
        if (contains_ci(s, "http://") || contains_ci(s, "https://")) tags.insert("http_url");
        if (contains_ci(s, "SELECT ") || contains_ci(s, "INSERT INTO")) tags.insert("sql");
        if (contains_ci(s, "json") || s.find("\":") != std::string::npos) tags.insert("json");
        if (contains_ci(s, "matrix") || contains_ci(s, "viewproj") || contains_ci(s, "fov")) tags.insert("3d_math");
    }

    std::size_t vcall_cnt = 0;
    for (const auto& fa : field_accesses) {
        if (fa.is_vcall) ++vcall_cnt;
    }
    if (vcall_cnt >= 2) {
        tags.insert("polymorphic_vcall");
    }

    return {tags.begin(), tags.end()};
}

std::string build_ptn_summary(const FunctionRecord& fn) {
    std::ostringstream oss;
    oss << "#PTN v1 fn=0x" << std::hex << fn.rva << std::dec
        << " bb=" << fn.bb_count << " insn=" << fn.insn_count;

    if (fn.vtable_anchor) {
        oss << " vt=" << fn.vtable_anchor->class_name << "[" << fn.vtable_anchor->slot_index << "]";
    }
    if (!fn.field_accesses.empty()) {
        oss << " fields={";
        const std::size_t lim = std::min<std::size_t>(fn.field_accesses.size(), 16);
        for (std::size_t i = 0; i < lim; ++i) {
            if (i > 0) oss << ",";
            const auto& fa = fn.field_accesses[i];
            oss << (fa.is_vcall ? "vc" : (fa.is_write ? "w" : "r"))
                << "+0x" << std::hex << fa.byte_offset << std::dec << ":" << static_cast<int>(fa.access_size);
        }
        oss << "}";
    }
    if (!fn.import_calls.empty()) {
        oss << " api={";
        const std::size_t lim = std::min<std::size_t>(fn.import_calls.size(), 8);
        for (std::size_t i = 0; i < lim; ++i) {
            if (i > 0) oss << ",";
            oss << fn.import_calls[i];
        }
        oss << "}";
    }
    return oss.str();
}

std::string normalize_pseudocode_for_fts(std::string_view pseudocode,
                                         std::string_view func_name,
                                         std::span<const std::string> idioms) {
    std::vector<std::string> tokens;
    tokens.reserve(128);
    if (is_meaningful_function_name(func_name)) {
        split_identifier_tokens(func_name, tokens);
    }
    for (const auto& id : idioms) {
        split_identifier_tokens(id, tokens);
    }

    // Extract meaningful identifiers from pseudocode while skipping boilerplate v1/v2/a1/sub_
    std::string raw_ident;
    for (char ch : pseudocode) {
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '_') {
            raw_ident.push_back(ch);
        } else {
            if (raw_ident.size() >= 3 &&
                !raw_ident.starts_with("sub_") &&
                !raw_ident.starts_with("loc_") &&
                !(raw_ident[0] == 'v' && std::isdigit(static_cast<unsigned char>(raw_ident[1])))) {
                split_identifier_tokens(raw_ident, tokens);
            }
            raw_ident.clear();
        }
    }
    if (raw_ident.size() >= 3 && !raw_ident.starts_with("sub_")) {
        split_identifier_tokens(raw_ident, tokens);
    }

    std::ostringstream oss;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        if (i > 0) oss << ' ';
        oss << tokens[i];
    }
    return oss.str();
}

double field_layout_similarity(
    std::span<const FieldAccessSig> a,
    std::span<const FieldAccessSig> b) noexcept {
    if (a.empty() && b.empty()) return 0.5; // Neutral when neither accesses struct offsets
    if (a.empty() || b.empty()) return 0.0;

    // Two-pointer intersection assuming sorted unique vectors; sort local copies if small
    std::vector<FieldAccessSig> sa(a.begin(), a.end());
    std::vector<FieldAccessSig> sb(b.begin(), b.end());
    std::ranges::sort(sa);
    sa.erase(std::ranges::unique(sa).begin(), sa.end());
    std::ranges::sort(sb);
    sb.erase(std::ranges::unique(sb).begin(), sb.end());

    std::size_t exact_matches = 0;
    std::size_t shifted_matches = 0;
    std::size_t i = 0, j = 0;
    while (i < sa.size() && j < sb.size()) {
        if (sa[i] == sb[j]) {
            ++exact_matches;
            ++i;
            ++j;
        } else if (sa[i] < sb[j]) {
            ++i;
        } else {
            ++j;
        }
    }

    // Also reward consistent struct-growth shift (e.g., +8 bytes added to base class -> all offsets shifted by +8!)
    if (exact_matches * 2 < std::min(sa.size(), sb.size()) && sa.size() >= 2 && sb.size() >= 2) {
        const std::int64_t delta = static_cast<std::int64_t>(sb[0].byte_offset) -
                                   static_cast<std::int64_t>(sa[0].byte_offset);
        if (delta != 0 && std::abs(delta) <= 0x80) {
            for (const auto& x : sa) {
                for (const auto& y : sb) {
                    if (x.access_size == y.access_size &&
                        x.is_write == y.is_write &&
                        x.is_vcall == y.is_vcall &&
                        static_cast<std::int64_t>(x.byte_offset) + delta ==
                            static_cast<std::int64_t>(y.byte_offset)) {
                        ++shifted_matches;
                        break;
                    }
                }
            }
        }
    }

    const double effective = static_cast<double>(exact_matches) + 0.88 * static_cast<double>(shifted_matches);
    const double denom = std::sqrt(static_cast<double>(sa.size()) * static_cast<double>(sb.size()));
    if (denom <= 0.0) return 1.0;
    return std::clamp(effective / denom, 0.0, 1.0);
}

double constants_and_calls_similarity(const FunctionRecord& a, const FunctionRecord& b) {
    std::unordered_set<std::string> feat_a, feat_b;
    for (const auto& s : a.string_refs) feat_a.insert("S:" + s);
    for (const auto& s : b.string_refs) feat_b.insert("S:" + s);
    for (const auto& imp : a.import_calls) feat_a.insert("I:" + imp);
    for (const auto& imp : b.import_calls) feat_b.insert("I:" + imp);
    for (auto c : a.rare_constants) feat_a.insert(std::format("C:{:X}", c));
    for (auto c : b.rare_constants) feat_b.insert(std::format("C:{:X}", c));

    if (feat_a.empty() && feat_b.empty()) return 0.5;
    if (feat_a.empty() || feat_b.empty()) return 0.0;

    std::size_t inter = 0;
    for (const auto& k : feat_a) {
        if (feat_b.contains(k)) ++inter;
    }
    const double denom = std::sqrt(static_cast<double>(feat_a.size()) * static_cast<double>(feat_b.size()));
    return denom <= 0.0 ? 1.0 : std::clamp(static_cast<double>(inter) / denom, 0.0, 1.0);
}

std::string explain_structural_delta(const FunctionRecord& old_fn, const FunctionRecord& new_fn) {
    std::vector<std::string> parts;
    const std::int64_t d_sz = static_cast<std::int64_t>(new_fn.size_bytes) - static_cast<std::int64_t>(old_fn.size_bytes);
    const std::int64_t d_bb = static_cast<std::int64_t>(new_fn.bb_count) - static_cast<std::int64_t>(old_fn.bb_count);
    if (d_sz != 0) parts.push_back(std::format("size {:+d}B", d_sz));
    if (d_bb != 0) parts.push_back(std::format("BB {:+d}", d_bb));

    std::set<std::uint32_t> old_offs, new_offs;
    for (const auto& fa : old_fn.field_accesses) old_offs.insert(fa.byte_offset);
    for (const auto& fa : new_fn.field_accesses) new_offs.insert(fa.byte_offset);

    std::vector<std::uint32_t> added_offs, removed_offs;
    std::ranges::set_difference(new_offs, old_offs, std::back_inserter(added_offs));
    std::ranges::set_difference(old_offs, new_offs, std::back_inserter(removed_offs));

    if (!removed_offs.empty() && removed_offs.size() == added_offs.size()) {
        const std::int64_t shift = static_cast<std::int64_t>(added_offs[0]) -
                                   static_cast<std::int64_t>(removed_offs[0]);
        parts.push_back(std::format("field shift {:+#x} (+0x{:X}->+0x{:X})",
                                    shift, removed_offs[0], added_offs[0]));
    } else if (!added_offs.empty() || !removed_offs.empty()) {
        parts.push_back(std::format("fields +{} / -{}", added_offs.size(), removed_offs.size()));
    }

    if (parts.empty()) return "identical structure";
    std::string joined;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) joined += ", ";
        joined += parts[i];
    }
    return joined;
}

} // namespace smartdiff
