#include <smartdiff/core/schema_scanner.hpp>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace smartdiff {

namespace {

struct ImageReader {
    std::uint64_t image_base{0};
    std::span<const MappedSectionView> sections;

    [[nodiscard]] const std::uint8_t* ptr_at_rva(std::uint64_t rva, std::size_t need_bytes) const noexcept {
        for (const auto& s : sections) {
            if (rva >= s.rva && rva + need_bytes <= s.rva + s.bytes.size()) {
                return s.bytes.data() + (rva - s.rva);
            }
        }
        return nullptr;
    }

    [[nodiscard]] bool is_exec_rva(std::uint64_t rva) const noexcept {
        for (const auto& s : sections) {
            if (s.executable && rva >= s.rva && rva < s.rva + s.bytes.size()) return true;
        }
        return false;
    }

    [[nodiscard]] bool read_u32(std::uint64_t rva, std::uint32_t& out) const noexcept {
        const auto* p = ptr_at_rva(rva, 4);
        if (!p) return false;
        std::memcpy(&out, p, 4);
        return true;
    }

    [[nodiscard]] bool read_i32(std::uint64_t rva, std::int32_t& out) const noexcept {
        const auto* p = ptr_at_rva(rva, 4);
        if (!p) return false;
        std::memcpy(&out, p, 4);
        return true;
    }

    [[nodiscard]] bool read_u64(std::uint64_t rva, std::uint64_t& out) const noexcept {
        const auto* p = ptr_at_rva(rva, 8);
        if (!p) return false;
        std::memcpy(&out, p, 8);
        return true;
    }

    [[nodiscard]] std::string read_cstr(std::uint64_t rva, std::size_t max_len = 256) const {
        for (const auto& s : sections) {
            if (rva >= s.rva && rva < s.rva + s.bytes.size()) {
                const std::size_t off = static_cast<std::size_t>(rva - s.rva);
                const std::size_t avail = std::min(max_len, s.bytes.size() - off);
                std::string res;
                for (std::size_t i = 0; i < avail; ++i) {
                    const char ch = static_cast<char>(s.bytes[off + i]);
                    if (ch == '\0') return res;
                    if (static_cast<unsigned char>(ch) < 0x20U || static_cast<unsigned char>(ch) > 0x7EU) {
                        return {};
                    }
                    res.push_back(ch);
                }
            }
        }
        return {};
    }
};

bool is_clean_identifier(std::string_view s) noexcept {
    if (s.size() < 2 || s.size() > 160) return false;
    const auto first = static_cast<unsigned char>(s.front());
    if (!(std::isalpha(first) || first == '_')) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '_' || c == ':' || c == '<' || c == '>' || c == ',' || c == '*' || c == ' ')) {
            return false;
        }
    }
    return true;
}

} // namespace

std::string SchemaScanner::demangle_msvc_rtti_name(std::string_view raw) {
    // Handles ".?AVClassName@ns1@ns2@@" and ".?AUStructName@@"
    if (raw.starts_with(".?AV") || raw.starts_with(".?AU")) {
        raw.remove_prefix(4);
    } else {
        return std::string(raw);
    }
    if (raw.ends_with("@@")) {
        raw.remove_suffix(2);
    }

    std::vector<std::string_view> parts;
    while (!raw.empty()) {
        const auto at = raw.find('@');
        if (at == std::string_view::npos) {
            parts.push_back(raw);
            break;
        }
        if (at > 0) parts.push_back(raw.substr(0, at));
        raw.remove_prefix(at + 1);
    }
    if (parts.empty()) return {};

    // Reverse namespace order: Class@Inner@Outer -> Outer::Inner::Class
    std::string out;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (!out.empty()) out += "::";
        out += *it;
    }
    return out;
}

std::vector<SchemaClass> SchemaScanner::scan_image(
    std::uint64_t image_base,
    std::span<const MappedSectionView> sections) {
    ImageReader img{image_base, sections};
    std::vector<SchemaClass> results;

    // ── 1. Scan MSVC x64 RTTI TypeDescriptors & CompleteObjectLocators ───────
    // x64 TypeDescriptor layout:
    //   +0x00: uint64 pVFTable
    //   +0x08: uint64 spare
    //   +0x10: char   name[] (".?AV..." or ".?AU...")
    std::unordered_map<std::uint32_t, std::string> td_rva_to_name;
    for (const auto& sec : sections) {
        if (sec.executable || sec.bytes.size() < 24) continue;
        for (std::size_t off = 0; off + 22 < sec.bytes.size(); ++off) {
            if (sec.bytes[off] == '.' && sec.bytes[off + 1] == '?' &&
                sec.bytes[off + 2] == 'A' && (sec.bytes[off + 3] == 'V' || sec.bytes[off + 3] == 'U') &&
                off >= 16) {
                const std::uint64_t td_rva = sec.rva + off - 16;
                const std::string raw = img.read_cstr(sec.rva + off, 200);
                if (raw.size() >= 6 && raw.ends_with("@@")) {
                    td_rva_to_name[static_cast<std::uint32_t>(td_rva)] = demangle_msvc_rtti_name(raw);
                }
            }
        }
    }

    // x64 _RTTICompleteObjectLocator (24 bytes):
    //   +0x00: uint32 signature (== 1 for x64 image-relative)
    //   +0x04: uint32 offset
    //   +0x08: uint32 cdOffset
    //   +0x0C: int32  pTypeDescriptor (RVA)
    //   +0x10: int32  pClassDescriptor (RVA)
    //   +0x14: int32  pSelf (RVA == col_rva!)
    struct ColInfo {
        std::string class_name;
        std::uint32_t vtable_offset{0};
        std::vector<std::string> bases;
    };
    std::unordered_map<std::uint64_t, ColInfo> col_va_map;

    if (!td_rva_to_name.empty()) {
        for (const auto& sec : sections) {
            if (sec.executable || sec.bytes.size() < 24) continue;
            for (std::size_t off = 0; off + 24 <= sec.bytes.size(); off += 4) {
                const std::uint64_t col_rva = sec.rva + off;
                std::uint32_t sig = 0, vt_off = 0, td_rva = 0, chd_rva = 0, self_rva = 0;
                std::memcpy(&sig,      sec.bytes.data() + off + 0,  4);
                std::memcpy(&vt_off,   sec.bytes.data() + off + 4,  4);
                std::memcpy(&td_rva,   sec.bytes.data() + off + 12, 4);
                std::memcpy(&chd_rva,  sec.bytes.data() + off + 16, 4);
                std::memcpy(&self_rva, sec.bytes.data() + off + 20, 4);

                if (sig != 1U || self_rva != static_cast<std::uint32_t>(col_rva)) continue;
                auto td_it = td_rva_to_name.find(td_rva);
                if (td_it == td_rva_to_name.end()) continue;

                ColInfo ci;
                ci.class_name = td_it->second;
                ci.vtable_offset = vt_off;

                // Parse ClassHierarchyDescriptor (+0x08 numBaseClasses, +0x0C pBaseClassArray RVA)
                std::uint32_t num_bases = 0, bca_rva = 0;
                if (img.read_u32(chd_rva + 8, num_bases) && img.read_u32(chd_rva + 12, bca_rva) &&
                    num_bases >= 1 && num_bases <= 64) {
                    for (std::uint32_t bi = 1; bi < num_bases; ++bi) {
                        std::uint32_t bcd_rva = 0, base_td_rva = 0;
                        if (img.read_u32(bca_rva + bi * 4, bcd_rva) && img.read_u32(bcd_rva, base_td_rva)) {
                            if (auto bit = td_rva_to_name.find(base_td_rva); bit != td_rva_to_name.end()) {
                                if (bit->second != ci.class_name) {
                                    ci.bases.push_back(bit->second);
                                }
                            }
                        }
                    }
                }
                col_va_map[image_base + col_rva] = std::move(ci);
            }
        }
    }

    // Locate vftables in .rdata: [vftable - 8] == col_va, followed by >=1 executable function pointers
    if (!col_va_map.empty()) {
        for (const auto& sec : sections) {
            if (sec.executable || sec.bytes.size() < 16) continue;
            for (std::size_t off = 0; off + 16 <= sec.bytes.size(); off += 8) {
                std::uint64_t maybe_col_va = 0;
                std::memcpy(&maybe_col_va, sec.bytes.data() + off, 8);
                auto col_it = col_va_map.find(maybe_col_va);
                if (col_it == col_va_map.end()) continue;

                const std::uint64_t vtable_rva = sec.rva + off + 8;
                std::vector<std::uint64_t> methods;
                for (std::size_t m_off = off + 8; m_off + 8 <= sec.bytes.size() && methods.size() < 512; m_off += 8) {
                    std::uint64_t fn_va = 0;
                    std::memcpy(&fn_va, sec.bytes.data() + m_off, 8);
                    if (fn_va < image_base) break;
                    const std::uint64_t fn_rva = fn_va - image_base;
                    if (!img.is_exec_rva(fn_rva)) break;
                    methods.push_back(fn_rva);
                }
                if (!methods.empty()) {
                    SchemaClass sc{};
                    sc.kind = SchemaKind::MsvcRtti;
                    sc.module_scope = "MSVC_RTTI";
                    sc.class_name = col_it->second.class_name;
                    sc.base_classes = col_it->second.bases;
                    sc.vtable_rva = vtable_rva;
                    sc.vtable_method_rvas = std::move(methods);
                    results.push_back(std::move(sc));
                }
            }
        }
    }

    // ── 2. Scan Engine Schema / Reflection Class & Field Descriptor Tables ───
    // Matches Source 2 SchemaClassInfoData_t-like & general reflection descriptors in non-exec sections:
    //   +0x00: uint64 self_or_meta_ptr (or module scope cstr ptr)
    //   +0x08: uint64 class_name_va    -> valid ASCII C++ identifier
    //   +0x10: uint64 module_name_va   -> valid ASCII scope string (or 0)
    //   +0x18: uint32 size_bytes       (1 .. 0x100000)
    //   +0x1C: uint16 field_count      (1 .. 2048)
    //   +0x20: uint64 fields_array_va  -> array of 24-byte SchemaFieldDescriptor:
    //          { uint64 field_name_va, uint64 type_name_va, uint32 byte_offset, uint32 byte_size }
    std::unordered_set<std::string> seen_schema_classes;
    for (const auto& sec : sections) {
        if (sec.executable || sec.bytes.size() < 40) continue;
        for (std::size_t off = 0; off + 40 <= sec.bytes.size(); off += 8) {
            std::uint64_t cname_va = 0, scope_va = 0, fields_va = 0;
            std::uint32_t class_sz = 0;
            std::uint16_t field_cnt = 0;
            std::memcpy(&cname_va,  sec.bytes.data() + off + 8,  8);
            std::memcpy(&scope_va,  sec.bytes.data() + off + 16, 8);
            std::memcpy(&class_sz,  sec.bytes.data() + off + 24, 4);
            std::memcpy(&field_cnt, sec.bytes.data() + off + 28, 2);
            std::memcpy(&fields_va, sec.bytes.data() + off + 32, 8);

            if (cname_va < image_base || fields_va < image_base) continue;
            if (class_sz == 0 || class_sz > 0x100000U || field_cnt == 0 || field_cnt > 1024U) continue;

            const std::string cname = img.read_cstr(cname_va - image_base, 128);
            if (!is_clean_identifier(cname) || seen_schema_classes.contains(cname)) continue;

            const std::uint64_t fields_rva = fields_va - image_base;
            if (!img.ptr_at_rva(fields_rva, static_cast<std::size_t>(field_cnt) * 24ULL)) continue;

            std::vector<SchemaField> parsed_fields;
            parsed_fields.reserve(field_cnt);
            bool all_valid = true;
            for (std::uint16_t fi = 0; fi < field_cnt; ++fi) {
                const std::uint64_t entry_rva = fields_rva + static_cast<std::uint64_t>(fi) * 24ULL;
                std::uint64_t fname_va = 0, ftype_va = 0;
                std::uint32_t f_off = 0, f_sz = 0;
                if (!img.read_u64(entry_rva + 0, fname_va) ||
                    !img.read_u64(entry_rva + 8, ftype_va) ||
                    !img.read_u32(entry_rva + 16, f_off) ||
                    !img.read_u32(entry_rva + 20, f_sz)) {
                    all_valid = false;
                    break;
                }
                if (fname_va < image_base || f_off >= class_sz) {
                    all_valid = false;
                    break;
                }
                const std::string fname = img.read_cstr(fname_va - image_base, 128);
                if (!is_clean_identifier(fname)) {
                    all_valid = false;
                    break;
                }
                std::string ftype = "uint32_t";
                if (ftype_va >= image_base) {
                    const std::string maybe_t = img.read_cstr(ftype_va - image_base, 128);
                    if (is_clean_identifier(maybe_t)) ftype = maybe_t;
                }
                parsed_fields.push_back(SchemaField{
                    .name = fname,
                    .type_name = ftype,
                    .byte_offset = f_off,
                    .byte_size = f_sz
                });
            }

            if (all_valid && !parsed_fields.empty()) {
                seen_schema_classes.insert(cname);
                SchemaClass sc{};
                sc.kind = SchemaKind::EngineSchema;
                sc.module_scope = scope_va >= image_base ? img.read_cstr(scope_va - image_base, 64) : "EngineSchema";
                if (sc.module_scope.empty()) sc.module_scope = "EngineSchema";
                sc.class_name = cname;
                sc.size_bytes = class_sz;
                sc.fields = std::move(parsed_fields);
                results.push_back(std::move(sc));
            }
        }
    }

    return results;
}

void SchemaScanner::attach_vtable_anchors(
    std::span<const SchemaClass> schemas,
    std::vector<FunctionRecord>& functions) {
    std::unordered_map<std::uint64_t, std::size_t> fn_by_rva;
    fn_by_rva.reserve(functions.size());
    for (std::size_t i = 0; i < functions.size(); ++i) {
        fn_by_rva[functions[i].rva] = i;
    }

    // Track per-class vtable index for multiple inheritance
    std::unordered_map<std::string, std::uint32_t> class_vt_counter;
    for (const auto& sc : schemas) {
        if (sc.vtable_method_rvas.empty()) continue;
        const std::uint32_t vt_idx = class_vt_counter[sc.class_name]++;

        // Only attach slot anchor if a function appears in a unique class slot (avoid pure_call stubs)
        for (std::uint32_t slot = 0; slot < sc.vtable_method_rvas.size(); ++slot) {
            const std::uint64_t m_rva = sc.vtable_method_rvas[slot];
            auto it = fn_by_rva.find(m_rva);
            if (it == fn_by_rva.end()) continue;
            auto& fn = functions[it->second];
            if (!fn.vtable_anchor.has_value()) {
                fn.vtable_anchor = VtableSlotAnchor{
                    .class_name = sc.class_name,
                    .vtable_index = vt_idx,
                    .slot_index = slot
                };
            }
        }
    }
}

} // namespace smartdiff
