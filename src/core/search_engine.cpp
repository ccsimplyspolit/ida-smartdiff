#include <smartdiff/core/search_engine.hpp>
#include <smartdiff/core/cascade_matcher.hpp>
#include <smartdiff/core/ptn_signature.hpp>

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <format>
#include <sstream>
#include <unordered_map>

namespace smartdiff {

namespace {

std::string trim_ws(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return std::string(s);
}

bool parse_hex_or_dec_offset(std::string_view text, std::uint32_t& out) noexcept {
    std::string s = trim_ws(text);
    if (s.empty()) return false;
    if (s.front() == '+') s.erase(s.begin());
    char* endp = nullptr;
    const int base = (s.starts_with("0x") || s.starts_with("0X")) ? 16 : 0;
    const unsigned long v = std::strtoul(s.c_str(), &endp, base);
    if (endp == s.c_str()) return false;
    out = static_cast<std::uint32_t>(v);
    return true;
}

std::string build_fts5_match_expr(std::string_view query) {
    std::vector<std::string> terms;
    std::string cur;
    for (unsigned char c : query) {
        if (std::isalnum(c) || c == '_') {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else {
            if (!cur.empty()) {
                terms.push_back(cur);
                cur.clear();
            }
        }
    }
    if (!cur.empty()) terms.push_back(cur);
    if (terms.empty()) return {};

    // Combine prefix OR / AND matching so multi-word queries match naturally
    std::ostringstream oss;
    for (std::size_t i = 0; i < terms.size(); ++i) {
        if (i > 0) oss << " OR ";
        oss << terms[i] << "*";
    }
    return oss.str();
}

} // namespace

std::vector<SearchHit> SearchEngine::query(
    const SdiffStore& store,
    std::string_view raw_query,
    std::size_t limit) {
    std::vector<SearchHit> hits;
    if (!store.is_open()) return hits;
    sqlite3* db = store.raw_handle();

    const std::string q = trim_ws(raw_query);
    if (q.empty()) return hits;

    // ── Mode 1: Single offset or vcall query ("offset:+0x148" / "vcall:+0x28" / "+0x148") ──
    const bool is_vcall_prefix = q.starts_with("vcall:");
    const bool is_off_prefix   = q.starts_with("offset:") || q.starts_with("+0x") || q.starts_with("+0X");
    if (is_vcall_prefix || is_off_prefix) {
        std::string_view arg = q;
        if (is_vcall_prefix) arg.remove_prefix(6);
        else if (q.starts_with("offset:")) arg.remove_prefix(7);

        std::uint32_t target_off = 0;
        if (parse_hex_or_dec_offset(arg, target_off)) {
            // 1a. Matching schema fields at this exact offset
            if (!is_vcall_prefix) {
                sqlite3_stmt* st_sf = nullptr;
                const char* sql_sf =
                    "SELECT sf.class_name, sf.field_name, sf.type_name, sf.byte_offset, sc.vtable_rva, sc.c_struct "
                    "FROM schema_fields sf LEFT JOIN schemas sc ON sc.class_name = sf.class_name "
                    "WHERE sf.byte_offset = ?1 LIMIT ?2;";
                if (sqlite3_prepare_v2(db, sql_sf, -1, &st_sf, nullptr) == SQLITE_OK) {
                    sqlite3_bind_int64(st_sf, 1, target_off);
                    sqlite3_bind_int64(st_sf, 2, static_cast<sqlite3_int64>(limit));
                    while (sqlite3_step(st_sf) == SQLITE_ROW) {
                        const char* cls = reinterpret_cast<const char*>(sqlite3_column_text(st_sf, 0));
                        const char* fld = reinterpret_cast<const char*>(sqlite3_column_text(st_sf, 1));
                        const char* typ = reinterpret_cast<const char*>(sqlite3_column_text(st_sf, 2));
                        const auto vt_rva = static_cast<std::uint64_t>(sqlite3_column_int64(st_sf, 4));
                        const char* c_st = reinterpret_cast<const char*>(sqlite3_column_text(st_sf, 5));
                        hits.push_back(SearchHit{
                            .kind = SearchHitKind::SchemaFieldHit,
                            .func_id = 0,
                            .rva = vt_rva,
                            .score = 1.0,
                            .title = std::format("{}::{} (+0x{:X})", cls ? cls : "", fld ? fld : "", target_off),
                            .subtitle = std::format("Field type: {}", typ ? typ : "unknown"),
                            .c_decl = c_st ? c_st : ""
                        });
                    }
                    sqlite3_finalize(st_sf);
                }
            }

            // 1b. Functions touching [base + target_off]
            sqlite3_stmt* st_fx = nullptr;
            const char* sql_fx = is_vcall_prefix
                ? "SELECT DISTINCT fx.func_id, fs.rva, fs.name, fs.ptn_summary, fx.is_write "
                  "FROM field_xrefs fx JOIN functions_summary fs ON fs.func_id = fx.func_id "
                  "WHERE fx.byte_offset = ?1 AND fx.is_vcall = 1 LIMIT ?2;"
                : "SELECT DISTINCT fx.func_id, fs.rva, fs.name, fs.ptn_summary, fx.is_write "
                  "FROM field_xrefs fx JOIN functions_summary fs ON fs.func_id = fx.func_id "
                  "WHERE fx.byte_offset = ?1 LIMIT ?2;";
            if (sqlite3_prepare_v2(db, sql_fx, -1, &st_fx, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(st_fx, 1, target_off);
                sqlite3_bind_int64(st_fx, 2, static_cast<sqlite3_int64>(limit));
                while (sqlite3_step(st_fx) == SQLITE_ROW) {
                    const auto fid = static_cast<std::uint32_t>(sqlite3_column_int64(st_fx, 0));
                    const auto rva = static_cast<std::uint64_t>(sqlite3_column_int64(st_fx, 1));
                    const char* nm = reinterpret_cast<const char*>(sqlite3_column_text(st_fx, 2));
                    const char* pt = reinterpret_cast<const char*>(sqlite3_column_text(st_fx, 3));
                    const bool wr  = sqlite3_column_int(st_fx, 4) != 0;
                    hits.push_back(SearchHit{
                        .kind = SearchHitKind::FieldOffsetFunc,
                        .func_id = fid,
                        .rva = rva,
                        .score = 0.95,
                        .title = nm ? nm : std::format("sub_{:X}", rva),
                        .subtitle = std::format("[{} +0x{:X}] {}", is_vcall_prefix ? "vcall" : (wr ? "write" : "read"),
                                                target_off, pt ? pt : "")
                    });
                }
                sqlite3_finalize(st_fx);
            }
            return hits;
        }
    }

    // ── Mode 2: Multi-offset struct layout query ("layout:+0x18,+0x40,+0x48") ──
    if (q.starts_with("layout:")) {
        std::string_view list = std::string_view(q).substr(7);
        std::vector<std::uint32_t> offs;
        while (!list.empty() && offs.size() < 64) {
            const auto comma = list.find(',');
            const auto part = comma == std::string_view::npos ? list : list.substr(0, comma);
            std::uint32_t val = 0;
            if (parse_hex_or_dec_offset(part, val)) offs.push_back(val);
            if (comma == std::string_view::npos) break;
            list.remove_prefix(comma + 1);
        }
        if (!offs.empty()) {
            std::ostringstream sql;
            sql << "SELECT fx.func_id, COUNT(DISTINCT fx.byte_offset) AS cnt, fs.rva, fs.name, fs.ptn_summary "
                << "FROM field_xrefs fx JOIN functions_summary fs ON fs.func_id = fx.func_id "
                << "WHERE fx.byte_offset IN (";
            for (std::size_t i = 0; i < offs.size(); ++i) {
                if (i > 0) sql << ",";
                sql << "?" << (i + 1);
            }
            sql << ") GROUP BY fx.func_id ORDER BY cnt DESC LIMIT ?" << (offs.size() + 1) << ";";

            sqlite3_stmt* st = nullptr;
            if (sqlite3_prepare_v2(db, sql.str().c_str(), -1, &st, nullptr) == SQLITE_OK) {
                for (std::size_t i = 0; i < offs.size(); ++i) {
                    sqlite3_bind_int64(st, static_cast<int>(i + 1), offs[i]);
                }
                sqlite3_bind_int64(st, static_cast<int>(offs.size() + 1), static_cast<sqlite3_int64>(limit));
                while (sqlite3_step(st) == SQLITE_ROW) {
                    const auto fid = static_cast<std::uint32_t>(sqlite3_column_int64(st, 0));
                    const int cnt  = sqlite3_column_int(st, 1);
                    const auto rva = static_cast<std::uint64_t>(sqlite3_column_int64(st, 2));
                    const char* nm = reinterpret_cast<const char*>(sqlite3_column_text(st, 3));
                    const char* pt = reinterpret_cast<const char*>(sqlite3_column_text(st, 4));
                    hits.push_back(SearchHit{
                        .kind = SearchHitKind::FieldOffsetFunc,
                        .func_id = fid,
                        .rva = rva,
                        .score = static_cast<double>(cnt) / static_cast<double>(offs.size()),
                        .title = nm ? nm : std::format("sub_{:X}", rva),
                        .subtitle = std::format("Matched {}/{} layout offsets | {}", cnt, offs.size(), pt ? pt : "")
                    });
                }
                sqlite3_finalize(st);
            }
            return hits;
        }
    }

    // ── Mode 3: Explicit Schema / RTTI / Field Name Search ────────────────────
    if (q.starts_with("schema:") || q.starts_with("rtti:") || q.starts_with("field:")) {
        const bool field_mode = q.starts_with("field:");
        const std::size_t colon = q.find(':');
        const std::string pat = "%" + trim_ws(std::string_view(q).substr(colon + 1)) + "%";

        if (field_mode) {
            sqlite3_stmt* st = nullptr;
            const char* sql =
                "SELECT sf.class_name, sf.field_name, sf.type_name, sf.byte_offset, sc.vtable_rva, sc.c_struct "
                "FROM schema_fields sf LEFT JOIN schemas sc ON sc.class_name = sf.class_name "
                "WHERE sf.field_name LIKE ?1 ORDER BY sf.class_name, sf.byte_offset LIMIT ?2;";
            if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, pat.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(limit));
                while (sqlite3_step(st) == SQLITE_ROW) {
                    const char* cls = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
                    const char* fld = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
                    const char* typ = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
                    const auto off  = static_cast<std::uint32_t>(sqlite3_column_int64(st, 3));
                    const auto vrva = static_cast<std::uint64_t>(sqlite3_column_int64(st, 4));
                    const char* cst = reinterpret_cast<const char*>(sqlite3_column_text(st, 5));
                    hits.push_back(SearchHit{
                        .kind = SearchHitKind::SchemaFieldHit,
                        .rva = vrva,
                        .score = 1.0,
                        .title = std::format("{}::{} (+0x{:X})", cls ? cls : "", fld ? fld : "", off),
                        .subtitle = std::format("Type: {}", typ ? typ : ""),
                        .c_decl = cst ? cst : ""
                    });
                }
                sqlite3_finalize(st);
            }
        } else {
            sqlite3_stmt* st = nullptr;
            const char* sql =
                "SELECT class_name, module_scope, base_classes, vtable_rva, size_bytes, c_struct "
                "FROM schemas WHERE class_name LIKE ?1 OR base_classes LIKE ?1 LIMIT ?2;";
            if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, pat.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, static_cast<sqlite3_int64>(limit));
                while (sqlite3_step(st) == SQLITE_ROW) {
                    const char* cls   = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
                    const char* scope = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
                    const char* bases = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
                    const auto vrva   = static_cast<std::uint64_t>(sqlite3_column_int64(st, 3));
                    const auto sz     = static_cast<std::uint32_t>(sqlite3_column_int64(st, 4));
                    const char* cst   = reinterpret_cast<const char*>(sqlite3_column_text(st, 5));
                    hits.push_back(SearchHit{
                        .kind = SearchHitKind::SchemaClassHit,
                        .rva = vrva,
                        .score = 1.0,
                        .title = cls ? cls : "",
                        .subtitle = std::format("[{}] size=0x{:X} vtable=0x{:X} bases=[{}]",
                                                scope ? scope : "", sz, vrva, bases ? bases : ""),
                        .c_decl = cst ? cst : ""
                    });
                }
                sqlite3_finalize(st);
            }
        }
        return hits;
    }

    // ── Mode 4: Unified Hybrid Search (Schemas + FTS5 BM25 Semantic Search) ──
    {
        // Also surface direct schema class matches at the top of hybrid queries
        const std::string like_pat = "%" + q + "%";
        sqlite3_stmt* st_sc = nullptr;
        if (sqlite3_prepare_v2(db,
                "SELECT class_name, module_scope, vtable_rva, size_bytes, c_struct "
                "FROM schemas WHERE class_name LIKE ?1 LIMIT 10;", -1, &st_sc, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(st_sc, 1, like_pat.c_str(), -1, SQLITE_TRANSIENT);
            while (sqlite3_step(st_sc) == SQLITE_ROW) {
                const char* cls   = reinterpret_cast<const char*>(sqlite3_column_text(st_sc, 0));
                const char* scope = reinterpret_cast<const char*>(sqlite3_column_text(st_sc, 1));
                const auto vrva   = static_cast<std::uint64_t>(sqlite3_column_int64(st_sc, 2));
                const auto sz     = static_cast<std::uint32_t>(sqlite3_column_int64(st_sc, 3));
                const char* cst   = reinterpret_cast<const char*>(sqlite3_column_text(st_sc, 4));
                hits.push_back(SearchHit{
                    .kind = SearchHitKind::SchemaClassHit,
                    .rva = vrva,
                    .score = 0.98,
                    .title = cls ? cls : "",
                    .subtitle = std::format("[Schema/RTTI: {}] size=0x{:X} vtable=0x{:X}", scope ? scope : "", sz, vrva),
                    .c_decl = cst ? cst : ""
                });
            }
            sqlite3_finalize(st_sc);
        }

        const std::string match_expr = build_fts5_match_expr(q);
        if (!match_expr.empty()) {
            sqlite3_stmt* st_fts = nullptr;
            const char* sql_fts =
                "SELECT fts.func_id, fs.rva, fs.name, fs.idioms, fs.ptn_summary, "
                "       bm25(fts_functions, 0.0, 5.0, 4.0, 6.0, 3.0, 2.5, 2.0, 1.5) AS rank "
                "FROM fts_functions fts "
                "JOIN functions_summary fs ON fs.func_id = fts.func_id "
                "WHERE fts_functions MATCH ?1 "
                "ORDER BY rank ASC LIMIT ?2;";
            if (sqlite3_prepare_v2(db, sql_fts, -1, &st_fts, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st_fts, 1, match_expr.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st_fts, 2, static_cast<sqlite3_int64>(limit));
                while (sqlite3_step(st_fts) == SQLITE_ROW) {
                    const auto fid    = static_cast<std::uint32_t>(sqlite3_column_int64(st_fts, 0));
                    const auto rva    = static_cast<std::uint64_t>(sqlite3_column_int64(st_fts, 1));
                    const char* nm    = reinterpret_cast<const char*>(sqlite3_column_text(st_fts, 2));
                    const char* idm   = reinterpret_cast<const char*>(sqlite3_column_text(st_fts, 3));
                    const char* ptn   = reinterpret_cast<const char*>(sqlite3_column_text(st_fts, 4));
                    const double bm25 = -sqlite3_column_double(st_fts, 5);
                    const double norm_score = std::clamp(bm25 / (bm25 + 5.0), 0.10, 0.99);

                    hits.push_back(SearchHit{
                        .kind = SearchHitKind::SemanticFunction,
                        .func_id = fid,
                        .rva = rva,
                        .score = norm_score,
                        .title = nm ? nm : std::format("sub_{:X}", rva),
                        .subtitle = std::format("idioms=[{}] {}", idm ? idm : "", ptn ? ptn : "")
                    });
                }
                sqlite3_finalize(st_fts);
            }
        }
    }

    return hits;
}

std::vector<SearchHit> SearchEngine::find_similar_functions(
    const BinarySnapshot& snap,
    std::uint32_t target_func_id,
    std::size_t top_k) {
    std::vector<SearchHit> out;
    const FunctionRecord* target = snap.find_by_id(target_func_id);
    if (!target) return out;

    out.reserve(snap.functions.size());
    for (const auto& cand : snap.functions) {
        if (cand.id == target_func_id || cand.is_library_or_thunk) continue;
        const double sc = CascadeMatcher::compute_composite_similarity(*target, cand);
        if (sc >= 0.35) {
            out.push_back(SearchHit{
                .kind = SearchHitKind::SimilarFunction,
                .func_id = cand.id,
                .rva = cand.rva,
                .score = sc,
                .title = cand.name.empty() ? std::format("sub_{:X}", cand.rva) : cand.name,
                .subtitle = cand.ptn_summary.empty() ? build_ptn_summary(cand) : cand.ptn_summary
            });
        }
    }

    std::ranges::sort(out, [](const SearchHit& a, const SearchHit& b) {
        return a.score > b.score;
    });
    if (out.size() > top_k) out.resize(top_k);
    return out;
}

} // namespace smartdiff
