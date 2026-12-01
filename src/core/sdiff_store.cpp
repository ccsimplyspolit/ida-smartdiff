#include <smartdiff/core/sdiff_store.hpp>
#include <smartdiff/core/ptn_signature.hpp>

#include <sqlite3.h>

#include <filesystem>
#include <format>
#include <sstream>
#include <utility>

namespace smartdiff {

namespace {

bool exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

std::string join_spaces(std::span<const std::string> items) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ' ';
        oss << items[i];
    }
    return oss.str();
}

} // namespace

SdiffStore::~SdiffStore() {
    close();
}

SdiffStore::SdiffStore(SdiffStore&& other) noexcept
    : db_(std::exchange(other.db_, nullptr)), path_(std::move(other.path_)) {}

SdiffStore& SdiffStore::operator=(SdiffStore&& other) noexcept {
    if (this != &other) {
        close();
        db_ = std::exchange(other.db_, nullptr);
        path_ = std::move(other.path_);
    }
    return *this;
}

bool SdiffStore::open(std::string_view sdiff_path, bool read_only) {
    close();
    path_ = std::string(sdiff_path);
    const int flags = read_only
        ? (SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX)
        : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX);

    if (sqlite3_open_v2(path_.c_str(), &db_, flags, nullptr) != SQLITE_OK) {
        close();
        return false;
    }

    sqlite3_busy_timeout(db_, 3000);
    if (!read_only) {
        (void)exec_sql(db_, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;");
        if (!ensure_schema()) {
            close();
            return false;
        }
    }
    return true;
}

void SdiffStore::close() noexcept {
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool SdiffStore::ensure_schema() {
    static constexpr const char* kSchemaSql = R"SQL(
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS snapshot_blob (
            id   INTEGER PRIMARY KEY CHECK (id = 1),
            blob BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS functions_summary (
            func_id      INTEGER PRIMARY KEY,
            rva          INTEGER NOT NULL,
            size_bytes   INTEGER NOT NULL,
            name         TEXT NOT NULL,
            demangled    TEXT NOT NULL,
            idioms       TEXT NOT NULL,
            ptn_summary  TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS fts_functions USING fts5(
            func_id UNINDEXED,
            name,
            demangled,
            idioms,
            strings,
            imports,
            comments,
            pseudocode_tokens,
            tokenize = 'unicode61 tokenchars _'
        );

        CREATE TABLE IF NOT EXISTS field_xrefs (
            byte_offset  INTEGER NOT NULL,
            access_size  INTEGER NOT NULL,
            is_write     INTEGER NOT NULL,
            is_vcall     INTEGER NOT NULL,
            func_id      INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_field_xrefs_off ON field_xrefs(byte_offset, is_vcall);

        CREATE TABLE IF NOT EXISTS schemas (
            schema_id    INTEGER PRIMARY KEY AUTOINCREMENT,
            kind         INTEGER NOT NULL,
            module_scope TEXT NOT NULL,
            class_name   TEXT NOT NULL,
            base_classes TEXT NOT NULL,
            vtable_rva   INTEGER NOT NULL,
            size_bytes   INTEGER NOT NULL,
            c_struct     TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_schemas_name ON schemas(class_name);

        CREATE TABLE IF NOT EXISTS schema_fields (
            class_name   TEXT NOT NULL,
            field_name   TEXT NOT NULL,
            type_name    TEXT NOT NULL,
            byte_offset  INTEGER NOT NULL,
            byte_size    INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_schema_fields_off  ON schema_fields(byte_offset);
        CREATE INDEX IF NOT EXISTS idx_schema_fields_name ON schema_fields(field_name);
    )SQL";
    return exec_sql(db_, kSchemaSql);
}

bool SdiffStore::save_snapshot(const BinarySnapshot& snap) {
    if (!db_) return false;
    if (!exec_sql(db_, "BEGIN IMMEDIATE TRANSACTION;")) return false;

    const bool cleared = exec_sql(db_,
        "DELETE FROM meta;"
        "DELETE FROM snapshot_blob;"
        "DELETE FROM functions_summary;"
        "DELETE FROM fts_functions;"
        "DELETE FROM field_xrefs;"
        "DELETE FROM schemas;"
        "DELETE FROM schema_fields;");
    if (!cleared) {
        (void)exec_sql(db_, "ROLLBACK;");
        return false;
    }

    // 1. Meta
    {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, "INSERT INTO meta(key, value) VALUES(?1, ?2);", -1, &st, nullptr) != SQLITE_OK) {
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
        bool meta_ok = true;
        auto put_meta = [&](const char* k, const std::string& v) {
            if (!meta_ok) return;
            sqlite3_reset(st);
            sqlite3_bind_text(st, 1, k, -1, SQLITE_STATIC);
            sqlite3_bind_text(st, 2, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) meta_ok = false;
        };
        put_meta("module_name", snap.module_name);
        put_meta("md5_hex", snap.pe_digest.md5_hex);
        put_meta("sha256_hex", snap.pe_digest.sha256_hex);
        put_meta("pe_timestamp", std::to_string(snap.pe_digest.pe_timestamp));
        put_meta("image_base", std::to_string(snap.pe_digest.image_base));
        put_meta("size_of_image", std::to_string(snap.pe_digest.size_of_image));
        put_meta("file_size", std::to_string(snap.pe_digest.file_size));
        sqlite3_finalize(st);
        if (!meta_ok) {
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
    }

    // 2. Binary blob for <30ms reload
    {
        const auto blob = serialize_snapshot(snap);
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db_, "INSERT INTO snapshot_blob(id, blob) VALUES(1, ?1);", -1, &st, nullptr) != SQLITE_OK) {
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
        sqlite3_bind_blob(st, 1, blob.data(), static_cast<int>(blob.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(st) != SQLITE_DONE) {
            sqlite3_finalize(st);
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
        sqlite3_finalize(st);
    }

    // 3. Functions summary + FTS5 + field_xrefs
    {
        sqlite3_stmt* st_sum = nullptr;
        sqlite3_stmt* st_fts = nullptr;
        sqlite3_stmt* st_fx  = nullptr;
        const bool prep_ok =
            sqlite3_prepare_v2(db_,
                "INSERT INTO functions_summary(func_id, rva, size_bytes, name, demangled, idioms, ptn_summary)"
                " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);", -1, &st_sum, nullptr) == SQLITE_OK &&
            sqlite3_prepare_v2(db_,
                "INSERT INTO fts_functions(func_id, name, demangled, idioms, strings, imports, comments, pseudocode_tokens)"
                " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);", -1, &st_fts, nullptr) == SQLITE_OK &&
            sqlite3_prepare_v2(db_,
                "INSERT INTO field_xrefs(byte_offset, access_size, is_write, is_vcall, func_id)"
                " VALUES(?1, ?2, ?3, ?4, ?5);", -1, &st_fx, nullptr) == SQLITE_OK;

        bool step_ok = prep_ok;
        for (const auto& fn : snap.functions) {
            if (!step_ok) break;
            const std::string idioms_str  = join_spaces(fn.idiom_tags);
            const std::string strings_str = join_spaces(fn.string_refs);
            const std::string imports_str = join_spaces(fn.import_calls);
            const std::string cmts_str    = fn.comment_regular + " " + fn.comment_repeatable;
            const std::string ptn_str     = fn.ptn_summary.empty() ? build_ptn_summary(fn) : fn.ptn_summary;
            const std::string fts_pseudo  = normalize_pseudocode_for_fts(fn.pseudocode_text, fn.name, fn.idiom_tags);

            sqlite3_reset(st_sum);
            sqlite3_bind_int64(st_sum, 1, fn.id);
            sqlite3_bind_int64(st_sum, 2, static_cast<sqlite3_int64>(fn.rva));
            sqlite3_bind_int64(st_sum, 3, fn.size_bytes);
            sqlite3_bind_text(st_sum,  4, fn.name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_sum,  5, fn.demangled_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_sum,  6, idioms_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_sum,  7, ptn_str.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st_sum) != SQLITE_DONE) { step_ok = false; break; }

            sqlite3_reset(st_fts);
            sqlite3_bind_int64(st_fts, 1, fn.id);
            sqlite3_bind_text(st_fts,  2, fn.name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  3, fn.demangled_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  4, idioms_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  5, strings_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  6, imports_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  7, cmts_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_fts,  8, fts_pseudo.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st_fts) != SQLITE_DONE) { step_ok = false; break; }

            for (const auto& fa : fn.field_accesses) {
                sqlite3_reset(st_fx);
                sqlite3_bind_int64(st_fx, 1, fa.byte_offset);
                sqlite3_bind_int(st_fx,   2, fa.access_size);
                sqlite3_bind_int(st_fx,   3, fa.is_write ? 1 : 0);
                sqlite3_bind_int(st_fx,   4, fa.is_vcall ? 1 : 0);
                sqlite3_bind_int64(st_fx, 5, fn.id);
                if (sqlite3_step(st_fx) != SQLITE_DONE) { step_ok = false; break; }
            }
        }
        if (st_sum) sqlite3_finalize(st_sum);
        if (st_fts) sqlite3_finalize(st_fts);
        if (st_fx)  sqlite3_finalize(st_fx);
        if (!step_ok) {
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
    }

    // 4. Schemas & Schema Fields
    {
        sqlite3_stmt* st_sc = nullptr;
        sqlite3_stmt* st_sf = nullptr;
        const bool prep_ok =
            sqlite3_prepare_v2(db_,
                "INSERT INTO schemas(kind, module_scope, class_name, base_classes, vtable_rva, size_bytes, c_struct)"
                " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);", -1, &st_sc, nullptr) == SQLITE_OK &&
            sqlite3_prepare_v2(db_,
                "INSERT INTO schema_fields(class_name, field_name, type_name, byte_offset, byte_size)"
                " VALUES(?1, ?2, ?3, ?4, ?5);", -1, &st_sf, nullptr) == SQLITE_OK;

        bool step_ok = prep_ok;
        for (const auto& sc : snap.schemas) {
            if (!step_ok) break;
            const std::string bases_str = join_spaces(sc.base_classes);
            const std::string c_decl    = sc.render_c_struct();

            sqlite3_reset(st_sc);
            sqlite3_bind_int(st_sc,   1, static_cast<int>(sc.kind));
            sqlite3_bind_text(st_sc,  2, sc.module_scope.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_sc,  3, sc.class_name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st_sc,  4, bases_str.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st_sc, 5, static_cast<sqlite3_int64>(sc.vtable_rva));
            sqlite3_bind_int64(st_sc, 6, sc.size_bytes);
            sqlite3_bind_text(st_sc,  7, c_decl.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st_sc) != SQLITE_DONE) { step_ok = false; break; }

            for (const auto& f : sc.fields) {
                sqlite3_reset(st_sf);
                sqlite3_bind_text(st_sf,  1, sc.class_name.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st_sf,  2, f.name.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st_sf,  3, f.type_name.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st_sf, 4, f.byte_offset);
                sqlite3_bind_int64(st_sf, 5, f.byte_size);
                if (sqlite3_step(st_sf) != SQLITE_DONE) { step_ok = false; break; }
            }
        }
        if (st_sc) sqlite3_finalize(st_sc);
        if (st_sf) sqlite3_finalize(st_sf);
        if (!step_ok) {
            (void)exec_sql(db_, "ROLLBACK;");
            return false;
        }
    }

    return exec_sql(db_, "COMMIT;");
}

bool SdiffStore::load_snapshot(BinarySnapshot* out) const {
    if (!db_ || !out) return false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT blob FROM snapshot_blob WHERE id = 1;", -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    bool ok = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(st, 0));
        const int len = sqlite3_column_bytes(st, 0);
        if (ptr && len > 0) {
            ok = deserialize_snapshot({ptr, static_cast<std::size_t>(len)}, out);
        }
    }
    sqlite3_finalize(st);
    return ok;
}

bool SdiffStore::probe_digest(std::string_view sdiff_path, PeHeaderDigest* out_digest) {
    if (!out_digest) return false;
    SdiffStore store;
    if (!store.open(sdiff_path, /*read_only=*/true)) return false;

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(store.db_, "SELECT key, value FROM meta;", -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    PeHeaderDigest d{};
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char* k = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        const char* v = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
        if (!k || !v) continue;
        const std::string_view key(k);
        if (key == "md5_hex") d.md5_hex = v;
        else if (key == "sha256_hex") d.sha256_hex = v;
        else if (key == "pe_timestamp") d.pe_timestamp = static_cast<std::uint32_t>(std::strtoul(v, nullptr, 10));
        else if (key == "image_base") d.image_base = std::strtoull(v, nullptr, 10);
        else if (key == "size_of_image") d.size_of_image = static_cast<std::uint32_t>(std::strtoul(v, nullptr, 10));
        else if (key == "file_size") d.file_size = std::strtoull(v, nullptr, 10);
    }
    sqlite3_finalize(st);
    d.valid = !d.sha256_hex.empty() || !d.md5_hex.empty();
    *out_digest = std::move(d);
    return out_digest->valid;
}

std::string SdiffStore::sidecar_path_for(std::string_view binary_or_idb_path) {
    namespace fs = std::filesystem;
    fs::path p{std::string(binary_or_idb_path)};
    if (p.extension() == ".i64" || p.extension() == ".idb") {
        p.replace_extension(".sdiff");
        return p.string();
    }
    return std::string(binary_or_idb_path) + ".sdiff";
}

} // namespace smartdiff
