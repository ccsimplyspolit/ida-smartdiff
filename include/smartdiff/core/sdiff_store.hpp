#pragma once

#include <smartdiff/core/model.hpp>

#include <string>
#include <string_view>

struct sqlite3;

namespace smartdiff {

class SdiffStore {
public:
    SdiffStore() = default;
    ~SdiffStore();

    SdiffStore(const SdiffStore&) = delete;
    SdiffStore& operator=(const SdiffStore&) = delete;
    SdiffStore(SdiffStore&& other) noexcept;
    SdiffStore& operator=(SdiffStore&& other) noexcept;

    // Open or create a .sdiff SQLite WAL + FTS5 database
    bool open(std::string_view sdiff_path, bool read_only = false);
    void close() noexcept;
    [[nodiscard]] bool is_open() const noexcept { return db_ != nullptr; }
    [[nodiscard]] sqlite3* raw_handle() const noexcept { return db_; }

    // Persist full BinarySnapshot + rebuild FTS5 semantic, schema, and field-offset indexes
    bool save_snapshot(const BinarySnapshot& snap);

    // Fast load of BinarySnapshot from `snapshot_blob` (<30 ms for 50k functions)
    bool load_snapshot(BinarySnapshot* out) const;

    // Lightweight metadata probe (<2 ms) for UpdateInterceptor DLL change checks
    static bool probe_digest(std::string_view sdiff_path, PeHeaderDigest* out_digest);

    // Compute canonical sidecar path for a binary or .i64 path (e.g. "foo.dll" -> "foo.dll.sdiff")
    [[nodiscard]] static std::string sidecar_path_for(std::string_view binary_or_idb_path);

private:
    bool ensure_schema();

    sqlite3*    db_{nullptr};
    std::string path_;
};

} // namespace smartdiff
